package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yun87457-web/pgseal/internal/redact"
)

func TestSendWebhookSuccess(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("unexpected Content-Type: %s", ct)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	err := SendWebhook(context.Background(), srv.URL, []byte(`{"text":"hi"}`), Options{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 attempt, got %d", hits.Load())
	}
}

func TestSendWebhookNoRetryOn4xx(t *testing.T) {
	for _, code := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound} {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(code)
			_, _ = w.Write([]byte("invalid_payload"))
		}))
		err := SendWebhook(context.Background(), srv.URL, []byte(`{}`), Options{
			Sleep: func(ctx context.Context, d time.Duration) error { return nil },
		})
		srv.Close()
		if err == nil {
			t.Fatalf("expected error for HTTP %d", code)
		}
		if hits.Load() != 1 {
			t.Fatalf("HTTP %d should not retry, got %d attempts", code, hits.Load())
		}
	}
}

func TestSendWebhookRetry429CappedAt5s(t *testing.T) {
	var hits atomic.Int32
	var slept []time.Duration
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "60") // Must be capped at 5s.
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if n == 2 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	err := SendWebhook(context.Background(), srv.URL, []byte(`{}`), Options{
		Sleep: func(ctx context.Context, d time.Duration) error {
			slept = append(slept, d)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("expected eventual success, got: %v", err)
	}
	if hits.Load() != 3 {
		t.Fatalf("expected 3 attempts, got %d", hits.Load())
	}
	if len(slept) != 2 || slept[0] != 5*time.Second || slept[1] != 2*time.Second {
		t.Fatalf("unexpected retry-after sleeps: %v", slept)
	}
}

func TestSendWebhookRetry5xxUpTo3Retries(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	err := SendWebhook(context.Background(), srv.URL, []byte(`{}`), Options{
		MaxRetries: 3,
		Sleep:      func(ctx context.Context, d time.Duration) error { return nil },
	})
	if err == nil {
		t.Fatalf("expected error after exhausting retries")
	}
	// 1 initial + 3 retries = 4 total attempts.
	if hits.Load() != 4 {
		t.Fatalf("expected 4 total attempts, got %d", hits.Load())
	}
}

func TestSendWebhookSanitizesURLError(t *testing.T) {
	reg := redact.NewRegistry()
	secretURL := "https://hooks.slack.com/services/T12345678/B12345678/SuperSecretWebhookToken99"

	// Closed local port or invalid transport to trigger *url.Error.
	client := &http.Client{
		Transport: roundTripErr{},
		Timeout:   time.Second,
	}
	err := SendWebhook(context.Background(), secretURL, []byte(`{}`), Options{
		Client:     client,
		MaxRetries: 1,
		Registry:   reg,
		Sleep:      func(ctx context.Context, d time.Duration) error { return nil },
	})
	if err == nil {
		t.Fatalf("expected transport error")
	}
	if strings.Contains(err.Error(), "SuperSecretWebhookToken99") || strings.Contains(err.Error(), "T12345678") {
		t.Fatalf("webhook secret leaked in error: %v", err)
	}
}

type roundTripErr struct{}

func (roundTripErr) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, context.DeadlineExceeded
}
