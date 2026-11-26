package notify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/yun87457-web/pgseal/internal/redact"
)

const (
	DefaultTimeout       = 5 * time.Second
	DefaultMaxRetries    = 3
	DefaultMaxRetryAfter = 5 * time.Second
)

// Options configures webhook delivery.
type Options struct {
	Timeout       time.Duration
	MaxRetries    int
	MaxRetryAfter time.Duration
	Client        *http.Client
	Sleep         func(ctx context.Context, d time.Duration) error
	Registry      *redact.Registry
	Headers       map[string]string
}

// SendWebhook posts JSON payload to a Slack or generic webhook URL.
// Retries up to MaxRetries (default 3) on 5xx, network errors, and 429 (honoring
// Retry-After capped at MaxRetryAfter=5s). Never retries 400/401/403/404/4xx (except 429).
// All returned errors are strictly sanitized through redact.Registry.SanitizeError.
func SendWebhook(ctx context.Context, webhookURL string, payload []byte, opts Options) error {
	reg := opts.Registry
	if reg == nil {
		reg = redact.NewRegistry()
	}
	if strings.TrimSpace(webhookURL) == "" {
		return errors.New("notify: empty webhook URL")
	}
	reg.Register(webhookURL)

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxRetries := opts.MaxRetries
	if maxRetries <= 0 {
		maxRetries = DefaultMaxRetries
	}
	maxRetryAfter := opts.MaxRetryAfter
	if maxRetryAfter <= 0 {
		maxRetryAfter = DefaultMaxRetryAfter
	}

	client := opts.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	sleepFn := opts.Sleep
	if sleepFn == nil {
		sleepFn = defaultSleep
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if ctx.Err() != nil {
			return fmt.Errorf("notify: %s", reg.SanitizeError(ctx.Err()))
		}

		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, webhookURL, bytes.NewReader(payload))
		if err != nil {
			cancel()
			return fmt.Errorf("notify: invalid webhook request: %s", reg.SanitizeError(err))
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "pgseal/1.0")
		for k, v := range opts.Headers {
			req.Header.Set(k, v)
		}

		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = fmt.Errorf("notify: request failed: %s", reg.SanitizeError(err))
			if attempt == maxRetries {
				return lastErr
			}
			if sErr := sleepFn(ctx, backoffDuration(attempt, maxRetryAfter)); sErr != nil {
				return fmt.Errorf("notify: %s", reg.SanitizeError(sErr))
			}
			continue
		}

		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		cancel()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}

		snippet := strings.TrimSpace(reg.String(string(bodyBytes)))
		if len(snippet) > 200 {
			snippet = snippet[:200] + "..."
		}
		if snippet != "" {
			lastErr = fmt.Errorf("notify: webhook returned HTTP %d: %s", resp.StatusCode, snippet)
		} else {
			lastErr = fmt.Errorf("notify: webhook returned HTTP %d", resp.StatusCode)
		}

		// Never retry non-429 4xx client errors (400, 401, 403, 404, etc.).
		if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			return lastErr
		}

		if attempt == maxRetries {
			return lastErr
		}

		var delay time.Duration
		if resp.StatusCode == http.StatusTooManyRequests {
			delay = parseRetryAfter(resp.Header.Get("Retry-After"), maxRetryAfter)
		} else {
			delay = backoffDuration(attempt, maxRetryAfter)
		}
		if sErr := sleepFn(ctx, delay); sErr != nil {
			return fmt.Errorf("notify: %s", reg.SanitizeError(sErr))
		}
	}
	return lastErr
}

func backoffDuration(attempt int, capDur time.Duration) time.Duration {
	d := 200 * time.Millisecond << attempt
	if d > capDur {
		return capDur
	}
	return d
}

func parseRetryAfter(val string, capDur time.Duration) time.Duration {
	val = strings.TrimSpace(val)
	if val == "" {
		return min(time.Second, capDur)
	}
	if secs, err := strconv.Atoi(val); err == nil {
		if secs <= 0 {
			return 0
		}
		d := time.Duration(secs) * time.Second
		if d > capDur {
			return capDur
		}
		return d
	}
	if t, err := http.ParseTime(val); err == nil {
		d := time.Until(t)
		if d < 0 {
			return 0
		}
		if d > capDur {
			return capDur
		}
		return d
	}
	return min(time.Second, capDur)
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
