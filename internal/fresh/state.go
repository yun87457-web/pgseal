package fresh

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"time"
)

const (
	// StateVersion is the current on-disk state schema version.
	StateVersion = 1
	// MaxStateBytes caps both the compressed file and the decompressed payload.
	MaxStateBytes = 50 << 20

	ringHour      = 8  // samples kept per weekday x hour bucket (168 buckets)
	ringClassHour = 16 // weekday/weekend x hour (48 buckets)
	ringClass     = 32 // weekday/weekend (2 buckets)
	ringGlobal    = 64
	ringLive      = 24
)

// TableState is the persisted per-table history.
type TableState struct {
	FirstSeen    time.Time      `json:"first_seen"`
	LastSample   time.Time      `json:"last_sample"`
	LastWrite    time.Time      `json:"last_write"`
	HaveCounters bool           `json:"have_counters"`
	Ins          int64          `json:"ins"`
	Upd          int64          `json:"upd"`
	Del          int64          `json:"del"`
	Live         int64          `json:"live"`
	ZeroRun      int            `json:"zero_run"`
	Hour         [168][]float64 `json:"hour"`
	ClassHour    [48][]float64  `json:"class_hour"`
	Class        [2][]float64   `json:"class"`
	Global       []float64      `json:"global"`
	LiveHist     []int64        `json:"live_hist"`
}

// State is the persisted watch-mode state (.pgseal/fresh.state.json.gz).
type State struct {
	Version             int                    `json:"version"`
	LastPostmasterStart time.Time              `json:"last_postmaster_start"`
	LastStatsReset      *time.Time             `json:"last_stats_reset,omitempty"`
	Tables              map[string]*TableState `json:"tables"`
}

// NewState returns an empty state.
func NewState() *State {
	return &State{Version: StateVersion, Tables: map[string]*TableState{}}
}

// LoadState reads a gzip-JSON (or plain JSON) state file. A missing file yields
// an empty state. Corrupt, oversized (>50MB), or future-version files are rejected.
func LoadState(path string) (*State, error) {
	fi, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return NewState(), nil
		}
		return nil, fmt.Errorf("fresh: stat state: %w", err)
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("fresh: state path %s is a directory", path)
	}
	if fi.Size() > MaxStateBytes {
		return nil, fmt.Errorf("fresh: state file %s is %d bytes, exceeds %d byte limit", path, fi.Size(), MaxStateBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("fresh: read state: %w", err)
	}
	payload := raw
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("fresh: corrupt state (gzip header): %w", err)
		}
		defer zr.Close()
		payload, err = io.ReadAll(io.LimitReader(zr, MaxStateBytes+1))
		if err != nil {
			return nil, fmt.Errorf("fresh: corrupt state (gzip body): %w", err)
		}
		if len(payload) > MaxStateBytes {
			return nil, fmt.Errorf("fresh: decompressed state exceeds %d byte limit", MaxStateBytes)
		}
	}
	var st State
	if err := json.Unmarshal(payload, &st); err != nil {
		return nil, fmt.Errorf("fresh: corrupt state (json): %w", err)
	}
	if st.Version > StateVersion {
		return nil, fmt.Errorf("fresh: state version %d is newer than supported %d", st.Version, StateVersion)
	}
	if st.Version == 0 {
		st.Version = StateVersion
	}
	if st.Tables == nil {
		st.Tables = map[string]*TableState{}
	}
	for k, t := range st.Tables {
		if t == nil {
			delete(st.Tables, k)
			continue
		}
		t.sanitize()
	}
	return &st, nil
}

func finiteOnly(r []float64, cap int) []float64 {
	if r == nil {
		return nil
	}
	out := r[:0:0]
	for _, v := range r {
		if !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 {
			out = append(out, v)
		}
	}
	if len(out) > cap {
		out = out[len(out)-cap:]
	}
	return out
}

func (t *TableState) sanitize() {
	for i := range t.Hour {
		t.Hour[i] = finiteOnly(t.Hour[i], ringHour)
	}
	for i := range t.ClassHour {
		t.ClassHour[i] = finiteOnly(t.ClassHour[i], ringClassHour)
	}
	for i := range t.Class {
		t.Class[i] = finiteOnly(t.Class[i], ringClass)
	}
	t.Global = finiteOnly(t.Global, ringGlobal)
	if len(t.LiveHist) > ringLive {
		t.LiveHist = t.LiveHist[len(t.LiveHist)-ringLive:]
	}
	if t.ZeroRun < 0 {
		t.ZeroRun = 0
	}
}

// SaveStateAtomic writes st as gzip JSON to a temp file in the same directory and
// atomically renames it over path.
func SaveStateAtomic(path string, st *State) error {
	if st == nil {
		return errors.New("fresh: nil state")
	}
	if st.Version == 0 {
		st.Version = StateVersion
	}
	if st.Tables == nil {
		st.Tables = map[string]*TableState{}
	}
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("fresh: marshal state: %w", err)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		return fmt.Errorf("fresh: gzip state: %w", err)
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("fresh: gzip state: %w", err)
	}
	if buf.Len() > MaxStateBytes {
		return fmt.Errorf("fresh: state would exceed %d byte limit", MaxStateBytes)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("fresh: create state dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".fresh-state-*.tmp")
	if err != nil {
		return fmt.Errorf("fresh: create temp state: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		cleanup()
		return fmt.Errorf("fresh: write temp state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return fmt.Errorf("fresh: sync temp state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("fresh: close temp state: %w", err)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		cleanup()
		return fmt.Errorf("fresh: chmod temp state: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("fresh: rename state: %w", err)
	}
	return nil
}
