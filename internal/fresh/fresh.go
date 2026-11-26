// Package fresh implements seasonal freshness and volume-drift detection over
// pg_stat_user_tables counters, with persisted rolling state.
package fresh

import (
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"time"

	"github.com/yun87457-web/pgseal/internal/model"
)

// Options controls Evaluate.
type Options struct {
	Timezone       string        // IANA zone for seasonal buckets; default UTC
	MaxStaleness   time.Duration // static no-write limit (0 = disabled)
	MinLiveDropPct float64       // n_live_tup drop threshold: >1 is a percent, (0,1] a fraction; default 50%
	IgnoreTables   []string
	Now            time.Time // overrides sample.CapturedAt when the latter is zero
}

// Summary reports what Evaluate did.
type Summary struct {
	Evaluated     int
	Skipped       int
	Breached      int
	ResetDetected bool
	InRecovery    bool
}

const (
	coldStart   = 7 * 24 * time.Hour
	pruneAfter  = 30 * 24 * time.Hour
	minSamples  = 4
	madScale    = 1.4826
	zScore      = 3.5
	minLiveBase = 10.0
)

func fin(x float64) float64 {
	if math.IsNaN(x) || math.IsInf(x, 0) {
		return 0
	}
	return x
}

func median(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	c := append([]float64(nil), xs...)
	sort.Float64s(c)
	n := len(c)
	if n%2 == 1 {
		return fin(c[n/2])
	}
	return fin((c[n/2-1] + c[n/2]) / 2)
}

func mad(xs []float64, m float64) float64 {
	d := make([]float64, len(xs))
	for i, x := range xs {
		d[i] = math.Abs(x - m)
	}
	return median(d)
}

func push(r []float64, v float64, cap int) []float64 {
	r = append(r, v)
	if len(r) > cap {
		r = append(r[:0], r[len(r)-cap:]...)
	}
	return r
}

func statsResetChanged(prev, cur *time.Time) bool {
	switch {
	case prev == nil && cur == nil:
		return false
	case prev == nil || cur == nil:
		return true
	}
	return !prev.Equal(*cur)
}

func ignored(patterns []string, schema, name string) bool {
	for _, p := range patterns {
		if ok, _ := filepath.Match(p, schema+"."+name); ok {
			return true
		}
		if ok, _ := filepath.Match(p, name); ok {
			return true
		}
	}
	return false
}

func dropFraction(p float64) float64 {
	switch {
	case p <= 0 || math.IsNaN(p) || math.IsInf(p, 0):
		return 0.5
	case p > 1:
		return math.Min(p/100, 1)
	}
	return p
}

// bucket indexes for an interval midpoint in local time.
func bucketOf(mid time.Time) (hour, classHour, class int) {
	wd, h := int(mid.Weekday()), mid.Hour()
	class = 0
	if wd == 0 || wd == 6 {
		class = 1
	}
	return wd*24 + h, class*24 + h, class
}

// selectRing applies the fallback chain weekday x hour -> class x hour -> class -> global.
// It returns the ring and its level (0..3), or nil when no level has enough samples.
func (t *TableState) selectRing(hour, classHour, class int) ([]float64, int) {
	switch {
	case len(t.Hour[hour]) >= minSamples:
		return t.Hour[hour], 0
	case len(t.ClassHour[classHour]) >= minSamples:
		return t.ClassHour[classHour], 1
	case len(t.Class[class]) >= minSamples:
		return t.Class[class], 2
	case len(t.Global) >= minSamples:
		return t.Global, 3
	}
	return nil, -1
}

// Evaluate folds one stats sample into st and returns breach findings.
func Evaluate(st *State, sample model.StatsSample, opts Options) ([]model.Finding, Summary) {
	var sum Summary
	if st == nil {
		return []model.Finding{}, sum
	}
	if st.Version == 0 {
		st.Version = StateVersion
	}
	if st.Tables == nil {
		st.Tables = map[string]*TableState{}
	}
	at := sample.CapturedAt
	if at.IsZero() {
		at = opts.Now
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	loc := time.UTC
	if opts.Timezone != "" {
		if l, err := time.LoadLocation(opts.Timezone); err == nil {
			loc = l
		}
	}

	initialized := !st.LastPostmasterStart.IsZero() || len(st.Tables) > 0
	reset := false
	if initialized {
		if !sample.PostmasterStart.IsZero() && !st.LastPostmasterStart.IsZero() && !sample.PostmasterStart.Equal(st.LastPostmasterStart) {
			reset = true
		}
		if statsResetChanged(st.LastStatsReset, sample.StatsReset) {
			reset = true
		}
	}
	if !sample.PostmasterStart.IsZero() {
		st.LastPostmasterStart = sample.PostmasterStart
	}
	if sample.StatsReset != nil {
		c := *sample.StatsReset
		st.LastStatsReset = &c
	} else {
		st.LastStatsReset = nil
	}
	sum.ResetDetected = reset
	sum.InRecovery = sample.InRecovery
	discard := reset || sample.InRecovery

	findings := []model.Finding{}
	tables := append([]model.TableStats(nil), sample.Tables...)
	sort.Slice(tables, func(i, j int) bool { return tables[i].QualifiedName() < tables[j].QualifiedName() })
	frac := dropFraction(opts.MinLiveDropPct)

	for _, s := range tables {
		if ignored(opts.IgnoreTables, s.Schema, s.Name) {
			continue
		}
		key := s.QualifiedName()
		ts := st.Tables[key]
		if ts == nil {
			ts = &TableState{FirstSeen: at, LastWrite: at}
			st.Tables[key] = ts
			baseline(ts, s, at, !sample.InRecovery)
			sum.Skipped++
			continue
		}
		if sample.InRecovery {
			// Replica counters are meaningless for write-rate math; forget the baseline.
			ts.HaveCounters = false
			ts.ZeroRun = 0
			sum.Skipped++
			continue
		}
		if discard || !ts.HaveCounters {
			ts.ZeroRun = 0
			baseline(ts, s, at, true)
			sum.Skipped++
			continue
		}
		dt := at.Sub(ts.LastSample)
		dtH := dt.Hours()
		if dtH < 1.0/3600 {
			sum.Skipped++
			continue
		}
		if s.TupIns < ts.Ins || s.TupUpd < ts.Upd || s.TupDel < ts.Del {
			ts.ZeroRun = 0
			baseline(ts, s, at, true)
			sum.Skipped++
			continue
		}
		sum.Evaluated++
		dIns, dUpd, dDel := s.TupIns-ts.Ins, s.TupUpd-ts.Upd, s.TupDel-ts.Del
		delta := float64(dIns) + float64(dUpd) + float64(dDel)
		r := fin(delta / dtH)
		mid := at.Add(-dt / 2).In(loc)
		findings = append(findings, evalTable(ts, key, s, r, delta, dDel, at, mid, opts, frac)...)

		hi, ci, cl := bucketOf(mid)
		ts.Hour[hi] = push(ts.Hour[hi], r, ringHour)
		ts.ClassHour[ci] = push(ts.ClassHour[ci], r, ringClassHour)
		ts.Class[cl] = push(ts.Class[cl], r, ringClass)
		ts.Global = push(ts.Global, r, ringGlobal)
		ts.LiveHist = append(ts.LiveHist, s.LiveTup)
		if len(ts.LiveHist) > ringLive {
			ts.LiveHist = append(ts.LiveHist[:0], ts.LiveHist[len(ts.LiveHist)-ringLive:]...)
		}
		if r == 0 {
			ts.ZeroRun++
		} else {
			ts.ZeroRun = 0
		}
		if delta > 0 {
			ts.LastWrite = at
		}
		baseline(ts, s, at, true)
	}

	for k, t := range st.Tables {
		if at.Sub(t.LastSample) > pruneAfter && !t.LastSample.IsZero() {
			delete(st.Tables, k)
		}
	}
	for _, f := range findings {
		if f.Severity == model.SeverityBreaking {
			sum.Breached++
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.Object != b.Object {
			return a.Object < b.Object
		}
		return a.RuleID < b.RuleID
	})
	return findings, sum
}

func baseline(ts *TableState, s model.TableStats, at time.Time, haveCounters bool) {
	ts.LastSample = at
	ts.HaveCounters = haveCounters
	if haveCounters {
		ts.Ins, ts.Upd, ts.Del, ts.Live = s.TupIns, s.TupUpd, s.TupDel, s.LiveTup
	}
}

func evalTable(ts *TableState, key string, s model.TableStats, r, delta float64, dDel int64, at, mid time.Time, opts Options, frac float64) []model.Finding {
	var out []model.Finding
	hi, ci, cl := bucketOf(mid)
	newZeroRun := 0
	if r == 0 {
		newZeroRun = ts.ZeroRun + 1
	}
	adaptiveStale := false

	// Adaptive seasonal check (skipped during cold start).
	if at.Sub(ts.FirstSeen) >= coldStart {
		if ring, level := ts.selectRing(hi, ci, cl); ring != nil {
			m := median(ring)
			d := mad(ring, m)
			scale := madScale * math.Max(d, math.Max(0.1*m, 1.0))
			thr := fin(m - zScore*scale)
			zeros := 0
			lowest := math.Inf(1)
			for _, v := range ring {
				if v == 0 {
					zeros++
				}
				lowest = math.Min(lowest, v)
			}
			// Coarse fallback pools (class / global) mix hours of the day, so a low
			// reading only counts when it is also well under everything the pool has seen.
			coarseOK := level < 2 || r < 0.5*lowest
			switch {
			case r == 0 && newZeroRun >= 2 && zeros == 0:
				adaptiveStale = true
				out = append(out, model.Finding{
					RuleID: "FRESH-001", Kind: "STALE", Severity: model.SeverityBreaking, Object: key,
					Message: fmt.Sprintf("table %s received no writes for %d consecutive intervals; this time slot normally sees %.1f writes/h", key, newZeroRun, m),
					Before:  fmt.Sprintf("%.1f/h", m), After: "0.0/h",
					Hint: fmt.Sprintf("Seasonal baseline level %d (0=weekday x hour, 1=class x hour, 2=class, 3=global).", level),
				})
			case r < thr && coarseOK:
				out = append(out, model.Finding{
					RuleID: "FRESH-002", Kind: "LOW_RATE", Severity: model.SeverityBreaking, Object: key,
					Message: fmt.Sprintf("table %s write rate %.1f/h is far below the seasonal median %.1f/h (threshold %.1f/h)", key, r, m, thr),
					Before:  fmt.Sprintf("%.1f/h", m), After: fmt.Sprintf("%.1f/h", r),
					Hint: fmt.Sprintf("Seasonal baseline level %d (0=weekday x hour, 1=class x hour, 2=class, 3=global).", level),
				})
			}
		}
	}

	// Static staleness limit.
	if opts.MaxStaleness > 0 && delta == 0 && !adaptiveStale {
		if since := at.Sub(ts.LastWrite); since > opts.MaxStaleness {
			out = append(out, model.Finding{
				RuleID: "FRESH-003", Kind: "STALE_STATIC", Severity: model.SeverityBreaking, Object: key,
				Message: fmt.Sprintf("table %s has had no writes for %s (limit %s)", key, since.Round(time.Second), opts.MaxStaleness),
				Before:  opts.MaxStaleness.String(), After: since.Round(time.Second).String(),
			})
		}
	}

	// Volume checks.
	live := s.LiveTup
	if ts.Live > 0 && live == 0 && dDel == 0 {
		out = append(out, model.Finding{
			RuleID: "FRESH-005", Kind: "TRUNCATE_SUSPECTED", Severity: model.SeverityBreaking, Object: key,
			Message: fmt.Sprintf("table %s n_live_tup fell from %d to 0 without any counted deletes: TRUNCATE suspected", key, ts.Live),
			Before:  fmt.Sprintf("%d", ts.Live), After: "0",
			Hint: "TRUNCATE does not increment n_tup_del; verify nobody ran TRUNCATE or dropped and recreated the table.",
		})
	} else if len(ts.LiveHist) >= minSamples {
		h := make([]float64, len(ts.LiveHist))
		for i, v := range ts.LiveHist {
			h[i] = float64(v)
		}
		if med := median(h); med >= minLiveBase && float64(live) < frac*med {
			out = append(out, model.Finding{
				RuleID: "FRESH-004", Kind: "VOLUME_DROP", Severity: model.SeverityWarn, Object: key,
				Message: fmt.Sprintf("table %s n_live_tup %d is below %.0f%% of its rolling median %.0f", key, live, frac*100, med),
				Before:  fmt.Sprintf("%.0f", med), After: fmt.Sprintf("%d", live),
			})
		}
	}
	return out
}
