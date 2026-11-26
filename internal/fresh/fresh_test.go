package fresh

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yun87457-web/pgseal/internal/model"
)

var t0 = time.Date(2024, 10, 7, 0, 0, 0, 0, time.UTC) // a Monday

type sim struct {
	t         *testing.T
	st        *State
	opts      Options
	now       time.Time
	ins, del  int64
	live      int64
	pm        time.Time
	statReset *time.Time
	table     string
	all       []model.Finding
}

func newSim(t *testing.T, opts Options) *sim {
	return &sim{t: t, st: NewState(), opts: opts, now: t0, live: 100000, pm: t0.Add(-48 * time.Hour), table: "orders"}
}

func (s *sim) sample(inRecovery bool) model.StatsSample {
	return model.StatsSample{
		CapturedAt: s.now, InRecovery: inRecovery, PostmasterStart: s.pm, StatsReset: s.statReset,
		Tables: []model.TableStats{{Schema: "public", Name: s.table, TupIns: s.ins, TupDel: s.del, LiveTup: s.live}},
	}
}

func (s *sim) eval(inRecovery bool) ([]model.Finding, Summary) {
	f, sum := Evaluate(s.st, s.sample(inRecovery), s.opts)
	s.all = append(s.all, f...)
	return f, sum
}

func (s *sim) step(d time.Duration, rate float64) ([]model.Finding, Summary) {
	s.now = s.now.Add(d)
	s.ins += int64(math.Round(rate * d.Hours()))
	return s.eval(false)
}

type rateFn func(mid time.Time) float64

func seasonal(loc *time.Location) rateFn {
	return func(mid time.Time) float64 {
		l := mid.In(loc)
		switch {
		case l.Weekday() == time.Saturday || l.Weekday() == time.Sunday:
			return 10
		case l.Hour() >= 9 && l.Hour() < 17:
			return 1000
		}
		return 100
	}
}

func constant(r float64) rateFn { return func(time.Time) float64 { return r } }

// hourly advances n one-hour intervals using rate(mid-of-interval).
func (s *sim) hourly(n int, rate rateFn) []model.Finding {
	var out []model.Finding
	if len(s.st.Tables) == 0 {
		s.eval(false) // baseline
	}
	for i := 0; i < n; i++ {
		mid := s.now.Add(30 * time.Minute)
		f, _ := s.step(time.Hour, rate(mid))
		out = append(out, f...)
	}
	return out
}

func warm(t *testing.T, weeks int, opts Options) *sim {
	s := newSim(t, opts)
	if f := s.hourly(24*7*weeks, seasonal(time.UTC)); len(f) != 0 {
		t.Fatalf("warmup produced findings: %+v", f[0])
	}
	return s
}

func kinds(fs []model.Finding) []string {
	var k []string
	for _, f := range fs {
		k = append(k, f.Kind)
	}
	return k
}

func has(fs []model.Finding, kind string, sev model.Severity) bool {
	for _, f := range fs {
		if f.Kind == kind && f.Severity == sev {
			return true
		}
	}
	return false
}

func TestF01FirstObservation(t *testing.T) {
	s := newSim(t, Options{})
	f, sum := s.eval(false)
	if len(f) != 0 || sum.Skipped != 1 || sum.Evaluated != 0 {
		t.Fatalf("f=%v sum=%+v", f, sum)
	}
}

func TestF02SteadySeasonalNoFindings(t *testing.T) {
	s := newSim(t, Options{MinLiveDropPct: 50})
	if f := s.hourly(24*7*6, seasonal(time.UTC)); len(f) != 0 {
		t.Fatalf("unexpected: %+v", f)
	}
}

func TestF03TuesdayOutageStale(t *testing.T) {
	s := warm(t, 5, Options{})
	s.hourly(33, seasonal(time.UTC)) // Mon 00:00 -> Tue 09:00
	f1, _ := s.step(time.Hour, 0)
	if !has(f1, "LOW_RATE", model.SeverityBreaking) {
		t.Fatalf("first zero interval should be LOW_RATE: %v", kinds(f1))
	}
	f2, sum := s.step(time.Hour, 0)
	if !has(f2, "STALE", model.SeverityBreaking) || sum.Breached != 1 {
		t.Fatalf("second zero interval should be STALE: %v %+v", kinds(f2), sum)
	}
	if has(f2, "LOW_RATE", model.SeverityBreaking) {
		t.Fatal("stale must supersede low-rate")
	}
}

func TestF04SaturdayVsTuesdaySeasonality(t *testing.T) {
	sat := warm(t, 5, Options{})
	sat.hourly(5*24+10, seasonal(time.UTC)) // Mon 00:00 -> Sat 10:00
	if f, _ := sat.step(time.Hour, 10); len(f) != 0 {
		t.Fatalf("Saturday 10/h is normal: %v", kinds(f))
	}
	tue := warm(t, 5, Options{})
	tue.hourly(33, seasonal(time.UTC))
	if f, _ := tue.step(time.Hour, 10); !has(f, "LOW_RATE", model.SeverityBreaking) {
		t.Fatalf("Tuesday 10/h must breach: %v", kinds(f))
	}
}

func TestF05ColdStartStatic(t *testing.T) {
	s := newSim(t, Options{MaxStaleness: time.Hour})
	s.hourly(48, seasonal(time.UTC))
	f1, _ := s.step(time.Hour, 0)
	if len(f1) != 0 {
		t.Fatalf("1h of silence is not > limit: %v", kinds(f1))
	}
	f2, _ := s.step(time.Hour, 0)
	if len(f2) != 1 || f2[0].Kind != "STALE_STATIC" {
		t.Fatalf("want STALE_STATIC, got %v", kinds(f2))
	}
	n := newSim(t, Options{})
	n.hourly(48, seasonal(time.UTC))
	for i := 0; i < 10; i++ {
		if f, _ := n.step(time.Hour, 0); len(f) != 0 {
			t.Fatalf("cold start without static limit must be silent: %v", kinds(f))
		}
	}
}

func TestF06MADZeroFloor(t *testing.T) {
	for _, c := range []struct {
		rate   float64
		breach bool
	}{{900, false}, {600, false}, {400, true}, {0, true}} {
		s := newSim(t, Options{})
		if f := s.hourly(24*7*3, constant(1000)); len(f) != 0 {
			t.Fatalf("warm: %v", kinds(f))
		}
		f, _ := s.step(time.Hour, c.rate)
		if got := has(f, "LOW_RATE", model.SeverityBreaking); got != c.breach {
			t.Fatalf("rate %.0f: breach=%v want %v (%v)", c.rate, got, c.breach, kinds(f))
		}
	}
}

func TestF07CounterDecreaseDiscards(t *testing.T) {
	s := warm(t, 2, Options{})
	s.now = s.now.Add(time.Hour)
	s.ins -= 5000
	f, sum := s.eval(false)
	if len(f) != 0 || sum.Skipped != 1 || sum.Evaluated != 0 || sum.ResetDetected {
		t.Fatalf("f=%v sum=%+v", f, sum)
	}
	_, sum = s.step(time.Hour, 100)
	if sum.Evaluated != 1 {
		t.Fatalf("next interval should evaluate: %+v", sum)
	}
}

func TestF08StatsResetDiscards(t *testing.T) {
	s := warm(t, 2, Options{})
	rt := s.now.Add(-time.Minute)
	s.statReset, s.ins, s.del, s.live = &rt, 0, 0, 0
	s.now = s.now.Add(time.Hour)
	f, sum := s.eval(false)
	if len(f) != 0 || !sum.ResetDetected || sum.Skipped != 1 || sum.Evaluated != 0 {
		t.Fatalf("f=%v sum=%+v", f, sum)
	}
	if f, sum := s.step(time.Hour, 100); sum.Evaluated != 1 || sum.ResetDetected {
		t.Fatalf("recovered interval: %v %+v", kinds(f), sum)
	}
}

func TestF09FailoverPostmasterReset(t *testing.T) {
	s := warm(t, 2, Options{})
	s.pm = s.now.Add(-time.Minute)
	s.ins, s.del, s.live = 17, 0, 0 // new primary: fresh counters
	s.now = s.now.Add(time.Hour)
	f, sum := s.eval(false)
	if len(f) != 0 || !sum.ResetDetected || sum.Skipped != 1 {
		t.Fatalf("f=%v sum=%+v", f, sum)
	}
}

func TestF10TruncateSuspected(t *testing.T) {
	s := warm(t, 2, Options{})
	s.live = 0
	mid := s.now.Add(30 * time.Minute)
	f, sum := s.step(time.Hour, seasonal(time.UTC)(mid))
	if !has(f, "TRUNCATE_SUSPECTED", model.SeverityBreaking) || sum.Breached != 1 {
		t.Fatalf("f=%v sum=%+v", kinds(f), sum)
	}
	if has(f, "VOLUME_DROP", model.SeverityWarn) {
		t.Fatal("truncate must not double-report as volume drop")
	}
}

func TestF11DeleteAllIsVolumeDropNotTruncate(t *testing.T) {
	s := warm(t, 2, Options{})
	s.live, s.del = 0, s.del+100000
	f, sum := s.step(time.Hour, 100)
	if has(f, "TRUNCATE_SUSPECTED", model.SeverityBreaking) || !has(f, "VOLUME_DROP", model.SeverityWarn) {
		t.Fatalf("f=%v", kinds(f))
	}
	if sum.Breached != 0 {
		t.Fatalf("volume drop is WARN, not a breach: %+v", sum)
	}
}

func TestF12VolumeDropThreshold(t *testing.T) {
	for _, c := range []struct {
		live int64
		pct  float64
		warn bool
	}{{40000, 0, true}, {60000, 0, false}, {70000, 80, true}, {70000, 0.8, true}, {85000, 80, false}} {
		s := warm(t, 2, Options{MinLiveDropPct: c.pct})
		s.live = c.live
		f, _ := s.step(time.Hour, 100)
		if got := has(f, "VOLUME_DROP", model.SeverityWarn); got != c.warn {
			t.Fatalf("live=%d pct=%v: warn=%v want %v", c.live, c.pct, got, c.warn)
		}
	}
}

func TestF13ReadReplica(t *testing.T) {
	s := warm(t, 2, Options{})
	s.now = s.now.Add(time.Hour)
	saveIns := s.ins
	s.ins = 0
	f, sum := s.eval(true)
	if len(f) != 0 || !sum.InRecovery || sum.Skipped != 1 || sum.Evaluated != 0 {
		t.Fatalf("f=%v sum=%+v", f, sum)
	}
	s.ins = saveIns + 100
	s.now = s.now.Add(time.Hour)
	f, sum = s.eval(false)
	if len(f) != 0 || sum.Evaluated != 0 || sum.Skipped != 1 {
		t.Fatalf("first primary sample after replica is baseline only: %v %+v", kinds(f), sum)
	}
	if _, sum = s.step(time.Hour, 100); sum.Evaluated != 1 {
		t.Fatalf("%+v", sum)
	}
}

func TestF14DSTTimezone(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skip("tzdata unavailable")
	}
	run := func(tz string) []model.Finding {
		s := newSim(t, Options{Timezone: tz})
		return s.hourly(24*7*6, seasonal(ny)) // spans the 2024-11-03 fall-back
	}
	if f := run("America/New_York"); len(f) != 0 {
		t.Fatalf("NY buckets must absorb DST: %+v", f[0])
	}
	if f := run("UTC"); len(f) == 0 {
		t.Fatal("UTC buckets should misfire across DST (contrast check)")
	}
	if f := run("Not/AZone"); f == nil {
		_ = f // invalid zone falls back to UTC without panic
	}
}

func TestF15NoNaNInf(t *testing.T) {
	s := newSim(t, Options{MaxStaleness: time.Minute, MinLiveDropPct: math.NaN()})
	s.eval(false)
	check := func(f []model.Finding) {
		for _, x := range f {
			if strings.Contains(x.Message+x.Before+x.After, "NaN") || strings.Contains(x.Message+x.Before+x.After, "Inf") {
				t.Fatalf("NaN/Inf leaked: %+v", x)
			}
		}
	}
	steps := []struct {
		d        time.Duration
		ins, liv int64
	}{
		{0, 0, 0}, {time.Nanosecond, 5, 5}, {-time.Hour, 9, 9}, {time.Hour, math.MaxInt64, -5},
		{time.Hour, math.MaxInt64, math.MaxInt64}, {1500 * time.Hour, math.MaxInt64, 0}, {time.Hour, 0, 0},
	}
	for _, x := range steps {
		s.now = s.now.Add(x.d)
		s.ins, s.live = x.ins, x.liv
		f, _ := s.eval(false)
		check(f)
	}
	s.hourly(24*7*3, seasonal(time.UTC))
	for _, ts := range s.st.Tables {
		for _, r := range ts.Global {
			if math.IsNaN(r) || math.IsInf(r, 0) {
				t.Fatal("NaN/Inf in ring")
			}
		}
	}
	if _, err := json.Marshal(s.st); err != nil {
		t.Fatalf("state must stay JSON-safe: %v", err)
	}
	if f, sum := Evaluate(nil, model.StatsSample{}, Options{}); f == nil || sum.Evaluated != 0 {
		t.Fatal("nil state must be safe")
	}
}

func TestF16SaveLoadRoundTrip(t *testing.T) {
	s := warm(t, 2, Options{})
	path := filepath.Join(t.TempDir(), "nested", ".pgseal", "fresh.state.json.gz")
	if err := SaveStateAtomic(path, s.st); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
		t.Fatal("state must be gzip")
	}
	ents, _ := os.ReadDir(filepath.Dir(path))
	if len(ents) != 1 {
		t.Fatalf("temp files left behind: %v", ents)
	}
	loaded, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(s.st)
	b, _ := json.Marshal(loaded)
	if !bytes.Equal(a, b) {
		t.Fatal("round trip mismatch")
	}
	// Overwrite is atomic and idempotent.
	if err := SaveStateAtomic(path, loaded); err != nil {
		t.Fatal(err)
	}
	// Loaded state behaves identically.
	s2 := *s
	s2.st = loaded
	f1, _ := s.step(time.Hour, 0)
	f2, _ := s2.step(time.Hour, 0)
	if len(f1) != len(f2) {
		t.Fatal("loaded state diverged")
	}
	if err := SaveStateAtomic(path, nil); err == nil {
		t.Fatal("nil state must error")
	}
}

func TestF17LoadMissing(t *testing.T) {
	st, err := LoadState(filepath.Join(t.TempDir(), "nope.gz"))
	if err != nil || st == nil || st.Tables == nil || st.Version != StateVersion {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestF18LoadRejectsBadState(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := warm(t, 1, Options{})
	gp := filepath.Join(dir, "good.gz")
	if err := SaveStateAtomic(gp, good.st); err != nil {
		t.Fatal(err)
	}
	goodRaw, _ := os.ReadFile(gp)

	var bomb bytes.Buffer
	zw := gzip.NewWriter(&bomb)
	chunk := make([]byte, 1<<20)
	for i := 0; i < 60; i++ {
		zw.Write(chunk)
	}
	zw.Close()

	sparse := filepath.Join(dir, "huge.gz")
	f, _ := os.Create(sparse)
	_ = f.Truncate(MaxStateBytes + 1)
	f.Close()

	bad := map[string]string{
		"garbage":   write("garbage", []byte("this is not a state file")),
		"truncated": write("trunc.gz", goodRaw[:len(goodRaw)/2]),
		"bomb":      write("bomb.gz", bomb.Bytes()),
		"oversized": sparse,
		"future":    write("future.json", []byte(`{"version":99,"tables":{}}`)),
		"dir":       dir,
		"badjson":   write("bad.json", []byte(`{"version":1,"tables":[1,2]}`)),
	}
	for name, p := range bad {
		if st, err := LoadState(p); err == nil {
			t.Errorf("%s: expected error, got %+v", name, st)
		}
	}
	if st, err := LoadState(write("plain.json", []byte(`{"version":1}`))); err != nil || st.Tables == nil {
		t.Fatalf("plain JSON should load: %v", err)
	}
}

func TestF19IgnoreTables(t *testing.T) {
	s := newSim(t, Options{IgnoreTables: []string{"tmp_*"}})
	s.table = "tmp_scratch"
	_, sum := s.eval(false)
	if len(s.st.Tables) != 0 || sum.Skipped != 0 || sum.Evaluated != 0 {
		t.Fatalf("%+v", sum)
	}
}

func TestF20FallbackChain(t *testing.T) {
	ts := &TableState{}
	r4 := []float64{1, 2, 3, 4}
	if r, lvl := ts.selectRing(5, 5, 0); r != nil || lvl != -1 {
		t.Fatal("empty state has no ring")
	}
	ts.Global = r4
	if _, lvl := ts.selectRing(5, 5, 0); lvl != 3 {
		t.Fatalf("level %d", lvl)
	}
	ts.Class[0] = r4
	if _, lvl := ts.selectRing(5, 5, 0); lvl != 2 {
		t.Fatalf("level %d", lvl)
	}
	ts.ClassHour[5] = r4
	if _, lvl := ts.selectRing(5, 5, 0); lvl != 1 {
		t.Fatalf("level %d", lvl)
	}
	ts.Hour[5] = r4[:3]
	if _, lvl := ts.selectRing(5, 5, 0); lvl != 1 {
		t.Fatalf("3 samples is below the minimum: level %d", lvl)
	}
	ts.Hour[5] = r4
	if _, lvl := ts.selectRing(5, 5, 0); lvl != 0 {
		t.Fatalf("level %d", lvl)
	}
}

func TestF21NightlyZerosAreNotStale(t *testing.T) {
	night := func(mid time.Time) float64 {
		if mid.Hour() < 6 {
			return 0
		}
		return 500
	}
	s := newSim(t, Options{})
	if f := s.hourly(24*7*5, night); len(f) != 0 {
		t.Fatalf("learned nightly silence flagged: %+v", f[0])
	}
}

func TestF22DuplicateTimestampSkipped(t *testing.T) {
	s := warm(t, 2, Options{})
	f, sum := s.eval(false)
	if len(f) != 0 || sum.Evaluated != 0 || sum.Skipped != 1 {
		t.Fatalf("%v %+v", f, sum)
	}
}

func TestF23PrunesVanishedTables(t *testing.T) {
	s := newSim(t, Options{})
	s.hourly(24, constant(100))
	s.table = "other"
	s.now = s.now.Add(40 * 24 * time.Hour)
	s.eval(false)
	if _, ok := s.st.Tables["public.orders"]; ok {
		t.Fatal("stale table state should be pruned after 30 days")
	}
	if _, ok := s.st.Tables["public.other"]; !ok {
		t.Fatal("new table missing")
	}
}

func TestF24FindingsSortedAndBreachedCount(t *testing.T) {
	s := warm(t, 2, Options{})
	st := s.st
	// two tables breach at once: one truncated, one volume-dropped.
	for _, n := range []string{"a", "b"} {
		st.Tables["public."+n] = cloneTS(st.Tables["public.orders"])
	}
	smp := model.StatsSample{CapturedAt: s.now.Add(time.Hour), PostmasterStart: s.pm, Tables: []model.TableStats{
		{Schema: "public", Name: "a", TupIns: s.ins + 100, LiveTup: 0},
		{Schema: "public", Name: "b", TupIns: s.ins + 100, TupDel: 5, LiveTup: 10},
		{Schema: "public", Name: "orders", TupIns: s.ins + 100, LiveTup: s.live},
	}}
	f, sum := Evaluate(st, smp, Options{})
	if len(f) != 2 || f[0].Severity != model.SeverityBreaking || f[1].Severity != model.SeverityWarn || sum.Breached != 1 || sum.Evaluated != 3 {
		t.Fatalf("%+v %+v", f, sum)
	}
}

func cloneTS(t *TableState) *TableState {
	b, _ := json.Marshal(t)
	var c TableState
	_ = json.Unmarshal(b, &c)
	return &c
}
