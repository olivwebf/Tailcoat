package history

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/sysinfo"
)

// t0 is a whole number of every range's steps, so a test can count steps
// from it.
var t0 = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

var cpu = Key{Metric: MetricCPU}

func one(v float64) []Sample { return []Sample{{Key: cpu, Value: v}} }

func find(t *testing.T, res Result, key Key) Series {
	t.Helper()
	for _, s := range res.Series {
		if s.Key == key {
			return s
		}
	}
	t.Fatalf("no series %+v in %d series", key, len(res.Series))
	return Series{}
}

func query(t *testing.T, s *Store, name string, now time.Time) Result {
	t.Helper()
	res, ok := s.Query(name, now)
	if !ok {
		t.Fatalf("no range %q", name)
	}
	return res
}

func near(a float32, b float64) bool { return math.Abs(float64(a)-b) < 1e-3 }

func TestRangesAreAFewHundredPointsAndFitTogether(t *testing.T) {
	want := map[string]time.Duration{"hour": time.Hour, "day": 24 * time.Hour, "week": 7 * 24 * time.Hour, "month": 30 * 24 * time.Hour}
	for _, r := range Ranges {
		if span := r.Step * time.Duration(r.Points); span != want[r.Name] {
			t.Errorf("%s covers %v, want %v", r.Name, span, want[r.Name])
		}
		if r.Points < 200 || r.Points > 400 {
			t.Errorf("%s has %d points", r.Name, r.Points)
		}
		if r.Step%time.Second != 0 || r.Step < DefaultInterval {
			t.Errorf("%s has step %v", r.Name, r.Step)
		}
	}
}

func TestAverageAndMaximumWithinAStep(t *testing.T) {
	s := NewStore()
	// Three readings inside one 15-second step.
	for i, v := range []float64{10, 40, 25} {
		s.Record(t0.Add(time.Duration(i)*5*time.Second), one(v))
	}
	// One reading in the next step.
	s.Record(t0.Add(15*time.Second), one(80))

	now := t0.Add(16 * time.Second)
	res := query(t, s, "hour", now)
	sr := find(t, res, cpu)
	n := len(sr.Avg)
	if n != 240 || len(sr.Max) != 240 {
		t.Fatalf("%d points", n)
	}
	if !near(sr.Avg[n-2], 25) || !near(sr.Max[n-2], 40) {
		t.Errorf("first step: avg %v max %v, want 25 and 40", sr.Avg[n-2], sr.Max[n-2])
	}
	if !near(sr.Avg[n-1], 80) || !near(sr.Max[n-1], 80) {
		t.Errorf("second step: avg %v max %v", sr.Avg[n-1], sr.Max[n-1])
	}
	for i := 0; i < n-2; i++ {
		if !isNaN(sr.Avg[i]) || !isNaN(sr.Max[i]) {
			t.Fatalf("point %d has data before anything was recorded", i)
		}
	}
	// The last point is the step in progress, and the first is 240 steps
	// before the end of it.
	if want := t0.Add(15 * time.Second).Add(-239 * 15 * time.Second); !res.Start.Equal(want) {
		t.Errorf("start = %v, want %v", res.Start, want)
	}

	// The same readings, seen through the day range, are one point.
	day := find(t, query(t, s, "day", now), cpu)
	last := day.Avg[len(day.Avg)-1]
	if !near(last, (10+40+25+80)/4.0) || !near(day.Max[len(day.Max)-1], 80) {
		t.Errorf("day: avg %v max %v", last, day.Max[len(day.Max)-1])
	}
}

func TestAGapIsMissingDataNotZero(t *testing.T) {
	s := NewStore()
	s.Record(t0, one(50))
	// The agent was down for five minutes.
	s.Record(t0.Add(5*time.Minute), one(60))
	sr := find(t, query(t, s, "hour", t0.Add(5*time.Minute)), cpu)
	n := len(sr.Avg)
	if !near(sr.Avg[n-1], 60) || !near(sr.Avg[n-1-20], 50) {
		t.Fatalf("ends = %v, %v", sr.Avg[n-1-20], sr.Avg[n-1])
	}
	for i := n - 20; i < n-1; i++ {
		if !isNaN(sr.Avg[i]) {
			t.Errorf("point %d = %v inside the gap", i, sr.Avg[i])
		}
	}
	// Asking later, with nothing recorded since, shows the tail as
	// missing rather than repeating the last value.
	sr = find(t, query(t, s, "hour", t0.Add(10*time.Minute)), cpu)
	if !isNaN(sr.Avg[n-1]) || !near(sr.Avg[n-1-20], 60) {
		t.Errorf("after a stall: last %v, twenty back %v", sr.Avg[n-1], sr.Avg[n-1-20])
	}
}

func TestOldDataIsOverwrittenNotKept(t *testing.T) {
	s := NewStore()
	// Two hours of readings, one per step, each its own step number.
	for i := 0; i < 480; i++ {
		s.Record(t0.Add(time.Duration(i)*15*time.Second), one(float64(i)))
	}
	sr := find(t, query(t, s, "hour", t0.Add(479*15*time.Second)), cpu)
	for i, v := range sr.Avg {
		if !near(v, float64(240+i)) {
			t.Fatalf("point %d = %v, want %d", i, v, 240+i)
		}
	}
	// A jump far ahead leaves nothing of the old hour.
	s.Record(t0.Add(48*time.Hour), one(7))
	sr = find(t, query(t, s, "hour", t0.Add(48*time.Hour)), cpu)
	for i, v := range sr.Avg[:239] {
		if !isNaN(v) {
			t.Fatalf("point %d = %v survived a two-day jump", i, v)
		}
	}
	if !near(sr.Avg[239], 7) {
		t.Errorf("newest = %v", sr.Avg[239])
	}
}

func TestClockBehindTheData(t *testing.T) {
	s := NewStore()
	s.Record(t0, one(50))

	// One step back is an adjustment: the reading joins the newest step.
	if got := s.Record(t0.Add(-10*time.Second), one(70)); got != Recorded {
		t.Fatalf("a small step back: %v", got)
	}
	sr := find(t, query(t, s, "hour", t0), cpu)
	if !near(sr.Avg[239], 60) {
		t.Errorf("after a small step back the newest step is %v, want 60", sr.Avg[239])
	}

	// A boot with the clock a day slow: readings are set aside and the
	// history is untouched.
	slow := t0.Add(-24 * time.Hour)
	for i := 0; i < behindGrace; i++ {
		if got := s.Record(slow.Add(time.Duration(i)*5*time.Second), one(1)); got != SetAside {
			t.Fatalf("reading %d with a slow clock: %v", i, got)
		}
	}
	sr = find(t, query(t, s, "hour", t0), cpu)
	if !near(sr.Avg[239], 60) {
		t.Errorf("history changed while the clock was slow: %v", sr.Avg[239])
	}

	// The clock is corrected: recording resumes and the count starts over.
	if got := s.Record(t0.Add(time.Minute), one(30)); got != Recorded {
		t.Fatalf("after the clock was corrected: %v", got)
	}
	for i := 0; i < behindGrace; i++ {
		if got := s.Record(slow, one(1)); got != SetAside {
			t.Fatalf("the count of set-aside readings was not reset: reading %d: %v", i, got)
		}
	}
	// It never is corrected: the data was stamped by a clock that ran
	// ahead. The clock is believed and the affected ranges start again.
	if got := s.Record(slow, one(5)); got != ClockAccepted {
		t.Fatalf("after the grace period: %v", got)
	}
	res := query(t, s, "hour", slow)
	sr = find(t, res, cpu)
	if !near(sr.Avg[239], 5) {
		t.Errorf("newest after accepting the clock = %v", sr.Avg[239])
	}
	for _, v := range sr.Avg[:239] {
		if !isNaN(v) {
			t.Fatal("data from the future survived")
		}
	}
}

func TestBadReadingsAreIgnored(t *testing.T) {
	s := NewStore()
	s.Record(t0, []Sample{
		{Key: cpu, Value: math.NaN()},
		{Key: cpu, Value: math.Inf(1)},
		{Key: Key{Metric: "Bad Metric"}, Value: 1},
		{Key: Key{Metric: MetricDisk, Label: "/mnt/a\x1b[2J"}, Value: 1},
		{Key: Key{Metric: MetricDisk, Label: strings.Repeat("x", MaxLabelLen+1)}, Value: 1},
		{Key: Key{Metric: MetricDisk, Label: "/mnt/\xff"}, Value: 1},
	})
	if res := query(t, s, "hour", t0); len(res.Series) != 0 {
		t.Errorf("stored %+v", res.Series)
	}
}

func TestSeriesAreBoundedAndOrdered(t *testing.T) {
	s := NewStore()
	var samples []Sample
	for i := 0; i < MaxSeries+10; i++ {
		samples = append(samples, Sample{Key: Key{Metric: MetricDisk, Label: "/mnt/" + string(rune('a'+i%26)) + string(rune('a'+i/26))}, Value: 1})
	}
	s.Record(t0, samples)
	if res := query(t, s, "hour", t0); len(res.Series) != MaxSeries {
		t.Errorf("%d series, want %d", len(res.Series), MaxSeries)
	}
	if !s.Full() || s.Full() {
		t.Error("Full should report once")
	}

	s = NewStore()
	s.Record(t0, []Sample{
		{Key: Key{Metric: MetricDisk, Label: "/var"}, Value: 1},
		{Key: Key{Metric: MetricNetTx}, Value: 1},
		{Key: Key{Metric: MetricDisk, Label: "/"}, Value: 1},
		{Key: Key{Metric: MetricMemory}, Value: 1},
		{Key: cpu, Value: 1},
	})
	var got []string
	for _, sr := range query(t, s, "day", t0).Series {
		got = append(got, sr.Key.Metric+sr.Key.Label)
	}
	want := "cpu.usage_percent memory.used_bytes net.tx_bytes_per_sec disk.used_bytes/ disk.used_bytes/var"
	if strings.Join(got, " ") != want {
		t.Errorf("order = %v", got)
	}
	if _, ok := s.Query("year", t0); ok {
		t.Error("a range that does not exist was served")
	}
}

func TestSaveAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	s := NewStore()
	disk := Key{Metric: MetricDisk, Label: "/srv/data"}
	for i := 0; i < 300; i++ {
		now := t0.Add(time.Duration(i) * 15 * time.Second)
		s.Record(now, []Sample{{Key: cpu, Value: float64(i % 100)}, {Key: disk, Value: 5e11 + float64(i)*1e6}})
	}
	end := t0.Add(299 * 15 * time.Second)
	// Leave the newest step part filled: one reading of 99 so far.
	if err := s.Save(path, end); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("saved file: %v %v", info, err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Error("the temporary file was left behind")
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"hour", "day", "week", "month"} {
		a, b := query(t, s, name, end), query(t, loaded, name, end)
		if len(a.Series) != 2 || len(b.Series) != 2 || !a.Start.Equal(b.Start) {
			t.Fatalf("%s: %d and %d series", name, len(a.Series), len(b.Series))
		}
		for i := range a.Series {
			if a.Series[i].Key != b.Series[i].Key {
				t.Fatalf("%s: series %d is %+v, was %+v", name, i, b.Series[i].Key, a.Series[i].Key)
			}
			for j := range a.Series[i].Avg {
				x, y := a.Series[i].Avg[j], b.Series[i].Avg[j]
				// Six significant digits survive the file.
				if isNaN(x) != isNaN(y) || (!isNaN(x) && math.Abs(float64(x-y)) > math.Abs(float64(x))*1e-5+1e-5) {
					t.Fatalf("%s %s point %d: %v became %v", name, a.Series[i].Key.Metric, j, x, y)
				}
			}
		}
	}

	// Recording carries on in the part-filled step: the new reading is
	// averaged with what was there, and the maximum is kept.
	loaded.Record(end.Add(5*time.Second), one(1))
	sr := find(t, query(t, loaded, "hour", end), cpu)
	if !near(sr.Avg[239], 50) || !near(sr.Max[239], 99) {
		t.Errorf("after a restart the step in progress is avg %v max %v, want 50 and 99", sr.Avg[239], sr.Max[239])
	}
}

func TestSaveDoesNotWriteThroughALink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	s := NewStore()
	s.Record(t0, one(1))
	if err := s.Save(path, t0); err == nil {
		t.Error("saved through a symbolic link")
	}
	if data, _ := os.ReadFile(victim); string(data) != "keep" {
		t.Errorf("the link's target was overwritten: %q", data)
	}
}

func TestAnEmptySeriesIsForgottenOnSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	s := NewStore()
	gone := Key{Metric: MetricDisk, Label: "/mnt/usb"}
	s.Record(t0, []Sample{{Key: cpu, Value: 1}, {Key: gone, Value: 1}})
	// The disk is unplugged; more than an hour passes.
	for i := 1; i <= 250; i++ {
		s.Record(t0.Add(time.Duration(i)*15*time.Second), one(1))
	}
	end := t0.Add(250 * 15 * time.Second)
	if err := s.Save(path, end); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(query(t, loaded, "hour", end).Series); n != 1 {
		t.Errorf("hour has %d series, want 1", n)
	}
	// It is still within the day.
	if n := len(query(t, loaded, "day", end).Series); n != 2 {
		t.Errorf("day has %d series, want 2", n)
	}
}

func TestLoadRejectsWhatItDoesNotExpect(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	if _, err := Load(path); err != ErrNoFile {
		t.Fatalf("missing file: %v", err)
	}

	vals := func(n int) string { return "[" + strings.TrimSuffix(strings.Repeat("1,", n), ",") + "]" }
	series := func(metric, label string, n int) string {
		return `{"metric":"` + metric + `","label":"` + label + `","avg":` + vals(n) + `,"max":` + vals(n) + `}`
	}
	file := func(version, ranges string) string {
		return `{"version":` + version + `,"saved_at":"2026-11-24T12:00:00Z","ranges":[` + ranges + `]}`
	}
	hour := func(lastStep, series string) string {
		return `{"name":"hour","step_seconds":15,"last_step":` + lastStep + `,"series":[` + series + `]}`
	}
	good := file("1", hour("117600000", series("cpu.usage_percent", "", 240)))
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("a good file was rejected: %v", err)
	}

	var many []string
	for i := 0; i < MaxSeries+1; i++ {
		many = append(many, series("disk.used_bytes", "/m"+string(rune('a'+i%26))+string(rune('a'+i/26)), 240))
	}
	bad := map[string]string{
		"not JSON":             "\x00\x01 history",
		"empty":                "",
		"another version":      file("2", ""),
		"short series":         file("1", hour("117600000", series("cpu.usage_percent", "", 239))),
		"long series":          file("1", hour("117600000", series("cpu.usage_percent", "", 100000))),
		"bad metric name":      file("1", hour("117600000", series("../../etc/passwd", "", 240))),
		"control char in name": file("1", hour("117600000", series("disk.used_bytes", `\u001b[2J`, 240))),
		"same series twice":    file("1", hour("117600000", series("cpu.usage_percent", "", 240)+","+series("cpu.usage_percent", "", 240))),
		"same range twice":     file("1", hour("117600000", "")+","+hour("117600000", "")),
		"too many series":      file("1", hour("117600000", strings.Join(many, ","))),
		"negative time":        file("1", hour("-5", "")),
		"absurd time":          file("1", hour("9223372036854775807", "")),
		"number too large":     file("1", hour("117600000", strings.Replace(series("cpu.usage_percent", "", 240), "[1,", "[1e300,", 1))),
		"a string for a value": file("1", hour("117600000", strings.Replace(series("cpu.usage_percent", "", 240), "[1,", `["1",`, 1))),
	}
	for name, content := range bad {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || err == ErrNoFile {
			t.Errorf("%s: accepted (%v)", name, err)
		} else if strings.Contains(err.Error(), dir) {
			t.Errorf("%s: the error names the path: %v", name, err)
		}
	}

	// Larger than any real store.
	big := make([]byte, maxFileSize+1)
	for i := range big {
		big[i] = ' '
	}
	os.WriteFile(path, big, 0o600)
	if _, err := Load(path); err == nil {
		t.Error("an oversized file was read")
	}

	// A range this version defines differently is skipped; the rest load.
	other := `{"name":"hour","step_seconds":10,"last_step":176400000,"series":[` + series("cpu.usage_percent", "", 360) + `]}`
	day := `{"name":"day","step_seconds":300,"last_step":5880000,"series":[` + series("cpu.usage_percent", "", 288) + `]}`
	os.WriteFile(path, []byte(file("1", other+","+day)), 0o600)
	s, err := Load(path)
	if err != nil {
		t.Fatalf("a file with one unfamiliar range: %v", err)
	}
	at := time.Unix(5880000*300, 0)
	if n := len(query(t, s, "hour", at).Series); n != 0 {
		t.Errorf("the unfamiliar range was loaded: %d series", n)
	}
	if n := len(query(t, s, "day", at).Series); n != 1 {
		t.Errorf("the familiar range was not loaded: %d series", n)
	}

	// Not a regular file, and a link.
	os.Remove(path)
	os.Mkdir(path, 0o700)
	if _, err := Load(path); err == nil || err == ErrNoFile {
		t.Errorf("a directory: %v", err)
	}
	os.Remove(path)
	target := filepath.Join(dir, "elsewhere")
	os.WriteFile(target, []byte(good), 0o600)
	os.Symlink(target, path)
	if _, err := Load(path); err == nil || err == ErrNoFile {
		t.Errorf("a symbolic link: %v", err)
	}
}

func TestValuesJSON(t *testing.T) {
	v := Values{1.5, nan32, 0, 123456789, float32(math.Inf(1)), 0.000123456}
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `[1.5,null,0,1.23457e+08,null,0.000123456]` {
		t.Errorf("marshalled %s", data)
	}
	var back Values
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if len(back) != 6 || back[0] != 1.5 || !isNaN(back[1]) || back[2] != 0 || !isNaN(back[4]) {
		t.Errorf("unmarshalled %v", back)
	}
}

func TestSamplesFrom(t *testing.T) {
	snap := sysinfo.Snapshot{
		Load:   [3]float64{1.5, 1, 0.5},
		Memory: sysinfo.Memory{TotalBytes: 8000, AvailableBytes: 3000, SwapTotalBytes: 1000, SwapFreeBytes: 900},
		CPU:    &sysinfo.CPU{Cores: 4, UsagePercent: 12.5},
		Disks:  []sysinfo.Disk{{Mount: "/", UsedBytes: 600}, {Mount: "/home", UsedBytes: 70}},
		Network: []sysinfo.NetIface{
			{Iface: "eth0", RxBytesPerSec: 100, TxBytesPerSec: 10},
			{Iface: "wg0", RxBytesPerSec: 5, TxBytesPerSec: 1},
		},
	}
	got := map[Key]float64{}
	for _, s := range SamplesFrom(snap) {
		got[s.Key] = s.Value
	}
	want := map[Key]float64{
		{Metric: MetricCPU}: 12.5, {Metric: MetricLoad}: 1.5, {Metric: MetricMemory}: 5000, {Metric: MetricSwap}: 100,
		{Metric: MetricNetRx}: 105, {Metric: MetricNetTx}: 11,
		{Metric: MetricDisk, Label: "/"}: 600, {Metric: MetricDisk, Label: "/home"}: 70,
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%+v = %v, want %v", k, got[k], v)
		}
	}

	// Before the sampler has two readings there is no CPU or network
	// figure. They are left out, not recorded as zero. A machine without
	// swap has no swap series.
	bare := SamplesFrom(sysinfo.Snapshot{Memory: sysinfo.Memory{TotalBytes: 10, AvailableBytes: 4}})
	for _, s := range bare {
		switch s.Key.Metric {
		case MetricCPU, MetricNetRx, MetricNetTx, MetricSwap:
			t.Errorf("recorded %s from a snapshot that has none", s.Key.Metric)
		}
	}
	// More mounts than the store has room for.
	var disks []sysinfo.Disk
	for i := 0; i < 100; i++ {
		disks = append(disks, sysinfo.Disk{Mount: "/m" + strings.Repeat("x", i)})
	}
	if n := len(SamplesFrom(sysinfo.Snapshot{Disks: disks})); n > MaxSeries {
		t.Errorf("%d samples from 100 mounts", n)
	}
}

type fakeSource struct {
	mu   sync.Mutex
	n    int
	fail bool
}

func (f *fakeSource) Snapshot() (sysinfo.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return sysinfo.Snapshot{}, os.ErrInvalid
	}
	f.n++
	return sysinfo.Snapshot{CPU: &sysinfo.CPU{UsagePercent: 42}, Memory: sysinfo.Memory{TotalBytes: 10, AvailableBytes: 4}}, nil
}

func TestRecorderRecordsAndSavesWhenStopped(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	src := &fakeSource{}
	rec := &Recorder{Store: Open(path, log), Source: src, Path: path, Interval: 5 * time.Millisecond, SaveEvery: time.Hour, Log: log}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { rec.Run(ctx); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		src.mu.Lock()
		n := src.n
		src.mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("saved before it was due")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the recorder did not stop")
	}

	// What it recorded is on disk and comes back.
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("after stopping: %v", err)
	}
	sr := find(t, query(t, loaded, "hour", time.Now()), cpu)
	found := false
	for _, v := range sr.Avg {
		found = found || near(v, 42)
	}
	if !found {
		t.Error("the saved history does not hold what was recorded")
	}
}

func TestRecorderSurvivesAFailingSourceAndAnUnwritablePath(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	rec := &Recorder{Store: NewStore(), Source: &fakeSource{fail: true},
		Path: filepath.Join(t.TempDir(), "no-such-dir", FileName), Interval: time.Millisecond, SaveEvery: 3 * time.Millisecond, Log: log}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	rec.Run(ctx) // must return, having neither recorded nor saved anything
	if res, _ := rec.Store.Query("hour", time.Now()); len(res.Series) != 0 {
		t.Errorf("recorded %d series from a source that failed", len(res.Series))
	}
}

func TestOpenStartsEmptyWhenTheFileIsBad(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	os.WriteFile(path, []byte("{not json"), 0o600)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := Open(path, log)
	if res, ok := s.Query("hour", t0); !ok || len(res.Series) != 0 {
		t.Errorf("a store from a bad file: %+v", res)
	}
}

func TestForgetDisk(t *testing.T) {
	s := NewStore()
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < 4; i++ {
		s.Record(now.Add(time.Duration(i)*15*time.Second), []Sample{
			{Key: Key{Metric: MetricCPU}, Value: 5},
			{Key: Key{Metric: MetricDisk, Label: "/"}, Value: 1},
			{Key: Key{Metric: MetricDisk, Label: "/mnt/old"}, Value: 2},
		})
	}
	if _, ok := s.ForgetDisk(DiskID("/nowhere")); ok {
		t.Error("forgot a disk that was never recorded")
	}
	// An id names a disk and nothing else: the CPU's series has no label,
	// and the id of the empty label must not reach it.
	if _, ok := s.ForgetDisk(DiskID("")); ok {
		t.Error("the empty label matched something")
	}
	mount, ok := s.ForgetDisk(DiskID("/mnt/old"))
	if !ok || mount != "/mnt/old" {
		t.Fatalf("got %q, %v", mount, ok)
	}
	for _, r := range Ranges {
		res, _ := s.Query(r.Name, now.Add(time.Minute))
		var labels []string
		for _, x := range res.Series {
			labels = append(labels, x.Key.Metric+" "+x.Key.Label)
		}
		if len(labels) != 2 || labels[0] != MetricCPU+" " || labels[1] != MetricDisk+" /" {
			t.Errorf("%s: left with %q", r.Name, labels)
		}
	}
	// Still mounted, it is simply recorded again.
	s.Record(now.Add(2*time.Minute), []Sample{{Key: Key{Metric: MetricDisk, Label: "/mnt/old"}, Value: 3}})
	if res, _ := s.Query("hour", now.Add(2*time.Minute)); len(res.Series) != 3 {
		t.Errorf("after recording again: %d series, want it back", len(res.Series))
	}
	if len(DiskID("/")) != 16 || DiskID("/") == DiskID("/boot") {
		t.Error("ids are not 16 characters, or collide")
	}
}
