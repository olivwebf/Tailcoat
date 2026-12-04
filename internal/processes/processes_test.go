package processes

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
)

// statLine builds a /proc/PID/stat line as the kernel writes one.
func statLine(pid int, name string, flags, utime, stime, start uint64, rss int64) string {
	return fmt.Sprintf("%d (%s) S 1 %d %d 0 -1 %d 100 0 0 0 %d %d 0 0 20 0 1 0 %d 1000000 %d 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n",
		pid, name, pid, pid, flags, utime, stime, start, rss)
}

type fakeProc struct {
	t   *testing.T
	dir string
	now time.Time
}

func newFakeProc(t *testing.T) *fakeProc {
	f := &fakeProc{t: t, dir: t.TempDir(), now: time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)}
	f.write("stat", "cpu  1 2 3 4\nbtime 1795000000\nprocesses 5\n")
	return f
}

func (f *fakeProc) write(name, content string) {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeProc) proc(pid int, name string, flags, ticks, start uint64, rssPages int64, cgroup string) {
	f.write(fmt.Sprintf("%d/stat", pid), statLine(pid, name, flags, ticks, 0, start, rssPages))
	if cgroup != "" {
		f.write(fmt.Sprintf("%d/cgroup", pid), cgroup)
	}
	// A real /proc has a command line beside these. None of the tests'
	// results may ever contain it.
	f.write(fmt.Sprintf("%d/cmdline", pid), name+"\x00--password=CMDLINE_SECRET\x00")
	f.write(fmt.Sprintf("%d/environ", pid), "API_KEY=ENVIRON_SECRET\x00")
}

// reader returns a Reader over the fake /proc whose clock moves by step at
// each sleep.
func (f *fakeProc) reader(step time.Duration, between func()) *Reader {
	return &Reader{
		procDir: f.dir,
		owner: func(path string) (uint32, bool) {
			if strings.HasSuffix(path, "/1") || strings.HasSuffix(path, "/2") {
				return 0, true
			}
			return 1000, true
		},
		userName: func(uid uint32) string { return map[uint32]string{0: "root", 1000: "alice"}[uid] },
		pageSize: 4096,
		now:      func() time.Time { return f.now },
		sleep: func(context.Context, time.Duration) {
			f.now = f.now.Add(step)
			if between != nil {
				between()
			}
		},
	}
}

func TestParseStat(t *testing.T) {
	s, ok := parseStat(statLine(812, "mysqld", 0x400100, 5000, 1200, 4242, 51200))
	if !ok || s.name != "mysqld" || s.ticks != 6200 || s.startTick != 4242 || s.rssPages != 51200 || s.flags&kernelThread != 0 {
		t.Errorf("stat = %+v, %v", s, ok)
	}
	// A name is whatever the program chose. Spaces and parentheses in it
	// must not shift the fields that follow.
	for _, name := range []string{"tmux: server", "a) S 1 2 3 (b", "((()))", ")", "(", "Web Content", ""} {
		s, ok := parseStat(statLine(7, name, 0, 11, 22, 33, 44))
		if !ok || s.name != name || s.ticks != 33 || s.startTick != 33 || s.rssPages != 44 {
			t.Errorf("name %q: %+v, %v", name, s, ok)
		}
	}
	// A kernel thread, and one with a negative size as some report.
	if s, ok := parseStat(statLine(2, "kthreadd", kernelThread|0x40, 0, 9, 1, -1)); !ok || s.flags&kernelThread == 0 || s.rssPages != 0 {
		t.Errorf("kernel thread = %+v, %v", s, ok)
	}
	for name, text := range map[string]string{
		"empty":            "",
		"no parentheses":   "812 mysqld S 1 812",
		"too few fields":   "812 (mysqld) S 1 812 812 0",
		"a letter in time": strings.Replace(statLine(1, "x", 0, 5, 6, 7, 8), " 5 6 ", " five 6 ", 1),
		"negative time":    strings.Replace(statLine(1, "x", 0, 5, 6, 7, 8), " 5 6 ", " -5 6 ", 1),
		"binary":           "\x00\x01(\xff)\x02",
		"reversed":         ") x (",
	} {
		if s, ok := parseStat(text); ok {
			t.Errorf("%s: accepted as %+v", name, s)
		}
	}
	// Times so large their sum would wrap are refused, not added.
	huge := statLine(1, "x", 0, 18446744073709551615, 18446744073709551615, 7, 8)
	if s, ok := parseStat(huge); ok {
		t.Errorf("overflowing times accepted: %+v", s)
	}
}

// Any program can call itself anything, including something meant for the
// screen it will be shown on.
func TestParseStatHostileName(t *testing.T) {
	for _, name := range []string{"ev\x1b[31mil", "two\nlines", "rtl‮eman", "nul\x00byte", "bad\xff\xfeutf8", strings.Repeat("A", 400), "zero​width"} {
		s, ok := parseStat(statLine(9, name, 0, 1, 1, 1, 1))
		if !ok {
			t.Errorf("%q: refused", name)
			continue
		}
		if len(s.name) > maxName {
			t.Errorf("%q: %d bytes kept", name, len(s.name))
		}
		for _, r := range s.name {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				t.Errorf("%q: kept %U", name, r)
			}
		}
	}
}

func TestParseCgroup(t *testing.T) {
	cases := map[string]string{
		"0::/system.slice/nginx.service\n":                                               "nginx.service",
		"0::/system.slice/system-postgresql.slice/postgresql@16-main.service\n":          "postgresql@16-main.service",
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/syncthing.service\n": "syncthing.service",
		"0::/user.slice/user-1000.slice/session-4.scope\n":                               "",
		"0::/system.slice/docker-0123456789abcdef.scope\n":                               "",
		"0::/\n":           "",
		"0::/init.scope\n": "",
		// The older layout, with systemd's own tree among the controllers.
		"12:pids:/system.slice/ssh.service\n1:name=systemd:/system.slice/ssh.service\n0::/system.slice/ssh.service\n": "ssh.service",
		"5:cpu,cpuacct:/\n1:name=systemd:/system.slice/cron.service\n":                                                "cron.service",
		// Not what was expected.
		"":                                    "",
		"garbage":                             "",
		"0::/system.slice/../etc.service/x\n": "etc.service",
		"0::/system.slice/evil\x1b[31m.service\n":        "",
		"0::/system.slice/has space.service\n":           "",
		"0::/" + strings.Repeat("a", 300) + ".service\n": "",
	}
	for text, want := range cases {
		if got := parseCgroup(text); got != want {
			t.Errorf("%q: %q, want %q", text, got, want)
		}
	}
}

func TestParseBootTime(t *testing.T) {
	if at, ok := parseBootTime("cpu  1 2 3\nintr 5\nbtime 1795000000\nprocesses 9\n"); !ok || at.Unix() != 1795000000 {
		t.Errorf("boot = %v, %v", at, ok)
	}
	for _, bad := range []string{"", "cpu 1 2 3\n", "btime soon\n", "btime -5\n", "btime 0\n", "xbtime 5\n"} {
		if _, ok := parseBootTime(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCurrent(t *testing.T) {
	f := newFakeProc(t)
	f.proc(1, "systemd", 0, 500, 1, 3000, "0::/init.scope\n")
	f.proc(2, "kswapd0", kernelThread, 100, 5, 0, "0::/\n")
	f.proc(812, "mysqld", 0, 60000, 3000, 200000, "0::/system.slice/mysql.service\n")
	f.proc(900, "nginx", 0, 2000, 3100, 5000, "0::/system.slice/nginx.service\n")
	f.proc(950, "python3", 0, 10, 99000, 90000, "0::/user.slice/user-1000.slice/session-4.scope\n")
	// Two seconds pass: mysqld uses 3 s of CPU (150%), nginx 0.1 s (5%),
	// kswapd 1 s (50%), the rest none.
	r := f.reader(2*time.Second, func() {
		f.proc(812, "mysqld", 0, 60300, 3000, 210000, "0::/system.slice/mysql.service\n")
		f.proc(900, "nginx", 0, 2010, 3100, 5000, "0::/system.slice/nginx.service\n")
		f.proc(2, "kswapd0", kernelThread, 200, 5, 0, "0::/\n")
	})
	got := r.Current(context.Background())
	data, _ := json.Marshal(got)
	started := func(tick int) string {
		return time.Unix(1795000000+int64(tick)/100, 0).UTC().Format(time.RFC3339)
	}
	wantCPU := `"by_cpu":[` +
		`{"pid":812,"name":"mysqld","user":"alice","unit":"mysql.service","cpu_percent":150,"memory_bytes":860160000,"started_at":"` + started(3000) + `"},` +
		`{"pid":2,"name":"kswapd0","user":"root","kernel":true,"cpu_percent":50,"memory_bytes":0,"started_at":"` + started(5) + `"},` +
		`{"pid":900,"name":"nginx","user":"alice","unit":"nginx.service","cpu_percent":5,"memory_bytes":20480000,"started_at":"` + started(3100) + `"}],`
	if !strings.Contains(string(data), wantCPU) {
		t.Errorf("by cpu:\n%s\nwant\n%s", data, wantCPU)
	}
	if got.ByMemory[0].PID != 812 || got.ByMemory[1].PID != 950 || got.ByMemory[2].PID != 900 || got.ByMemory[3].PID != 1 {
		t.Errorf("by memory = %+v", got.ByMemory)
	}
	// Only what used some CPU is listed as using it, and only what holds
	// memory as holding it: the kernel thread is in the first list and
	// not the second.
	if !got.Known || got.Total != 5 || got.IntervalMS != 2000 || got.Truncated || len(got.ByCPU) != 3 || len(got.ByMemory) != 4 {
		t.Errorf("list = %+v", got)
	}

	// Nothing of a command line or an environment, which sit right
	// beside what was read.
	if strings.Contains(string(data), "SECRET") || strings.Contains(string(data), "password") {
		t.Errorf("an argument got out: %s", data)
	}
}

func TestCurrentReusesAndMeasuresBetweenRequests(t *testing.T) {
	f := newFakeProc(t)
	f.proc(1, "systemd", 0, 0, 1, 10, "")
	f.proc(50, "worker", 0, 1000, 100, 10, "")
	sleeps := 0
	r := f.reader(500*time.Millisecond, nil)
	inner := r.sleep
	r.sleep = func(ctx context.Context, d time.Duration) { sleeps++; inner(ctx, d) }

	r.Current(context.Background())
	if sleeps != 1 {
		t.Fatalf("first reading slept %d times", sleeps)
	}
	// Straight away again: the same answer, with no new reading.
	f.proc(50, "worker", 0, 9999, 100, 10, "")
	if got := r.Current(context.Background()); len(got.ByCPU) != 0 || sleeps != 1 {
		t.Errorf("an answer was not reused: %+v", got.ByCPU)
	}
	// Ten seconds on: measured from the last reading to now, with no wait.
	f.now = f.now.Add(10 * time.Second)
	f.proc(50, "worker", 0, 1500, 100, 10, "")
	got := r.Current(context.Background())
	if sleeps != 1 || got.IntervalMS != 10000 || len(got.ByCPU) != 1 || got.ByCPU[0].PID != 50 || got.ByCPU[0].CPUPercent != 50 {
		t.Errorf("second reading: slept %d, %+v", sleeps, got)
	}
	// After a long quiet spell the old reading is too old to measure
	// from: two fresh ones are taken.
	f.now = f.now.Add(10 * time.Minute)
	if got := r.Current(context.Background()); sleeps != 2 || got.IntervalMS != 500 {
		t.Errorf("after a quiet spell: slept %d, interval %d", sleeps, got.IntervalMS)
	}
}

func TestCurrentProcessesComeAndGo(t *testing.T) {
	f := newFakeProc(t)
	f.proc(1, "systemd", 0, 0, 1, 10, "")
	f.proc(700, "old", 0, 90000, 50, 10, "")
	f.proc(701, "leaving", 0, 100, 60, 10, "")
	r := f.reader(time.Second, func() {
		// 700's number has passed to a new process, which has used
		// far less CPU than the old one had: that is not negative use.
		f.proc(700, "new", 0, 30, 99999, 10, "")
		os.RemoveAll(filepath.Join(f.dir, "701"))
		// 702 began inside the interval and used half a second.
		f.proc(702, "burst", 0, 50, 99990, 10, "")
	})
	got := r.Current(context.Background())
	byPID := map[int]Process{}
	for _, p := range got.ByCPU {
		byPID[p.PID] = p
	}
	if p := byPID[700]; p.Name != "new" || p.CPUPercent != 30 {
		t.Errorf("a reused process number: %+v", p)
	}
	if _, ok := byPID[701]; ok || got.Total != 3 {
		t.Errorf("a process that ended is still listed: %+v", got)
	}
	if p := byPID[702]; p.CPUPercent != 50 {
		t.Errorf("a new process: %+v", p)
	}
	// A counter that went backwards is no use at all, not a huge figure.
	f.now = f.now.Add(5 * time.Second)
	f.proc(702, "burst", 0, 10, 99990, 10, "")
	for _, p := range r.Current(context.Background()).ByCPU {
		if p.PID == 702 && p.CPUPercent != 0 {
			t.Errorf("a counter that went backwards: %+v", p)
		}
	}
}

// A system that hides other users' processes shows this one only its own.
// That is not passed off as the whole machine.
func TestCurrentHiddenProcesses(t *testing.T) {
	f := newFakeProc(t)
	f.proc(4321, "tailcoatd", 0, 10, 100, 2000, "0::/system.slice/tailcoatd.service\n")
	got := f.reader(time.Second, nil).Current(context.Background())
	data, _ := json.Marshal(got)
	if string(data) != `{"by_cpu":[],"by_memory":[],"total":0,"interval_ms":0,"processes_known":false,"truncated":false}` {
		t.Errorf("hidden processes: %s", data)
	}
	// No /proc at all.
	r := f.reader(time.Second, nil)
	r.procDir = filepath.Join(f.dir, "missing")
	if got := r.Current(context.Background()); got.Known || len(got.ByCPU) != 0 {
		t.Errorf("no /proc: %+v", got)
	}
}

func TestCurrentBounds(t *testing.T) {
	f := newFakeProc(t)
	for pid := 1; pid <= 200; pid++ {
		f.proc(pid, fmt.Sprintf("p%d", pid), 0, uint64(pid), 10, int64(pid), "")
	}
	// Things in /proc that are not processes.
	for _, name := range []string{"self/stat", "thread-self/stat", "sys/kernel/x", "0/stat", "-5/stat", "12abc/stat", "1e3/stat"} {
		f.write(name, statLine(9999, "not-a-process", 0, 999999, 0, 1, 999999))
	}
	// And processes whose files are not what they should be.
	f.write("300/stat", "nonsense")
	if err := os.MkdirAll(filepath.Join(f.dir, "301"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Every one of them uses the same CPU over the interval.
	got := f.reader(time.Second, func() {
		for pid := 1; pid <= 200; pid++ {
			f.proc(pid, fmt.Sprintf("p%d", pid), 0, uint64(pid)+10, 10, int64(pid), "")
		}
	}).Current(context.Background())
	if len(got.ByCPU) != Top || len(got.ByMemory) != Top || got.Total != 200 {
		t.Errorf("%d by cpu, %d by memory, total %d", len(got.ByCPU), len(got.ByMemory), got.Total)
	}
	if got.ByMemory[0].PID != 200 || got.ByMemory[Top-1].PID != 200-Top+1 {
		t.Errorf("by memory = %+v", got.ByMemory)
	}
	for _, p := range append(got.ByCPU, got.ByMemory...) {
		if p.Name == "not-a-process" {
			t.Fatalf("something that is not a process was listed: %+v", p)
		}
	}
	// With nothing to tell them apart, the order is still the same
	// every time.
	if got.ByCPU[0].PID != 1 || got.ByCPU[1].PID != 2 || got.ByCPU[0].CPUPercent != 10 {
		t.Errorf("ties are not in a fixed order: %+v", got.ByCPU[:2])
	}
}

// An idle machine has nothing using CPU, and the list says so by being
// empty, not by listing the first few processes at zero.
func TestCurrentIdle(t *testing.T) {
	f := newFakeProc(t)
	f.proc(1, "systemd", 0, 500, 1, 3000, "")
	f.proc(2, "kthreadd", kernelThread, 7, 2, 0, "")
	got := f.reader(time.Second, nil).Current(context.Background())
	data, _ := json.Marshal(got)
	if !got.Known || len(got.ByCPU) != 0 || len(got.ByMemory) != 1 || !strings.Contains(string(data), `"by_cpu":[]`) {
		t.Errorf("idle machine: %s", data)
	}
}

// The real /proc, wherever the tests run.
func TestCurrentOnThisMachine(t *testing.T) {
	r := NewReader()
	got := r.Current(context.Background())
	if !got.Known {
		t.Skip("this system hides other users' processes")
	}
	if got.Total < 1 || len(got.ByMemory) == 0 || got.IntervalMS < 400 {
		t.Fatalf("list = %+v", got)
	}
	self := os.Getpid()
	found := false
	for _, p := range got.ByMemory {
		if p.User == "" || p.MemoryBytes == 0 || p.CPUPercent < 0 || p.StartedAt == nil || p.StartedAt.After(time.Now().Add(time.Minute)) {
			t.Errorf("an odd entry: %+v", p)
		}
		found = found || p.PID == self
	}
	_ = found // the test binary is rarely among the heaviest
}

// The rule that keeps passwords out is that the files holding them are
// never opened. This holds the source to it.
func TestSourceNeverNamesCommandLines(t *testing.T) {
	data, err := os.ReadFile("processes.go")
	if err != nil {
		t.Fatal(err)
	}
	code := string(data)
	// Comments may speak of them; what is checked is every quoted string.
	for _, forbidden := range []string{`"cmdline"`, `"environ"`, `"cwd"`, `"exe"`, `"maps"`, `"mem"`, `"fd"`} {
		if strings.Contains(code, forbidden) {
			t.Errorf("processes.go names %s", forbidden)
		}
	}
}
