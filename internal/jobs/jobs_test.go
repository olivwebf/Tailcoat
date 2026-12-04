package jobs

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
)

var t0 = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

var testJobs = []config.Job{
	{ID: "backup", Label: "Nightly backup", Users: []string{"deploy"}, ExpectEverySeconds: 86400, KeepOutput: true},
	{ID: "sync", Label: "Sync"},
}

// newStore returns a store whose clock the test moves, and in which the
// user "deploy" has ID 1001.
func newStore(t *testing.T, path string, now *time.Time) *Store {
	t.Helper()
	s := Open(testJobs, path, quiet())
	s.now = func() time.Time { return *now }
	s.lookup = func(name string) (uint32, bool) { return 1001, name == "deploy" }
	for _, r := range s.records {
		if r.Last == nil {
			r.FirstSeen = *now
		}
	}
	return s
}

func TestRecord(t *testing.T) {
	now := t0
	s := newStore(t, "", &now)

	if st := s.Current(); len(st) != 2 || st[0].ID != "backup" || st[0].LastRun != nil || st[0].Overdue || st[0].ExpectEverySeconds != 86400 {
		t.Fatalf("before any run: %+v", st)
	}
	// The named user reports a failure.
	if err := s.Record(1001, Report{ID: "backup", DurationMS: 4200, ExitCode: 2, Output: "connecting...\nerror: disk full\n"}); err != nil {
		t.Fatal(err)
	}
	st := s.Current()[0]
	if st.LastRun == nil || st.LastRun.ExitCode != 2 || st.LastRun.DurationMS != 4200 || !st.LastRun.FinishedAt.Equal(t0) ||
		st.LastRun.Output != "connecting...\nerror: disk full\n" || st.ConsecutiveFailures != 1 || st.LastSuccessAt != nil {
		t.Errorf("after a failure: %+v %+v", st, st.LastRun)
	}
	if state := s.States()["backup"]; !state.HasRun || !state.LastFailed || state.Overdue {
		t.Errorf("state = %+v", state)
	}
	now = now.Add(time.Hour)
	s.Record(0, Report{ID: "backup", ExitCode: 1}) // root may always report
	now = now.Add(time.Hour)
	if err := s.Record(1001, Report{ID: "backup", DurationMS: 9000, ExitCode: 0}); err != nil {
		t.Fatal(err)
	}
	st = s.Current()[0]
	if st.ConsecutiveFailures != 0 || st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(now) || st.LastRun.ExitCode != 0 {
		t.Errorf("after a success: %+v", st)
	}

	// Output is kept only for a job that asks for it.
	s.Record(0, Report{ID: "sync", ExitCode: 0, Output: "password=hunter2"})
	if got := s.Current()[1].LastRun.Output; got != "" {
		t.Errorf("output kept for a job that did not ask: %q", got)
	}
	// It is the end that is kept, and it is made safe to show.
	long := strings.Repeat("a", 5000) + "\x1b[2Jthe end é\xff"
	s.Record(0, Report{ID: "backup", ExitCode: 1, Output: long})
	out := s.Current()[0].LastRun.Output
	if len(out) > MaxOutput+8 || !strings.HasSuffix(out, "the end é�") || strings.ContainsRune(out, 0x1b) {
		t.Errorf("stored output: %d bytes ending %q", len(out), out[len(out)-20:])
	}
}

func TestRecordRefuses(t *testing.T) {
	now := t0
	s := newStore(t, "", &now)
	cases := map[string]struct {
		uid  uint32
		rep  Report
		want error
	}{
		"unknown job":          {0, Report{ID: "nope"}, ErrUnknownJob},
		"empty id":             {0, Report{}, ErrUnknownJob},
		"id with a path":       {0, Report{ID: "../backup"}, ErrUnknownJob},
		"a user not named":     {1002, Report{ID: "backup"}, ErrNotAllowed},
		"job with no users":    {1001, Report{ID: "sync"}, ErrNotAllowed},
		"the agent's own user": {65534, Report{ID: "backup"}, ErrNotAllowed},
		"negative duration":    {0, Report{ID: "backup", DurationMS: -1}, ErrBadReport},
		"absurd duration":      {0, Report{ID: "backup", DurationMS: 1 << 60}, ErrBadReport},
		"exit code too high":   {0, Report{ID: "backup", ExitCode: 256}, ErrBadReport},
		"exit code too low":    {0, Report{ID: "backup", ExitCode: -2}, ErrBadReport},
	}
	for name, c := range cases {
		if err := s.Record(c.uid, c.rep); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if st := s.Current(); st[0].LastRun != nil || st[1].LastRun != nil {
		t.Errorf("a refused report was stored: %+v", st)
	}
	// One user cannot report without limit, and cannot use up another's
	// allowance.
	s2 := newStore(t, "", &now)
	var last error
	for i := 0; i < reportsPerMinute+5; i++ {
		last = s2.Record(1001, Report{ID: "backup"})
	}
	if !errors.Is(last, ErrTooMany) {
		t.Errorf("after %d reports: %v", reportsPerMinute+5, last)
	}
	if err := s2.Record(0, Report{ID: "backup"}); err != nil {
		t.Errorf("another user was limited too: %v", err)
	}
	now = now.Add(61 * time.Second)
	if err := s2.Record(1001, Report{ID: "backup"}); err != nil {
		t.Errorf("a minute later: %v", err)
	}
}

func TestOverdue(t *testing.T) {
	now := t0
	s := newStore(t, "", &now)
	check := func(after time.Duration, want bool, why string) {
		t.Helper()
		now = t0.Add(after)
		if got := s.Current()[0].Overdue; got != want {
			t.Errorf("%s: overdue = %v", why, got)
		}
		if got := s.States()["backup"].Overdue; got != want {
			t.Errorf("%s: state overdue = %v", why, got)
		}
	}
	// Never run: it is given one interval, and a tenth more, from when
	// the agent first knew of it.
	check(24*time.Hour, false, "a day after first seen")
	check(26*time.Hour, false, "within the allowance")
	check(27*time.Hour, true, "past the allowance, never having run")
	// It runs. The clock starts again from that run, whether it worked
	// or not: a failed run is a failure, not a missed one.
	s.Record(0, Report{ID: "backup", ExitCode: 1})
	check(27*time.Hour, false, "just after a run")
	check(27*time.Hour+26*time.Hour, false, "within the allowance of the run")
	check(27*time.Hour+27*time.Hour, true, "a day and a bit after the last run")
	// A job with no interval is never overdue.
	if s.Current()[1].Overdue || s.States()["sync"].Overdue {
		t.Error("a job with no expected interval is overdue")
	}
}

func TestResultsSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	now := t0
	s := newStore(t, path, &now)
	s.Record(0, Report{ID: "backup", DurationMS: 5, ExitCode: 3, Output: "boom"})
	if err := s.SaveIfChanged(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("saved file: %v %v", info, err)
	}
	now = now.Add(time.Hour)
	again := newStore(t, path, &now)
	st := again.Current()[0]
	if st.LastRun == nil || st.LastRun.ExitCode != 3 || st.LastRun.Output != "boom" || st.ConsecutiveFailures != 1 || !st.LastRun.FinishedAt.Equal(t0) {
		t.Errorf("after a restart: %+v", st)
	}
	// A damaged file, or one with things this agent would not write,
	// costs the results and nothing more.
	for _, content := range []string{
		"{broken", `{"version":7,"jobs":{}}`,
		`{"version":1,"jobs":{"backup":null}}`,
		`{"version":1,"jobs":{"backup":{"first_seen":"2026-11-24T12:00:00Z","last":{"finished_at":"2026-11-24T12:00:00Z","duration_ms":1,"exit_code":0,"output":"` + strings.Repeat("x", MaxOutput+1) + `"}}}}`,
		`{"version":1,"jobs":{"backup":{"first_seen":"2026-11-24T12:00:00Z","last":{"finished_at":"2026-11-24T12:00:00Z","duration_ms":1,"exit_code":0,"output":"a\u001b[2J"}}}}`,
		`{"version":1,"jobs":{"removed-job":{"first_seen":"2026-11-24T12:00:00Z"}}}`,
	} {
		os.WriteFile(path, []byte(content), 0o600)
		got := newStore(t, path, &now).Current()
		if len(got) != 2 || got[0].LastRun != nil {
			t.Errorf("after loading %.40q: %+v", content, got)
		}
	}
}

func TestReportsOverTheSocket(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "jobs.sock")
	now := t0
	s := newStore(t, "", &now)
	// Whoever runs the tests is "deploy" here.
	me := uint32(os.Getuid())
	s.lookup = func(name string) (uint32, bool) { return me, name == "deploy" }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, socket) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if info, err := os.Stat(socket); err != nil || info.Mode().Perm() != 0o666 {
		t.Fatalf("socket: %v %v", info, err)
	}

	if err := Send(socket, Report{ID: "backup", DurationMS: 1500, ExitCode: 0, Output: "done\n"}); err != nil {
		t.Fatal(err)
	}
	if st := s.Current()[0]; st.LastRun == nil || st.LastRun.DurationMS != 1500 || st.LastRun.Output != "done\n" {
		t.Errorf("after a report: %+v", st)
	}
	// A refusal comes back to the wrapper in words the owner can act on.
	if err := Send(socket, Report{ID: "nope"}); err == nil || !strings.Contains(err.Error(), "[[jobs]]") {
		t.Errorf("unknown job: %v", err)
	}
	if me != 0 {
		if err := Send(socket, Report{ID: "sync"}); err == nil || !strings.Contains(err.Error(), "users") {
			t.Errorf("a job this user is not named for: %v", err)
		}
	}

	// Things that are not reports.
	raw := func(payload string) string {
		conn, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.Write([]byte(payload))
		conn.SetReadDeadline(time.Now().Add(7 * time.Second))
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		return string(buf[:n])
	}
	for name, payload := range map[string]string{
		"not JSON":       "hello\n",
		"an extra field": `{"id":"backup","exit_code":0,"finished_at":"1999-01-01T00:00:00Z"}` + "\n",
		"a command":      `{"id":"backup","run":["/bin/sh"]}` + "\n",
		"two objects":    `{"id":"backup"}{"id":"sync"}` + "\n",
		"oversized":      `{"id":"backup","output":"` + strings.Repeat("x", maxReport) + `"}` + "\n",
	} {
		before := s.Current()[0].LastRun.FinishedAt
		reply := raw(payload)
		if name == "two objects" {
			// The first object is a valid report; what follows is ignored.
			continue
		}
		if strings.Contains(reply, `"ok":true`) {
			t.Errorf("%s: accepted: %s", name, reply)
		}
		if !s.Current()[0].LastRun.FinishedAt.Equal(before) {
			t.Errorf("%s: changed the stored result", name)
		}
	}
	// No agent listening.
	if err := Send(filepath.Join(dir, "absent.sock"), Report{ID: "backup"}); err == nil || !strings.Contains(err.Error(), "tailcoatd") {
		t.Errorf("with no agent: %v", err)
	}
}

// Anyone can reach the socket, under as many user numbers as they can
// borrow. Reports from users no job names leave nothing behind, so they
// cannot push out an honest user's count and give a limited user a fresh
// allowance.
func TestManyStrangersDoNotResetTheLimit(t *testing.T) {
	now := t0
	s := newStore(t, "", &now)
	var last error
	for i := 0; i < reportsPerMinute+1; i++ {
		last = s.Record(1001, Report{ID: "backup"})
	}
	if !errors.Is(last, ErrTooMany) {
		t.Fatalf("after %d reports: %v", reportsPerMinute+1, last)
	}
	for uid := uint32(100000); uid < 105000; uid++ {
		if err := s.Record(uid, Report{ID: "backup"}); !errors.Is(err, ErrNotAllowed) {
			t.Fatalf("a stranger's report: %v", err)
		}
		if err := s.Record(uid, Report{ID: "nope"}); !errors.Is(err, ErrUnknownJob) {
			t.Fatalf("a stranger's report for no job: %v", err)
		}
	}
	if err := s.Record(1001, Report{ID: "backup"}); !errors.Is(err, ErrTooMany) {
		t.Errorf("the limit was forgotten after strangers reported: %v", err)
	}
	if n := len(s.recent); n > 2 {
		t.Errorf("the store remembers %d users", n)
	}
}

// One user cannot hold every place at the job socket, and connections that
// send nothing do not stop a real report getting through.
func TestJobSocketConnectionsAreBounded(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "jobs.sock")
	now := t0
	s := newStore(t, "", &now)
	me := uint32(os.Getuid())
	s.lookup = func(name string) (uint32, bool) { return me, name == "deploy" }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, socket) }()
	t.Cleanup(func() { cancel(); <-done })
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}

	var idle []net.Conn
	defer func() {
		for _, c := range idle {
			c.Close()
		}
	}()
	for i := 0; i < maxReportConnsPerUser; i++ {
		c, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, c)
	}
	time.Sleep(100 * time.Millisecond)
	// One more from the same user is closed at once, unanswered.
	extra, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := extra.Read(make([]byte, 16)); err == nil || n != 0 {
		t.Errorf("a connection over the limit was kept: %d bytes, %v", n, err)
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Error("a connection over the limit was left open")
	}
	// The socket is still served once there is room.
	for _, c := range idle {
		c.Close()
	}
	idle = nil
	deadline = time.Now().Add(3 * time.Second)
	for {
		err := Send(socket, Report{ID: "backup"})
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no report got through after the idle connections closed: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Anyone on the machine can connect to the job socket, under as many user
// numbers as they can borrow. They must not be able to take every
// connection: a job that failed would then have nowhere to say so.
func TestStrangersCannotCrowdOutJobReports(t *testing.T) {
	now := t0
	s := newStore(t, "", &now)
	if !s.reports(0) || !s.reports(1001) || s.reports(1002) {
		t.Fatalf("reports: root %v, deploy %v, another %v", s.reports(0), s.reports(1001), s.reports(1002))
	}

	slots := reportSlots{perUser: map[uint32]int{}}
	taken := 0
	for uid := uint32(100000); uid < 101000; uid++ {
		for slots.take(uid, !s.reports(uid)) {
			taken++
		}
	}
	if taken != maxStrangerConns {
		t.Fatalf("strangers hold %d connections, want %d", taken, maxStrangerConns)
	}
	for _, uid := range []uint32{0, 1001} {
		for i := 0; i < maxReportConnsPerUser; i++ {
			if !slots.take(uid, !s.reports(uid)) {
				t.Fatalf("user %d was turned away on connection %d", uid, i)
			}
		}
		if slots.take(uid, false) {
			t.Errorf("user %d went over its share", uid)
		}
	}
	// What is given back can be taken again, and nothing is left counted.
	slots.give(100000, true)
	if !slots.take(100999, true) {
		t.Error("a stranger's place was not given back")
	}
	if slots.total != maxStrangerConns+2*maxReportConnsPerUser {
		t.Errorf("total = %d", slots.total)
	}
}
