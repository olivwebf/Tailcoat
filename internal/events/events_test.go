package events

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/services"
)

var t0 = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func kinds(p Page) string {
	var out []string
	for _, e := range p.Events {
		out = append(out, e.Kind)
	}
	return strings.Join(out, " ")
}

func TestLogNumbersAndPages(t *testing.T) {
	l := NewLog()
	if p := l.After(0, 10); len(p.Events) != 0 || p.LatestSeq != 0 || p.Events == nil || !logIDPattern.MatchString(p.LogID) {
		t.Fatalf("empty record: %+v", p)
	}
	for i := 1; i <= 7; i++ {
		l.Add(Event{Time: t0.Add(time.Duration(i) * time.Minute), Kind: KindAgentStarted, Severity: Info, Unit: fmt.Sprint(i)})
	}
	p := l.After(0, 100)
	if len(p.Events) != 7 || p.Events[0].Seq != 1 || p.Events[6].Seq != 7 || p.OldestSeq != 1 || p.LatestSeq != 7 || p.More {
		t.Fatalf("all: %+v", p)
	}
	p = l.After(5, 100)
	if len(p.Events) != 2 || p.Events[0].Seq != 6 {
		t.Errorf("after 5: %+v", p.Events)
	}
	p = l.After(2, 3)
	if len(p.Events) != 3 || p.Events[0].Seq != 3 || p.Events[2].Seq != 5 || !p.More {
		t.Errorf("after 2, limit 3: %+v more=%v", p.Events, p.More)
	}
	// Up to date, and ahead of the record (a number from an older one).
	if p := l.After(7, 10); len(p.Events) != 0 || p.LatestSeq != 7 {
		t.Errorf("after the latest: %+v", p)
	}
	if p := l.After(1<<63, 10); len(p.Events) != 0 {
		t.Errorf("after a number never given out: %+v", p.Events)
	}
	if p := l.Latest(3); len(p.Events) != 3 || p.Events[0].Seq != 5 || p.Events[2].Seq != 7 {
		t.Errorf("latest 3: %+v", p.Events)
	}
	if p := l.Latest(50); len(p.Events) != 7 {
		t.Errorf("latest 50: %d events", len(p.Events))
	}
}

func TestLogKeepsOnlyTheNewest(t *testing.T) {
	l := NewLog()
	for i := 0; i < MaxEvents+25; i++ {
		l.Add(Event{Time: t0, Kind: KindAgentStarted})
	}
	p := l.After(0, MaxEvents*2)
	if len(p.Events) != MaxEvents || p.OldestSeq != 26 || p.LatestSeq != MaxEvents+25 {
		t.Errorf("%d events, oldest %d, latest %d", len(p.Events), p.OldestSeq, p.LatestSeq)
	}
	// A client that last saw event 10 can tell it missed some: the
	// oldest kept is well past 11.
	if p := l.After(10, 5); p.Events[0].Seq != 26 || p.OldestSeq <= 11 {
		t.Errorf("after 10: first %d, oldest %d", p.Events[0].Seq, p.OldestSeq)
	}
}

func TestAddCleansText(t *testing.T) {
	l := NewLog()
	l.Add(Event{Time: t0, Kind: KindActionRun, Node: "Phone\x1b[2J\nline two", Unit: strings.Repeat("é", 200), Outcome: "bad\xffbytes"})
	e := l.After(0, 1).Events[0]
	if strings.ContainsAny(e.Node, "\x1b\n") || !strings.HasPrefix(e.Node, "Phone") {
		t.Errorf("device name = %q", e.Node)
	}
	if len(e.Unit) > maxField || strings.Contains(e.Unit, "�") {
		t.Errorf("unit is %d bytes: %q", len(e.Unit), e.Unit)
	}
	if strings.Contains(e.Outcome, "\xff") {
		t.Errorf("outcome = %q", e.Outcome)
	}
}

func TestSaveAndLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	l := NewLog()
	if err := l.SaveIfChanged(path, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("an unchanged record was saved")
	}
	l.Add(Event{Time: t0, Kind: KindServiceChanged, Severity: Error, Unit: "web.service", From: "active", To: "failed"})
	l.Add(Event{Time: t0.Add(time.Minute), Kind: KindActionRun, Severity: Info, ActionID: "restart-web", Outcome: "succeeded", Login: "alice@example.com", Node: "Phone", DurationMS: 812})
	l.SetBaseline(Baseline{BootID: "abc", AuditInode: 42, AuditOffset: 1000})
	if err := l.SaveIfChanged(path, t0); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("saved file: %v %v", info, err)
	}
	back, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	a, b := l.After(0, 10), back.After(0, 10)
	if a.LogID != b.LogID || len(b.Events) != 2 || fmt.Sprint(a.Events) != fmt.Sprint(b.Events) {
		t.Errorf("before %+v\nafter  %+v", a, b)
	}
	if base := back.Baseline(); base.BootID != "abc" || base.AuditInode != 42 || base.AuditOffset != 1000 {
		t.Errorf("baseline = %+v", base)
	}
	// Numbering carries on; nothing is reused.
	back.Add(Event{Time: t0, Kind: KindAgentStarted})
	if p := back.After(2, 10); len(p.Events) != 1 || p.Events[0].Seq != 3 {
		t.Errorf("after a reload the next event is %+v", p.Events)
	}

	// A save that fails is tried again next time.
	l.Add(Event{Time: t0, Kind: KindAgentStarted})
	if err := l.SaveIfChanged(filepath.Join(t.TempDir(), "missing", FileName), t0); err == nil {
		t.Fatal("saved into a directory that does not exist")
	}
	if err := l.SaveIfChanged(path, t0); err != nil {
		t.Fatal(err)
	}
	if back, _ := Load(path); len(back.After(0, 10).Events) != 3 {
		t.Error("the event from the failed save was never written")
	}
}

func TestLoadRejectsWhatItDoesNotExpect(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	if _, err := Load(path); err != ErrNoFile {
		t.Fatalf("missing file: %v", err)
	}
	ev := func(seq int) string {
		return fmt.Sprintf(`{"seq":%d,"time":"2026-11-24T12:00:00Z","kind":"agent.started","severity":"info"}`, seq)
	}
	file := func(version int, id string, next int, events string) string {
		return fmt.Sprintf(`{"version":%d,"saved_at":"2026-11-24T12:00:00Z","log_id":%q,"next_seq":%d,"events":[%s],"baseline":{}}`, version, id, next, events)
	}
	const id = "0123456789abcdef"
	good := file(1, id, 3, ev(1)+","+ev(2))
	os.WriteFile(path, []byte(good), 0o600)
	if _, err := Load(path); err != nil {
		t.Fatalf("a good file was rejected: %v", err)
	}
	var many []string
	for i := 1; i <= MaxEvents+1; i++ {
		many = append(many, ev(i))
	}
	bad := map[string]string{
		"not JSON":           "{broken",
		"another version":    file(2, id, 3, ev(1)),
		"bad log id":         file(1, "../../etc", 3, ev(1)),
		"no next number":     file(1, id, 0, ""),
		"out of order":       file(1, id, 5, ev(2)+","+ev(1)),
		"repeated number":    file(1, id, 5, ev(2)+","+ev(2)),
		"number not issued":  file(1, id, 2, ev(1)+","+ev(2)),
		"too many events":    file(1, id, MaxEvents+5, strings.Join(many, ",")),
		"control characters": file(1, id, 3, `{"seq":1,"time":"2026-11-24T12:00:00Z","kind":"agent.started","node":"a\u001b[2J"}`),
		"overlong text":      file(1, id, 3, `{"seq":1,"time":"2026-11-24T12:00:00Z","kind":"agent.started","unit":"`+strings.Repeat("x", maxField+1)+`"}`),
		"no kind":            file(1, id, 3, `{"seq":1,"time":"2026-11-24T12:00:00Z"}`),
		"no time":            file(1, id, 3, `{"seq":1,"kind":"agent.started"}`),
		"negative offset":    strings.Replace(good, `"baseline":{}`, `"baseline":{"audit_offset":-5}`, 1),
	}
	for name, content := range bad {
		os.WriteFile(path, []byte(content), 0o600)
		if _, err := Load(path); err == nil || err == ErrNoFile {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), dir) {
			t.Errorf("%s: the error names the path: %v", name, err)
		}
	}
	// A record kept by the app-era agent holds pairing and terminal
	// events. They are dropped and the rest is kept.
	old := file(1, id, 5, ev(1)+`,{"seq":2,"time":"2026-11-24T12:00:00Z","kind":"device.paired","device_name":"Phone"}`+
		`,{"seq":3,"time":"2026-11-24T12:00:00Z","kind":"terminal.certificate","outcome":"issued"},`+ev(4))
	old = strings.Replace(old, `"baseline":{}`, `"baseline":{"devices":{"d_1":{"name":"Phone","role":"operator"}},"audit_inode":7}`, 1)
	os.WriteFile(path, []byte(old), 0o600)
	if l, err := Load(path); err != nil {
		t.Errorf("an app-era record was rejected: %v", err)
	} else if p := l.After(0, 10); len(p.Events) != 2 || p.Events[0].Seq != 1 || p.Events[1].Seq != 4 || l.Baseline().AuditInode != 7 {
		t.Errorf("an app-era record = %+v, baseline %+v", p.Events, l.Baseline())
	}
	os.WriteFile(path, []byte(strings.Repeat(" ", maxFileSize+1)), 0o600)
	if _, err := Load(path); err == nil {
		t.Error("an oversized file was read")
	}
	os.Remove(path)
	target := filepath.Join(dir, "elsewhere")
	os.WriteFile(target, []byte(good), 0o600)
	os.Symlink(target, path)
	if _, err := Load(path); err == nil || err == ErrNoFile {
		t.Errorf("a symbolic link: %v", err)
	}
	// Open never fails: a bad file gives a new record.
	if l := Open(path, quiet()); l == nil || len(l.After(0, 1).Events) != 0 {
		t.Error("Open did not start afresh")
	}
}

// fakeProc writes the two /proc files the boot check reads.
func fakeProc(t *testing.T, bootID, uptime string) string {
	t.Helper()
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "sys/kernel/random"), 0o755)
	os.WriteFile(filepath.Join(dir, "sys/kernel/random/boot_id"), []byte(bootID+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "uptime"), []byte(uptime+" 100.00\n"), 0o644)
	return dir
}

func TestStartRecordsABootOnce(t *testing.T) {
	l := NewLog()
	now := t0
	m := &Monitor{Log: l, AgentVersion: "1.2.3", ProcDir: fakeProc(t, "boot-one", "600.00"), Logger: quiet(), Now: func() time.Time { return now }}
	m.Start()
	p := l.After(0, 10)
	if kinds(p) != "system.booted agent.started" {
		t.Fatalf("first start: %s", kinds(p))
	}
	if want := t0.Add(-600 * time.Second); !p.Events[0].Time.Equal(want) {
		t.Errorf("boot time = %v, want %v", p.Events[0].Time, want)
	}
	if p.Events[1].AgentVersion != "1.2.3" || !p.Events[1].Time.Equal(t0) {
		t.Errorf("start event = %+v", p.Events[1])
	}

	// The agent restarts in the same boot: no second boot event.
	now = t0.Add(time.Hour)
	m.Start()
	if got := kinds(l.After(2, 10)); got != "agent.started" {
		t.Errorf("restart in the same boot: %s", got)
	}
	// The machine reboots.
	m.ProcDir = fakeProc(t, "boot-two", "30.00")
	now = t0.Add(2 * time.Hour)
	m.Start()
	if got := kinds(l.After(3, 10)); got != "system.booted agent.started" {
		t.Errorf("after a reboot: %s", got)
	}
	// No /proc, or nonsense in it, is not fatal.
	m.ProcDir = filepath.Join(t.TempDir(), "absent")
	m.Start()
	m.ProcDir = fakeProc(t, "boot-three", "not-a-number")
	m.Start()
	p = l.After(5, 10)
	if kinds(p) != "agent.started system.booted agent.started" || !p.Events[1].Time.Equal(now) {
		t.Errorf("with a broken /proc: %s", kinds(p))
	}
}

type fakeServices struct {
	states map[string]string
	since  *time.Time
	err    error
}

func (f *fakeServices) Statuses(context.Context) ([]services.Status, error) {
	if f.err != nil {
		return nil, f.err
	}
	var out []services.Status
	for _, unit := range []string{"web.service", "db.service"} {
		out = append(out, services.Status{Unit: unit, ActiveState: f.states[unit], Since: f.since})
	}
	return out, nil
}

func TestServiceChanges(t *testing.T) {
	l := NewLog()
	src := &fakeServices{states: map[string]string{"web.service": "active", "db.service": "active"}}
	m := &Monitor{Log: l, Services: src, Logger: quiet(), Now: func() time.Time { return t0 }}
	check := func() { m.Check(context.Background(), true) }

	check() // first sight
	if n := len(l.After(0, 10).Events); n != 0 {
		t.Fatalf("%d events on first sight of the services", n)
	}
	// Without the services flag nothing is read.
	src.states["web.service"] = "failed"
	m.Check(context.Background(), false)
	if n := len(l.After(0, 10).Events); n != 0 {
		t.Fatal("services were read when they were not due")
	}
	when := t0.Add(-20 * time.Second)
	src.since = &when
	check()
	p := l.After(0, 10)
	if kinds(p) != "service.changed" {
		t.Fatalf("after a failure: %s", kinds(p))
	}
	if e := p.Events[0]; e.Unit != "web.service" || e.From != "active" || e.To != "failed" || e.Severity != Error || !e.Time.Equal(when) {
		t.Errorf("failure event = %+v", e)
	}

	// A restart seen part way through: the states in between are not
	// events, and ending where it began is not one either.
	src.since = nil
	for _, state := range []string{"deactivating", "activating", "reloading", "failed"} {
		src.states["web.service"] = state
		check()
	}
	if n := len(l.After(1, 10).Events); n != 0 {
		t.Errorf("%d events from transitional states: %+v", n, l.After(1, 10).Events)
	}
	src.states["web.service"] = "activating"
	check()
	src.states["web.service"] = "active"
	check()
	if p := l.After(1, 10); kinds(p) != "service.changed" || p.Events[0].From != "failed" || p.Events[0].To != "active" || p.Events[0].Severity != Info {
		t.Errorf("after recovery: %+v", p.Events)
	}
	// Stopped on purpose or not, a service that was running and is not
	// is a warning.
	src.states["db.service"] = "inactive"
	check()
	if p := l.After(2, 10); kinds(p) != "service.changed" || p.Events[0].Unit != "db.service" || p.Events[0].Severity != Warning {
		t.Errorf("after a stop: %+v", p.Events)
	}
	// systemctl failing is not every service changing.
	src.err = errors.New("systemctl: not found")
	check()
	src.err = nil
	check()
	if n := len(l.After(3, 10).Events); n != 0 {
		t.Errorf("%d events after systemctl failed and recovered", n)
	}
}

func TestActionRunsFromTheAuditLog(t *testing.T) {
	dir := t.TempDir()
	audit := filepath.Join(dir, "audit.log")
	appendLines := func(lines ...string) {
		t.Helper()
		f, err := os.OpenFile(audit, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		for _, line := range lines {
			f.WriteString(line)
		}
	}
	run := func(at time.Time, outcome string) string {
		return fmt.Sprintf(`{"time":%q,"event":"run","login":"alice@example.com","node":"Phone","action_id":"restart-web","kind":"systemd.restart","unit":"web.service","outcome":%q,"reason":"secret detail","duration_ms":812}`+"\n",
			at.Format(time.RFC3339), outcome)
	}
	l := NewLog()
	m := &Monitor{Log: l, AuditPath: audit, Logger: quiet(), Now: func() time.Time { return t0 }}
	check := func() { m.Check(context.Background(), false) }

	// A log that was already there when the agent first looked: what it
	// holds is history.
	appendLines(run(t0.Add(-time.Hour), "succeeded"))
	check()
	if n := len(l.After(0, 10).Events); n != 0 {
		t.Fatalf("%d events from what the log held before the record began", n)
	}

	appendLines(
		run(t0, "succeeded"),
		run(t0.Add(time.Minute), "running"),
		`{"time":"2026-11-24T12:01:30Z","event":"challenge","outcome":"refused","reason":"unknown action"}`+"\n",
		`{"time":"2026-11-24T12:01:40Z","event":"status","outcome":"refused"}`+"\n",
		"not json at all\n",
		strings.Repeat("x", maxAuditLine+10)+"\n",
		run(t0.Add(2*time.Minute), "failed"),
		run(t0.Add(3*time.Minute), "timeout"),
		run(t0.Add(4*time.Minute), "exploded"),
	)
	// A line the helper has only half written is left for next time.
	half := run(t0.Add(5*time.Minute), "succeeded")
	appendLines(half[:40])
	check()
	p := l.After(0, 20)
	if len(p.Events) != 3 {
		t.Fatalf("%d events: %+v", len(p.Events), p.Events)
	}
	for i, want := range []struct{ outcome, sev string }{{"succeeded", Info}, {"failed", Warning}, {"timeout", Warning}} {
		e := p.Events[i]
		if e.Kind != KindActionRun || e.Outcome != want.outcome || e.Severity != want.sev || e.ActionID != "restart-web" || e.Node != "Phone" || e.Login != "alice@example.com" || e.DurationMS != 812 {
			t.Errorf("event %d = %+v", i, e)
		}
	}
	if !p.Events[0].Time.Equal(t0) {
		t.Errorf("the event's time is %v, not the run's", p.Events[0].Time)
	}
	appendLines(half[40:])
	check()
	if p := l.After(3, 10); len(p.Events) != 1 || p.Events[0].Outcome != "succeeded" || !p.Events[0].Time.Equal(t0.Add(5*time.Minute)) {
		t.Errorf("the completed line: %+v", p.Events)
	}
	check()
	if n := len(l.After(4, 10).Events); n != 0 {
		t.Errorf("%d events read twice", n)
	}

	// Repeated refusals are one event until ten quiet minutes pass.
	for i := 0; i < 50; i++ {
		appendLines(run(t0.Add(10*time.Minute+time.Duration(i)*time.Second), "refused"))
	}
	check()
	if p := l.After(4, 100); len(p.Events) != 1 || p.Events[0].Outcome != "refused" {
		t.Errorf("50 refusals became %d events", len(p.Events))
	}
	appendLines(run(t0.Add(30*time.Minute), "refused"))
	check()
	if n := len(l.After(5, 100).Events); n != 1 {
		t.Errorf("a refusal twenty minutes later: %d events", n)
	}

	// A refused run that names no action, and the entries a run begins
	// with or that stand for a flood, are not events.
	appendLines(
		`{"time":"2026-11-24T12:35:00Z","event":"run","login":"alice@example.com","outcome":"refused","reason":"cancel: nothing scheduled"}`+"\n",
		`{"time":"2026-11-24T12:35:01Z","event":"run","login":"alice@example.com","action_id":"restart-web","outcome":"started"}`+"\n",
		`{"time":"2026-11-24T12:35:02Z","event":"audit","outcome":"suppressed","reason":"470 more refused requests were not recorded one by one"}`+"\n",
		`{"time":"2026-11-24T12:35:03Z","event":"request","outcome":"refused","reason":"too many connections at once"}`+"\n",
	)
	check()
	if p := l.After(6, 100); len(p.Events) != 0 {
		t.Errorf("entries that are not events became events: %+v", p.Events)
	}

	// A reboot asked for, called off, and asked for again: each is on
	// the timeline, the asking as a warning.
	appendLines(run(t0.Add(40*time.Minute), "scheduled"), run(t0.Add(41*time.Minute), "cancelled"), run(t0.Add(42*time.Minute), "scheduled"))
	check()
	power := l.After(6, 100).Events
	if len(power) != 3 || power[0].Outcome != "scheduled" || power[0].Severity != Warning || power[1].Outcome != "cancelled" || power[1].Severity != Info {
		t.Errorf("power events = %+v", power)
	}

	// The log is rotated: a new file is read from its start.
	os.Rename(audit, audit+".1")
	appendLines(run(t0.Add(time.Hour), "succeeded"))
	check()
	if p := l.After(9, 10); len(p.Events) != 1 || !p.Events[0].Time.Equal(t0.Add(time.Hour)) {
		t.Errorf("after rotation: %+v", p.Events)
	}

	// The position survives a restart: nothing is recorded twice.
	path := filepath.Join(dir, FileName)
	if err := l.SaveIfChanged(path, t0); err != nil {
		t.Fatal(err)
	}
	reloaded, _ := Load(path)
	(&Monitor{Log: reloaded, AuditPath: audit, Logger: quiet(), Now: func() time.Time { return t0 }}).Check(context.Background(), false)
	if a, b := l.After(0, 100), reloaded.After(0, 100); len(a.Events) != len(b.Events) {
		t.Errorf("after a restart there are %d events, were %d", len(b.Events), len(a.Events))
	}
	// Nothing from the audit entry's reason reaches an event.
	if strings.Contains(fmt.Sprint(l.After(0, 100).Events), "secret detail") {
		t.Error("an audit entry's reason was copied into an event")
	}

	// A symbolic link in place of the log is not followed.
	os.Remove(audit)
	other := filepath.Join(dir, "other")
	os.WriteFile(other, []byte(run(t0.Add(2*time.Hour), "succeeded")), 0o644)
	os.Symlink(other, audit)
	before := l.After(0, 100).LatestSeq
	check()
	if l.After(0, 100).LatestSeq != before {
		t.Error("read the audit log through a symbolic link")
	}
}

func TestRunRecordsTheStartAndSavesOnExit(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	m := &Monitor{Log: Open(path, quiet()), Path: path, AgentVersion: "9.9.9", Logger: quiet()}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the monitor did not stop")
	}
	back, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if p := back.After(0, 10); kinds(p) != "agent.started" || p.Events[0].AgentVersion != "9.9.9" {
		t.Errorf("saved record: %+v", p.Events)
	}
}

type fakeContainers struct {
	states map[string]string
	err    error
}

func (f *fakeContainers) ContainerStates(context.Context) (map[string]string, error) {
	return f.states, f.err
}

func TestContainerChanges(t *testing.T) {
	l := NewLog()
	src := &fakeContainers{states: map[string]string{"web": "running", "db": "running"}}
	m := &Monitor{Log: l, Containers: src, Logger: quiet(), Now: func() time.Time { return t0 }}
	check := func() { m.Check(context.Background(), true) }

	check()
	if n := len(l.After(0, 10).Events); n != 0 {
		t.Fatalf("%d events on first sight of the containers", n)
	}
	src.states["web"] = "exited"
	check()
	p := l.After(0, 10)
	if kinds(p) != "container.changed" || p.Events[0].Container != "web" || p.Events[0].From != "running" || p.Events[0].To != "exited" || p.Events[0].Severity != Warning {
		t.Fatalf("after a stop: %+v", p.Events)
	}
	// Restarting is on the way somewhere; ending up running is the event.
	src.states["web"] = "restarting"
	check()
	src.states["web"] = "running"
	check()
	if p := l.After(1, 10); kinds(p) != "container.changed" || p.Events[0].To != "running" || p.Events[0].Severity != Info {
		t.Errorf("after it came back: %+v", p.Events)
	}
	// Compose replaces a container: it goes and a new one of the same
	// name appears. Neither is an event. A brand new container is not
	// one either.
	delete(src.states, "db")
	check()
	src.states["db"] = "running"
	src.states["cache"] = "running"
	check()
	// Docker cannot be asked: nothing changed.
	src.err = errors.New("down")
	check()
	src.err = nil
	check()
	if n := len(l.After(2, 10).Events); n != 0 {
		t.Errorf("%d events from containers coming and going: %s", n, kinds(l.After(2, 10)))
	}
	src.states["cache"] = "dead"
	check()
	if p := l.After(2, 10); len(p.Events) != 1 || p.Events[0].Severity != Error {
		t.Errorf("a dead container: %+v", p.Events)
	}
}

// On a new install the agent starts before the helper has ever written its
// log. The first things the helper records must not be lost for that.
func TestAuditLogThatAppearsLater(t *testing.T) {
	dir := t.TempDir()
	audit := filepath.Join(dir, "audit.log")
	line := func(at time.Time, outcome string) string {
		return fmt.Sprintf(`{"time":%q,"event":"run","login":"alice@example.com","node":"Phone","action_id":"restart-web","outcome":%q}`+"\n", at.Format(time.RFC3339), outcome)
	}
	l := NewLog()
	now := t0
	m := &Monitor{Log: l, AuditPath: audit, Logger: quiet(), Now: func() time.Time { return now }}
	m.Check(context.Background(), false) // no log yet
	now = t0.Add(10 * time.Second)
	m.Check(context.Background(), false) // still none
	// The helper starts, and is used at once, between two looks. A line
	// dated before the agent began looking is among them: a file moved
	// into place from elsewhere.
	if err := os.WriteFile(audit, []byte(line(t0.Add(-time.Hour), "succeeded")+line(t0.Add(12*time.Second), "succeeded")+line(t0.Add(13*time.Second), "failed")), 0o640); err != nil {
		t.Fatal(err)
	}
	now = t0.Add(20 * time.Second)
	m.Check(context.Background(), false)
	got := l.After(0, 10).Events
	if len(got) != 2 || got[0].Outcome != "succeeded" || !got[0].Time.Equal(t0.Add(12*time.Second)) || got[1].Outcome != "failed" {
		t.Fatalf("events from a log that appeared: %+v", got)
	}
	// Read once, and from then on only what is added.
	m.Check(context.Background(), false)
	f, _ := os.OpenFile(audit, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(line(t0.Add(30*time.Second), "timeout"))
	f.Close()
	m.Check(context.Background(), false)
	if got := l.After(0, 10).Events; len(got) != 3 || got[2].Outcome != "timeout" {
		t.Errorf("after more was written: %+v", got)
	}
	// That it was once absent survives a restart of the agent.
	l2 := NewLog()
	m2 := &Monitor{Log: l2, AuditPath: filepath.Join(dir, "another.log"), Logger: quiet(), Now: func() time.Time { return t0 }}
	m2.Check(context.Background(), false)
	path := filepath.Join(dir, FileName)
	if err := l2.SaveIfChanged(path, t0); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(path)
	if err != nil || reloaded.Baseline().AuditAbsentAt == nil {
		t.Fatalf("after a restart: %+v, %v", reloaded.Baseline(), err)
	}
}
