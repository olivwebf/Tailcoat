package alerts

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/events"
	"github.com/olivwebf/tailcoat/internal/services"
	"github.com/olivwebf/tailcoat/internal/sysinfo"
)

var t0 = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

func f(v float64) *float64 { return &v }

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func snapshot() sysinfo.Snapshot {
	return sysinfo.Snapshot{
		Host:   sysinfo.Host{Hostname: "example-host"},
		Load:   [3]float64{2, 1, 1},
		Memory: sysinfo.Memory{TotalBytes: 1000, AvailableBytes: 250, SwapTotalBytes: 200, SwapFreeBytes: 150},
		CPU:    &sysinfo.CPU{Cores: 4, UsagePercent: 35},
		Disks: []sysinfo.Disk{
			{Mount: "/", TotalBytes: 1000, UsedBytes: 450, AvailableBytes: 450},
			{Mount: "/data", TotalBytes: 1000, UsedBytes: 930, AvailableBytes: 70},
		},
	}
}

func TestEvaluate(t *testing.T) {
	r := Reading{Snapshot: snapshot(), SnapshotOK: true, ServicesOK: true,
		Services: map[string]string{"web.service": "active", "db.service": "failed", "up.service": "activating", "re.service": "reloading"}}
	cases := []struct {
		name    string
		rule    config.Alert
		ok      bool
		active  bool
		value   float64
		subject string
	}{
		{"fullest disk", config.Alert{Kind: config.AlertDisk, Above: f(90)}, true, true, 93, "/data"},
		{"named disk under", config.Alert{Kind: config.AlertDisk, Above: f(90), Mount: "/"}, true, false, 50, "/"},
		{"named disk over", config.Alert{Kind: config.AlertDisk, Above: f(90), Mount: "/data"}, true, true, 93, "/data"},
		{"disk not mounted", config.Alert{Kind: config.AlertDisk, Above: f(90), Mount: "/backup"}, false, false, 0, ""},
		{"memory", config.Alert{Kind: config.AlertMemory, Above: f(70)}, true, true, 75, ""},
		{"memory exactly at", config.Alert{Kind: config.AlertMemory, Above: f(75)}, true, false, 75, ""},
		{"swap", config.Alert{Kind: config.AlertSwap, Above: f(50)}, true, false, 25, ""},
		{"cpu", config.Alert{Kind: config.AlertCPU, Above: f(30)}, true, true, 35, ""},
		{"load per core", config.Alert{Kind: config.AlertLoad, Above: f(0.4)}, true, true, 0.5, ""},
		{"service up", config.Alert{Kind: config.AlertService, Unit: "web.service"}, true, false, 0, "web.service"},
		{"service failed", config.Alert{Kind: config.AlertService, Unit: "db.service"}, true, true, 0, "db.service"},
		{"service starting", config.Alert{Kind: config.AlertService, Unit: "up.service"}, true, true, 0, "up.service"},
		{"service reloading", config.Alert{Kind: config.AlertService, Unit: "re.service"}, true, false, 0, "re.service"},
		{"service unknown", config.Alert{Kind: config.AlertService, Unit: "gone.service"}, false, false, 0, ""},
		{"unknown kind", config.Alert{Kind: "future.kind", Above: f(1)}, false, false, 0, ""},
	}
	for _, c := range cases {
		got := evaluate(c.rule, r)
		if got.ok != c.ok || got.active != c.active || got.subject != c.subject || (c.ok && (got.value < c.value-0.01 || got.value > c.value+0.01)) {
			t.Errorf("%s: %+v", c.name, got)
		}
	}

	// Without readings nothing can be judged.
	for _, rule := range []config.Alert{{Kind: config.AlertCPU, Above: f(1)}, {Kind: config.AlertService, Unit: "web.service"}} {
		if got := evaluate(rule, Reading{}); got.ok {
			t.Errorf("%s judged with no readings: %+v", rule.Kind, got)
		}
	}
	// Before the sampler has two readings there is no CPU figure.
	bare := Reading{Snapshot: sysinfo.Snapshot{Memory: sysinfo.Memory{TotalBytes: 100, AvailableBytes: 50}}, SnapshotOK: true}
	for _, kind := range []string{config.AlertCPU, config.AlertLoad, config.AlertDisk} {
		if got := evaluate(config.Alert{Kind: kind, Above: f(1)}, bare); got.ok {
			t.Errorf("%s judged without its figure: %+v", kind, got)
		}
	}
	// A machine with no swap is not using any.
	if got := evaluate(config.Alert{Kind: config.AlertSwap, Above: f(1)}, bare); !got.ok || got.active {
		t.Errorf("swap on a machine without swap: %+v", got)
	}
}

type fakeSystem struct {
	mu   sync.Mutex
	snap sysinfo.Snapshot
	err  error
}

func (f *fakeSystem) Snapshot() (sysinfo.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.snap, f.err
}

func (f *fakeSystem) setCPU(pct float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snap.CPU = &sysinfo.CPU{Cores: 4, UsagePercent: pct}
}

type fakeServices struct{ state string }

func (f *fakeServices) Statuses(context.Context) ([]services.Status, error) {
	if f.state == "" {
		return nil, errors.New("systemctl failed")
	}
	return []services.Status{{Unit: "web.service", ActiveState: f.state}}, nil
}

func TestRuleLifecycle(t *testing.T) {
	sys := &fakeSystem{snap: snapshot()}
	record := events.NewLog()
	now := t0
	e := &Engine{
		Rules:  []config.Alert{{ID: "cpu", Label: "CPU is busy", Kind: config.AlertCPU, Above: f(90), ForSeconds: 60}},
		System: sys,
		Events: record,
		Log:    quiet(),
		Now:    func() time.Time { return now },
	}
	step := func(after time.Duration, cpu float64) Status {
		now = now.Add(after)
		sys.setCPU(cpu)
		e.Check(context.Background())
		return e.Current()[0]
	}

	if s := step(0, 35); s.State != StateOK || *s.Value != 35 || s.NoData || s.ForSeconds != 60 || *s.Above != 90 {
		t.Fatalf("at rest: %+v", s)
	}
	// Over the threshold, but not yet for a minute.
	if s := step(15*time.Second, 95); s.State != StatePending {
		t.Fatalf("just over: %+v", s)
	}
	if s := step(30*time.Second, 96); s.State != StatePending {
		t.Fatalf("over for 30 s: %+v", s)
	}
	// A dip resets the wait.
	if s := step(15*time.Second, 50); s.State != StateOK {
		t.Fatalf("after a dip: %+v", s)
	}
	step(15*time.Second, 95)
	if s := step(45*time.Second, 95); s.State != StatePending {
		t.Fatalf("over for 45 s after the dip: %+v", s)
	}
	if n := len(record.After(0, 10).Events); n != 0 {
		t.Fatalf("%d events before the alert fired", n)
	}
	s := step(15*time.Second, 97.123)
	if s.State != StateFiring || !s.Since.Equal(now) || *s.Value != 97.12 {
		t.Fatalf("over for a minute: %+v", s)
	}
	if p := record.After(0, 10); len(p.Events) != 1 || p.Events[0].Kind != events.KindAlertFired {
		t.Errorf("events after firing = %+v", p.Events)
	}

	// Still firing: nothing more is recorded.
	step(15*time.Second, 99)
	// Back under, but not yet for a minute: still firing.
	if s := step(15*time.Second, 40); s.State != StateFiring {
		t.Fatalf("just back under: %+v", s)
	}
	// Over again: the recovery clock starts over.
	step(15*time.Second, 95)
	step(15*time.Second, 40)
	if s := step(45*time.Second, 40); s.State != StateFiring {
		t.Fatalf("under for 45 s: %+v", s)
	}
	if s := step(15*time.Second, 38); s.State != StateOK {
		t.Fatalf("under for a minute: %+v", s)
	}
	// Both changes are on the timeline.
	p := record.After(0, 10)
	if len(p.Events) != 2 || p.Events[0].Kind != events.KindAlertFired || p.Events[0].AlertID != "cpu" || p.Events[0].Severity != events.Warning ||
		p.Events[1].Kind != events.KindAlertResolved {
		t.Errorf("events = %+v", p.Events)
	}
}

func TestNoDataKeepsTheState(t *testing.T) {
	sys := &fakeSystem{snap: snapshot()}
	svc := &fakeServices{state: "active"}
	now := t0
	e := &Engine{
		Rules: []config.Alert{
			{ID: "web", Label: "Web is down", Kind: config.AlertService, Unit: "web.service"},
			{ID: "backup", Label: "Backup disk", Kind: config.AlertDisk, Above: f(90), Mount: "/backup"},
		},
		System: sys, Services: svc, Log: quiet(), Now: func() time.Time { return now },
	}
	check := func() []Status { now = now.Add(15 * time.Second); e.Check(context.Background()); return e.Current() }

	s := check()
	if s[0].State != StateOK || s[0].NoData || s[0].Value != nil || s[0].Subject != "web.service" {
		t.Errorf("service at rest: %+v", s[0])
	}
	// A disk that is not mounted is "no data", not "fine" and not "full".
	if s[1].State != StateOK || !s[1].NoData || s[1].Value != nil {
		t.Errorf("unmounted disk: %+v", s[1])
	}
	svc.state = "failed"
	if s := check(); s[0].State != StateFiring {
		t.Fatalf("failed service with no wait: %+v", s[0])
	}
	// systemctl stops answering. The alert does not resolve by itself.
	svc.state = ""
	for i := 0; i < 10; i++ {
		if s := check(); s[0].State != StateFiring || !s[0].NoData {
			t.Fatalf("with no data: %+v", s[0])
		}
	}
	// It answers again and the unit is up: resolved after the usual wait,
	// counted from now, not from when the data stopped.
	svc.state = "active"
	if s := check(); s[0].State != StateFiring || s[0].NoData {
		t.Fatalf("data back, just recovered: %+v", s[0])
	}
	for i := 0; i < 4; i++ {
		s = check()
	}
	if s[0].State != StateOK {
		t.Errorf("a minute after recovery: %+v", s[0])
	}
}

func TestARestartDoesNotAnnounceAgain(t *testing.T) {
	record := events.NewLog()
	path := filepath.Join(t.TempDir(), FileName)
	sys := &fakeSystem{snap: snapshot()}
	sys.setCPU(99)
	now := t0
	newEngine := func(rules []config.Alert) *Engine {
		return &Engine{Rules: rules, System: sys, Path: path, Events: record, Log: quiet(), Now: func() time.Time { return now }}
	}
	rules := []config.Alert{{ID: "cpu", Label: "CPU", Kind: config.AlertCPU, Above: f(90)}}

	e := newEngine(rules)
	e.Check(context.Background())
	e.save()
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("saved states: %v %v", info, err)
	}

	// The agent restarts while the alert is firing.
	now = now.Add(time.Minute)
	e = newEngine(rules)
	e.Check(context.Background())
	if s := e.Current()[0]; s.State != StateFiring || !s.Since.Equal(t0) {
		t.Errorf("after a restart: %+v", s)
	}
	if n := len(record.After(0, 10).Events); n != 1 {
		t.Fatalf("%d events after a restart, want the original 1", n)
	}

	// The rule's kind changes under the same ID: the old state is not
	// carried over to it.
	e.save()
	changed := []config.Alert{{ID: "cpu", Label: "Memory", Kind: config.AlertMemory, Above: f(99)}}
	e = newEngine(changed)
	e.Check(context.Background())
	if s := e.Current()[0]; s.State != StateOK {
		t.Errorf("a different rule inherited the old state: %+v", s)
	}

	// A damaged file means starting afresh, not stopping.
	for _, content := range []string{"{broken", `{"version":9,"rules":{}}`, `{"version":1,"rules":{"cpu":{"kind":"cpu.usage_percent","state":"exploding"}}}`, `{"version":1,"rules":{"cpu":null}}`} {
		os.WriteFile(path, []byte(content), 0o600)
		e = newEngine(rules)
		sys.setCPU(10)
		e.Check(context.Background())
		if s := e.Current()[0]; s.State != StateOK {
			t.Errorf("after loading %q: %+v", content, s)
		}
	}
}

type fakeContainerStates struct {
	states map[string]string
	err    error
}

func (f *fakeContainerStates) ContainerStates(context.Context) (map[string]string, error) {
	return f.states, f.err
}

type fakeJobStates map[string]JobState

func (f fakeJobStates) JobStates() map[string]JobState { return f }

func TestContainerAndJobRules(t *testing.T) {
	ctr := &fakeContainerStates{states: map[string]string{"blog": "running"}}
	jobStates := fakeJobStates{"backup": {}}
	now := t0
	e := &Engine{
		Rules: []config.Alert{
			{ID: "blog-down", Label: "Blog is down", Kind: config.AlertContainer, Container: "blog"},
			{ID: "backup-failed", Label: "Backup failed", Kind: config.AlertJobFailed, Job: "backup"},
			{ID: "backup-missed", Label: "Backup did not run", Kind: config.AlertJobMissed, Job: "backup"},
		},
		System: &fakeSystem{snap: snapshot()}, Containers: ctr, Jobs: jobStates,
		Log: quiet(), Now: func() time.Time { return now },
	}
	check := func() []Status { now = now.Add(15 * time.Second); e.Check(context.Background()); return e.Current() }

	s := check()
	if s[0].State != StateOK || s[0].NoData || s[0].Container != "blog" || s[0].Value != nil {
		t.Errorf("running container: %+v", s[0])
	}
	// A job that has never run has not failed, and nothing is known: no
	// data. It is not overdue yet either, which is known.
	if s[1].State != StateOK || !s[1].NoData || s[1].Job != "backup" {
		t.Errorf("job that has never run, failed rule: %+v", s[1])
	}
	if s[2].State != StateOK || s[2].NoData {
		t.Errorf("job that has never run, missed rule: %+v", s[2])
	}

	ctr.states["blog"] = "exited"
	jobStates["backup"] = JobState{HasRun: true, LastFailed: true}
	s = check()
	if s[0].State != StateFiring || s[1].State != StateFiring || s[2].State != StateOK {
		t.Fatalf("stopped container and failed job: %v %v %v", s[0].State, s[1].State, s[2].State)
	}
	// A condition with no figure shows none.
	if s[0].Value != nil || s[0].Above != nil || s[0].Subject != "blog" {
		t.Errorf("stopped container: %+v", s[0])
	}

	// The container is removed altogether: still not running.
	delete(ctr.states, "blog")
	if s := check(); s[0].State != StateFiring || s[0].NoData {
		t.Errorf("removed container: %+v", s[0])
	}
	// Docker cannot be asked: no data, and the alert stays as it was.
	ctr.err = errors.New("helper down")
	if s := check(); s[0].State != StateFiring || !s[0].NoData {
		t.Errorf("with Docker unreachable: %+v", s[0])
	}
	jobStates["backup"] = JobState{HasRun: true, Overdue: true}
	if s := check(); s[2].State != StateFiring {
		t.Errorf("overdue job: %+v", s[2])
	}
}

type fakeCheckStates map[string]CheckState

func (f fakeCheckStates) CheckStates() map[string]CheckState { return f }

func TestCheckRule(t *testing.T) {
	states := fakeCheckStates{"blog": {}}
	now := t0
	e := &Engine{
		Rules:  []config.Alert{{ID: "blog-down", Label: "Blog is down", Kind: config.AlertCheck, Check: "blog", ForSeconds: 30}},
		System: &fakeSystem{snap: snapshot()}, Checks: states, Log: quiet(), Now: func() time.Time { return now },
	}
	check := func() Status { now = now.Add(15 * time.Second); e.Check(context.Background()); return e.Current()[0] }

	// A check that has not run yet says nothing either way.
	if s := check(); s.State != StateOK || !s.NoData || s.Check != "blog" {
		t.Errorf("before the check has run: %+v", s)
	}
	states["blog"] = CheckState{HasRun: true, OK: true}
	if s := check(); s.State != StateOK || s.NoData {
		t.Errorf("passing: %+v", s)
	}
	states["blog"] = CheckState{HasRun: true}
	if s := check(); s.State != StatePending {
		t.Errorf("failing for 15 s: %+v", s)
	}
	check()
	if s := check(); s.State != StateFiring || s.Value != nil {
		t.Errorf("failing for 45 s: %+v", s)
	}
}

type fakeUpdates struct{ state UpdateState }

func (f *fakeUpdates) UpdateState() UpdateState { return f.state }

func TestUpdateRules(t *testing.T) {
	up := &fakeUpdates{}
	now := t0
	e := &Engine{
		Rules: []config.Alert{
			{ID: "sec", Label: "Security updates waiting", Kind: config.AlertSecurityUpdates},
			{ID: "reboot", Label: "Reboot needed", Kind: config.AlertReboot},
		},
		System: &fakeSystem{snap: snapshot()}, Updates: up, Log: quiet(), Now: func() time.Time { return now },
	}
	check := func() []Status { now = now.Add(15 * time.Second); e.Check(context.Background()); return e.Current() }
	// Before the first reading nothing is known, which is not "all clear".
	if s := check(); !s[0].NoData || !s[1].NoData || s[0].State != StateOK {
		t.Errorf("before the first reading: %+v", s)
	}
	up.state = UpdateState{Known: true, SecurityPending: true}
	if s := check(); s[0].State != StateFiring || s[1].State != StateOK || s[0].NoData {
		t.Errorf("security pending: %v %v", s[0].State, s[1].State)
	}
	up.state = UpdateState{Known: true, RebootRequired: true}
	if s := check(); s[1].State != StateFiring {
		t.Errorf("reboot required: %+v", s[1])
	}
}

type fakeHardware struct{ state HardwareState }

func (f *fakeHardware) HardwareState() HardwareState { return f.state }

func TestStorageRule(t *testing.T) {
	hw := &fakeHardware{}
	now := t0
	e := &Engine{
		Rules:  []config.Alert{{ID: "raid", Label: "An array is degraded", Kind: config.AlertStorage}},
		System: &fakeSystem{snap: snapshot()}, Hardware: hw, Log: quiet(), Now: func() time.Time { return now },
	}
	var told []Change
	e.Notify = func(c Change) { told = append(told, c) }
	check := func() []Status { now = now.Add(15 * time.Second); e.Check(context.Background()); return e.Current() }
	// A machine with no arrays has none degraded.
	if s := check(); s[0].NoData || s[0].State != StateOK {
		t.Errorf("no arrays: %+v", s[0])
	}
	hw.state = HardwareState{UnhealthyArrays: []string{"md1", "tank"}}
	if s := check(); s[0].State != StateFiring {
		t.Errorf("degraded: %+v", s[0])
	}
	if len(told) != 1 || !told[0].Fired || told[0].Subject != "md1, tank" {
		t.Errorf("told %+v", told)
	}
	// Repaired: it resolves once that has held for a minute.
	hw.state = HardwareState{}
	var s []Status
	for i := 0; i < 6; i++ {
		s = check()
	}
	if s[0].State != StateOK || len(told) != 2 || told[1].Fired {
		t.Errorf("repaired: %+v, told %+v", s[0], told)
	}
}

func TestHardwareRules(t *testing.T) {
	hw := &fakeHardware{}
	now := t0
	e := &Engine{
		Rules: []config.Alert{
			{ID: "disk", Label: "A disk is failing", Kind: config.AlertDiskFailing},
			{ID: "hot", Label: "Running hot", Kind: config.AlertTemperature, Above: f(85)},
		},
		System: &fakeSystem{snap: snapshot()}, Hardware: hw, Log: quiet(), Now: func() time.Time { return now },
	}
	check := func() []Status { now = now.Add(15 * time.Second); e.Check(context.Background()); return e.Current() }
	// Before the disks have been read, and on a machine with no sensors,
	// nothing is known. That is not "all clear".
	if s := check(); !s[0].NoData || !s[1].NoData || s[0].State != StateOK || s[1].State != StateOK {
		t.Errorf("before any reading: %+v", s)
	}
	hw.state = HardwareState{DisksKnown: true, TemperatureKnown: true, Hottest: 61.5}
	if s := check(); s[0].NoData || s[1].NoData || s[0].State != StateOK || s[1].State != StateOK || s[1].Value == nil || *s[1].Value != 61.5 {
		t.Errorf("healthy: %+v", s)
	}
	hw.state = HardwareState{DisksKnown: true, FailingDisks: []string{"sdb", "nvme0n1"}, TemperatureKnown: true, Hottest: 91}
	s := check()
	if s[0].State != StateFiring || s[1].State != StateFiring {
		t.Errorf("failing and hot: %v %v", s[0].State, s[1].State)
	}
	// The disks' health becoming unknown again keeps the alert as it was:
	// a helper that went away is not a disk that got better.
	hw.state = HardwareState{TemperatureKnown: true, Hottest: 60}
	if s := check(); s[0].State != StateFiring || !s[0].NoData {
		t.Errorf("health unknown again: %+v", s[0])
	}
}

// A rule removed from the config loses its saved state at the next save,
// not at its next change of state, which would never come. Otherwise a
// rule removed while firing and later added back would return firing,
// without that ever having been recorded on the timeline.
func TestRemovedRuleStateIsDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	sys := &fakeSystem{snap: snapshot()}
	sys.setCPU(99)
	newEngine := func(rules []config.Alert) *Engine {
		return &Engine{Rules: rules, System: sys, Path: path, Log: quiet(), Now: func() time.Time { return t0 }}
	}
	cpu := config.Alert{ID: "cpu", Label: "CPU", Kind: config.AlertCPU, Above: f(90)}
	busy := config.Alert{ID: "busy", Label: "Busy", Kind: config.AlertCPU, Above: f(50)}

	e := newEngine([]config.Alert{cpu, busy})
	e.Check(context.Background())
	e.save()
	if s := e.Current(); s[0].State != StateFiring || s[1].State != StateFiring {
		t.Fatalf("both should fire: %+v", s)
	}

	// "busy" is removed while it fires. Nothing about "cpu" changes, so
	// only the dropped state can make the file need saving.
	e = newEngine([]config.Alert{cpu})
	e.Check(context.Background())
	e.save()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"busy"`) {
		t.Errorf("the removed rule's state is still saved: %s", data)
	}

	// Added back, it starts afresh and is announced when it fires.
	sys.setCPU(10)
	e = newEngine([]config.Alert{cpu, busy})
	e.Check(context.Background())
	for _, s := range e.Current() {
		if s.ID == "busy" && s.State != StateOK {
			t.Errorf("the re-added rule came back with its old state: %+v", s)
		}
	}
}

// Whoever sends notifications is told of a rule firing and resolving, once
// each, with what a person would want to read; and not again when the
// agent restarts with the alert still firing.
func TestNotifyIsToldOfEachChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	sys := &fakeSystem{snap: snapshot()}
	svc := &fakeServices{state: "active"}
	now := t0
	var got []Change
	var e *Engine
	newEngine := func() *Engine {
		return &Engine{
			Rules: []config.Alert{
				{ID: "disk", Label: "A disk is nearly full", Kind: config.AlertDisk, Above: f(90)},
				{ID: "web", Label: "Web is down", Kind: config.AlertService, Unit: "web.service"},
			},
			System: sys, Services: svc, Path: path, Log: quiet(), Now: func() time.Time { return now },
			Notify: func(c Change) {
				// It is called with nothing held: asking the engine a
				// question from here must not hang.
				_ = e.Current()
				got = append(got, c)
			},
		}
	}
	e = newEngine()
	check := func() { now = now.Add(15 * time.Second); e.Check(context.Background()) }

	check()
	if len(got) != 1 || !got[0].Fired || got[0].Rule.ID != "disk" || !got[0].HasValue || got[0].Value != 93 || got[0].Subject != "/data" || !got[0].At.Equal(now) {
		t.Fatalf("a full disk: %+v", got)
	}
	check()
	check()
	if len(got) != 1 {
		t.Fatalf("told %d times of one alert that is still firing", len(got))
	}
	svc.state = "failed"
	check()
	if len(got) != 2 || !got[1].Fired || got[1].Rule.ID != "web" || got[1].HasValue || got[1].Subject != "web.service" {
		t.Fatalf("a failed service: %+v", got)
	}

	// The agent restarts with both firing: nothing new to say.
	e.save()
	e = newEngine()
	check()
	if len(got) != 2 {
		t.Fatalf("told again after a restart: %+v", got[2:])
	}

	svc.state = "active"
	for i := 0; i < 5; i++ {
		check()
	}
	if len(got) != 3 || got[2].Fired || got[2].Rule.ID != "web" {
		t.Fatalf("a service back up: %+v", got)
	}
}
