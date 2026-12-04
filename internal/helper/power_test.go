package helper

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

const powerConfig = `
[[actions]]
id = "reboot"
label = "Reboot the server"
kind = "power.reboot"

[[actions]]
id = "shutdown"
label = "Shut down the server"
kind = "power.shutdown"
delay_seconds = 15

[[actions]]
id = "restart-web"
label = "Restart web"
kind = "systemd.restart"
unit = "web.service"
`

// manualTimer stands in for the clock: it records what was scheduled and
// lets a test decide when, and whether, the delay passes.
type manualTimer struct {
	delays  []time.Duration
	fire    []func()
	stopped []bool
}

func (m *manualTimer) after(d time.Duration, f func()) func() bool {
	i := len(m.fire)
	m.delays, m.fire, m.stopped = append(m.delays, d), append(m.fire, f), append(m.stopped, false)
	return func() bool { m.stopped[i] = true; return true }
}

func powerFixture(t *testing.T) (*fixture, *manualTimer) {
	f := newFixture(t)
	f.writeConfig(powerConfig)
	timer := &manualTimer{}
	f.h.opts.After = timer.after
	return f, timer
}

func (f *fixture) cancel(p phone, actionID string) Response {
	return f.h.Handle(context.Background(), Request{Op: OpCancel, Who: p.who, ActionID: actionID})
}

func (f *fixture) statusOf(actionID string) ActionStatus {
	f.t.Helper()
	resp := f.h.Handle(context.Background(), Request{Op: OpStatus, Who: f.viewer.who})
	for _, a := range resp.Actions {
		if a.ID == actionID {
			return a
		}
	}
	f.t.Fatalf("no status for %s in %+v", actionID, resp)
	return ActionStatus{}
}

func (f *fixture) powerCalls() []string {
	f.runner.mu.Lock()
	defer f.runner.mu.Unlock()
	return append([]string{}, f.runner.calls...)
}

func TestPowerIsScheduledNotRun(t *testing.T) {
	f, timer := powerFixture(t)
	resp := f.runAction(f.operator, "reboot")
	if !resp.OK || resp.Status != "scheduled" || resp.RunsAt == nil || !resp.RunsAt.Equal(f.now.Add(60*time.Second)) {
		t.Fatalf("response = %+v", resp)
	}
	// Nothing has happened to the machine. A timer is running, for the
	// default delay.
	if calls := f.powerCalls(); len(calls) != 0 {
		t.Fatalf("something ran at once: %v", calls)
	}
	if len(timer.delays) != 1 || timer.delays[0] != 60*time.Second {
		t.Fatalf("timers = %v", timer.delays)
	}
	e := f.lastAudit()
	if e.Event != "run" || e.Outcome != "scheduled" || e.ActionID != "reboot" || e.Kind != "power.reboot" || e.Login != "user1@example.com" {
		t.Errorf("audit entry = %+v", e)
	}
	st := f.statusOf("reboot")
	if st.Running || st.PendingUntil == nil || !st.PendingUntil.Equal(f.now.Add(60*time.Second)) {
		t.Errorf("status while pending = %+v", st)
	}
	if other := f.statusOf("shutdown"); other.PendingUntil != nil {
		t.Errorf("the other power action shows as pending: %+v", other)
	}

	// The delay passes.
	f.now = f.now.Add(60 * time.Second)
	timer.fire[0]()
	if calls := f.powerCalls(); len(calls) != 1 || calls[0] != "power reboot" {
		t.Fatalf("after the delay: %v", calls)
	}
	entries := f.auditEntries()
	n := len(entries)
	// "Starting" is written before the machine is asked to go down: if
	// that works there may be no afterwards.
	if entries[n-2].Outcome != "running" || entries[n-1].Outcome != "succeeded" || entries[n-1].ActionID != "reboot" {
		t.Errorf("audit after the delay: %+v then %+v", entries[n-2], entries[n-1])
	}
	st = f.statusOf("reboot")
	if st.Running || st.PendingUntil != nil || st.Last == nil || st.Last.Status != "succeeded" {
		t.Errorf("status afterwards = %+v", st)
	}
	// A timer that goes off twice does nothing the second time.
	timer.fire[0]()
	if calls := f.powerCalls(); len(calls) != 1 {
		t.Errorf("fired twice: %v", calls)
	}
}

func TestPowerDelayFromConfigAndFailure(t *testing.T) {
	f, timer := powerFixture(t)
	if resp := f.runAction(f.operator, "shutdown"); !resp.OK || !resp.RunsAt.Equal(f.now.Add(15*time.Second)) {
		t.Fatalf("response = %+v", resp)
	}
	if timer.delays[0] != 15*time.Second {
		t.Errorf("delay = %v", timer.delays[0])
	}
	f.runner.err = errors.New("Failed to connect to bus")
	timer.fire[0]()
	if calls := f.powerCalls(); len(calls) != 1 || calls[0] != "power poweroff" {
		t.Errorf("calls = %v", calls)
	}
	if e := f.lastAudit(); e.Outcome != "failed" || !strings.Contains(e.Reason, "bus") {
		t.Errorf("audit entry = %+v", e)
	}
	if st := f.statusOf("shutdown"); st.Running || st.Last == nil || st.Last.Status != "failed" {
		t.Errorf("status = %+v", st)
	}
}

func TestPowerCancel(t *testing.T) {
	f, timer := powerFixture(t)
	other := newPhone(7)
	f.runAction(f.operator, "reboot")

	// What cannot be cancelled. Each is refused and recorded, and the
	// reboot stays scheduled.
	for name, try := range map[string]struct {
		p      phone
		action string
		code   string
		reason string
	}{
		"the wrong action": {other, "shutdown", CodeConflict, "cancel: nothing scheduled"},
		"not a power one":  {other, "restart-web", CodeConflict, "cancel: nothing scheduled"},
		"no such action":   {other, "../../etc", CodeConflict, "cancel: nothing scheduled"},
	} {
		resp := f.cancel(try.p, try.action)
		if resp.OK || resp.Code != try.code {
			t.Errorf("%s: %+v", name, resp)
		}
		if e := f.lastAudit(); e.Outcome != "refused" || e.Reason != try.reason {
			t.Errorf("%s: audit entry = %+v", name, e)
		}
		if f.statusOf("reboot").PendingUntil == nil || timer.stopped[0] {
			t.Fatalf("%s: the reboot was called off", name)
		}
	}
	// Anyone may cancel, not only the one who asked.
	resp := f.cancel(other, "reboot")
	if !resp.OK || resp.Status != "cancelled" || !timer.stopped[0] {
		t.Fatalf("cancel: %+v, stopped %v", resp, timer.stopped)
	}
	e := f.lastAudit()
	if e.Event != "run" || e.Outcome != "cancelled" || e.ActionID != "reboot" || e.Login != "user7@example.com" || e.Kind != "power.reboot" {
		t.Errorf("audit entry = %+v", e)
	}
	st := f.statusOf("reboot")
	if st.PendingUntil != nil || st.Last == nil || st.Last.Status != "cancelled" {
		t.Errorf("status after cancelling = %+v", st)
	}
	// The timer going off anyway, as it could if it was already on its
	// way, does nothing.
	timer.fire[0]()
	if calls := f.powerCalls(); len(calls) != 0 {
		t.Fatalf("a cancelled reboot happened: %v", calls)
	}
	// Cancelling twice: there is nothing left to cancel.
	if resp := f.cancel(other, "reboot"); resp.OK || resp.Code != CodeConflict {
		t.Errorf("second cancel: %+v", resp)
	}

	// It can be asked for again afterwards.
	f.now = f.now.Add(30 * time.Second)
	if resp := f.runAction(f.operator, "reboot"); !resp.OK || resp.Status != "scheduled" {
		t.Errorf("after cancelling: %+v", resp)
	}
}

func TestPowerOneAtATime(t *testing.T) {
	f, timer := powerFixture(t)
	f.runAction(f.operator, "reboot")
	// A shutdown while a reboot waits, or the reverse, is refused. So is
	// the same one again.
	f.now = f.now.Add(20 * time.Second)
	for _, id := range []string{"shutdown", "reboot"} {
		resp := f.runAction(f.operator, id)
		if resp.OK || resp.Code != CodeConflict {
			t.Errorf("%s while a reboot is scheduled: %+v", id, resp)
		}
		if e := f.lastAudit(); e.Outcome != "refused" || e.Reason != "power action already scheduled" {
			t.Errorf("%s: audit entry = %+v", id, e)
		}
	}
	if len(timer.fire) != 1 {
		t.Errorf("%d timers started", len(timer.fire))
	}
	// Other actions are not held up by it.
	if resp := f.runAction(f.operator, "restart-web"); !resp.OK || resp.Status != "succeeded" {
		t.Errorf("an ordinary action while a reboot is scheduled: %+v", resp)
	}
}

// Between the asking and the doing, things can change. Each of these calls
// the reboot off, and says why in the audit log.
func TestPowerIsCheckedAgainWhenTheDelayPasses(t *testing.T) {
	cases := map[string]struct {
		change func(f *fixture)
		reason string
	}{
		"the action is removed": {func(f *fixture) {
			f.writeConfig("[[actions]]\nid = \"restart-web\"\nlabel = \"Restart web\"\nkind = \"systemd.restart\"\nunit = \"web.service\"\n")
		}, "action removed from config"},
		"the id now means something else": {func(f *fixture) {
			f.writeConfig("[[actions]]\nid = \"reboot\"\nlabel = \"Restart web\"\nkind = \"systemd.restart\"\nunit = \"web.service\"\n")
		}, "action removed from config"},
		"the config is broken": {func(f *fixture) { f.writeConfig("[[actions\n") }, "config unreadable"},
	}
	for name, c := range cases {
		f, timer := powerFixture(t)
		if resp := f.runAction(f.operator, "reboot"); !resp.OK {
			t.Fatalf("%s: %+v", name, resp)
		}
		c.change(f)
		timer.fire[0]()
		if calls := f.powerCalls(); len(calls) != 0 {
			t.Errorf("%s: the machine was rebooted: %v", name, calls)
		}
		if e := f.lastAudit(); e.Outcome != "cancelled" || e.Reason != c.reason || e.ActionID != "reboot" {
			t.Errorf("%s: audit entry = %+v", name, e)
		}
	}
}

func TestPowerArgs(t *testing.T) {
	for verb, want := range map[string]string{"reboot": "reboot --no-ask-password", "poweroff": "poweroff --no-ask-password"} {
		args, err := powerArgs(verb)
		if err != nil || strings.Join(args, " ") != want {
			t.Errorf("%s: %v, %v", verb, args, err)
		}
		// Never forced: that would skip stopping services and
		// unmounting disks.
		for _, a := range args {
			if strings.Contains(a, "force") || a == "-f" || a == "-ff" {
				t.Errorf("%s: forced with %q", verb, a)
			}
		}
	}
	for _, bad := range []string{"", "halt", "kexec", "suspend", "hibernate", "emergency", "rescue", "reboot --force", "reboot -ff", "--force", "restart", "REBOOT", "reboot\n", "exit"} {
		if _, err := powerArgs(bad); err == nil {
			t.Errorf("verb %q accepted", bad)
		}
	}
	// The same refusal at the place it would become a command.
	s := &Systemctl{path: "/nonexistent/systemctl"}
	if err := s.Power(context.Background(), "halt"); err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("Power(halt) = %v", err)
	}
}
