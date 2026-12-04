package helper

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/actions"
	"github.com/olivwebf/tailcoat/internal/config"
)

// These tests hold the fixes that came out of the security review.

// Text the agent sent, checked against nothing, never reaches the audit log,
// apart from who asked, which is cleaned and bounded.
func TestAuditNeverRepeatsUncheckedText(t *testing.T) {
	f, _ := powerFixture(t)
	planted := "PLANTED<script>" + strings.Repeat("A", 500)

	// An action that is not in the config.
	if resp := f.runAction(f.operator, planted); resp.OK {
		t.Fatalf("run = %+v", resp)
	}
	// Cancelling something that is not scheduled.
	f.cancel(f.operator, planted)
	f.h.Handle(context.Background(), Request{Op: OpCancel, ActionID: planted})
	// Reads carrying it wherever it will go.
	for _, op := range []string{OpStatus, OpContainers, OpContainerLogs, OpCron, OpFailedLogins, OpDisks, planted} {
		f.h.Handle(context.Background(), Request{Op: op, ActionID: planted, LogID: planted})
	}

	if len(f.auditEntries()) < 6 {
		t.Fatalf("only %d refusals were recorded", len(f.auditEntries()))
	}
	if log := f.audit.String(); strings.Contains(log, "PLANTED") || strings.Contains(log, "AAAA") {
		t.Errorf("the audit log repeats text from a request:\n%s", log)
	}
	for _, e := range f.auditEntries() {
		if e.Outcome != "refused" {
			t.Errorf("entry = %+v", e)
		}
	}
}

// A cancel that works names the action, because by then it has been matched
// against what was scheduled.
func TestCancelRecordsTheScheduledAction(t *testing.T) {
	f, _ := powerFixture(t)
	if resp := f.runAction(f.operator, "reboot"); resp.Status != actions.StatusScheduled {
		t.Fatalf("run = %+v", resp)
	}
	if resp := f.cancel(f.operator, "reboot"); !resp.OK {
		t.Fatalf("cancel = %+v", resp)
	}
	if e := f.lastAudit(); e.Outcome != actions.StatusCancelled || e.ActionID != "reboot" {
		t.Errorf("entry = %+v", e)
	}
}

// The agent can be refused as often as it asks. The log takes the first few
// of a minute and then a count, so it cannot be made to fill the disk;
// anything that ran is still written in full.
func TestAFloodOfRefusalsIsCounted(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 500; i++ {
		f.runAction(f.operator, "no-such-action")
	}
	if n := len(f.auditEntries()); n != maxRefusalsPerWindow {
		t.Fatalf("%d entries for 500 refusals, want %d", n, maxRefusalsPerWindow)
	}

	// A real run in the same minute is recorded, start and finish.
	if resp := f.runAction(f.operator, "restart-web"); !resp.OK {
		t.Fatalf("run = %+v", resp)
	}
	entries := f.auditEntries()
	if n := len(entries); n != maxRefusalsPerWindow+2 {
		t.Fatalf("%d entries after a run", n)
	}
	if e := entries[len(entries)-2]; e.Outcome != outcomeStarted || e.ActionID != "restart-web" || e.Login != "user1@example.com" {
		t.Errorf("start entry = %+v", e)
	}
	if e := entries[len(entries)-1]; e.Outcome != actions.StatusSucceeded {
		t.Errorf("final entry = %+v", e)
	}

	// The next minute begins with the count of what was left out.
	f.now = f.now.Add(2 * time.Minute)
	f.runAction(f.operator, "no-such-action")
	entries = f.auditEntries()
	count := entries[len(entries)-2]
	if count.Event != "audit" || count.Outcome != "suppressed" || !strings.HasPrefix(count.Reason, "470 ") {
		t.Errorf("count entry = %+v", count)
	}
	if e := entries[len(entries)-1]; e.Event != "run" || e.Outcome != "refused" {
		t.Errorf("entry after the count = %+v", e)
	}
}

// What cannot be recorded is not done.
func TestNothingRunsWhenTheAuditLogCannotBeWritten(t *testing.T) {
	f, timer := powerFixture(t)
	f.auditBroken.Store(true)

	if resp := f.runAction(f.operator, "restart-web"); resp.OK || resp.Code != CodeInternal {
		t.Errorf("run = %+v", resp)
	}
	if resp := f.runAction(f.operator, "reboot"); resp.OK || resp.Code != CodeInternal {
		t.Errorf("reboot = %+v", resp)
	}
	if ran := f.runner.ran(); len(ran) != 0 {
		t.Errorf("something ran: %q", ran)
	}
	if len(timer.fire) == 1 && !timer.stopped[0] {
		t.Error("a reboot stayed scheduled with no record of it")
	}
	if st := f.statusOf("reboot"); st.PendingUntil != nil || st.Running {
		t.Errorf("status = %+v", st)
	}
	if st := f.statusOf("restart-web"); st.Running {
		t.Errorf("status = %+v", st)
	}

	// With the log writable again, things work.
	f.auditBroken.Store(false)
	f.now = f.now.Add(time.Minute)
	if resp := f.runAction(f.operator, "restart-web"); !resp.OK {
		t.Errorf("run after the log came back = %+v", resp)
	}
}

// A reboot whose delay has passed does not happen if its start cannot be
// recorded.
func TestPowerDoesNotFireWithoutARecord(t *testing.T) {
	f, timer := powerFixture(t)
	if resp := f.runAction(f.operator, "reboot"); resp.Status != actions.StatusScheduled {
		t.Fatalf("run = %+v", resp)
	}
	f.auditBroken.Store(true)
	timer.fire[0]()
	if calls := f.powerCalls(); len(calls) != 0 {
		t.Errorf("the machine was told to %q", calls)
	}
	if st := f.statusOf("reboot"); st.Last == nil || st.Last.Status != actions.StatusCancelled {
		t.Errorf("status = %+v", st)
	}
}

// The helper serves a bounded number of requests at once, and one more than
// that is turned away without ending it.
func TestConnectionsAreBounded(t *testing.T) {
	f := newFixture(t)
	path := serveFixture(t, f, uint32(os.Geteuid()))

	// Connections that send nothing each hold a slot until they time out.
	var idle []net.Conn
	defer func() {
		for _, c := range idle {
			c.Close()
		}
	}()
	for i := 0; i < maxConnections; i++ {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, c)
	}
	// Let the helper take them all.
	time.Sleep(100 * time.Millisecond)

	extra, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	extra.SetDeadline(time.Now().Add(2 * time.Second))
	extra.Write([]byte(`{"op":"status"}` + "\n"))
	buf := make([]byte, 64)
	if n, err := extra.Read(buf); err == nil {
		t.Errorf("a connection over the limit was answered: %q", buf[:n])
	}
	// Being turned away is on the record, written just after the
	// connection is closed.
	recorded := false
	for wait := time.Now().Add(2 * time.Second); !recorded && time.Now().Before(wait); time.Sleep(5 * time.Millisecond) {
		recorded = strings.Contains(f.audit.String(), "too many connections at once")
	}
	if !recorded {
		t.Errorf("no audit entry for the connection turned away:\n%s", f.audit.String())
	}

	// Free the slots and the helper answers again.
	for _, c := range idle {
		c.Close()
	}
	idle = nil
	client := &Client{Path: path, Timeout: 5 * time.Second}
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, err := client.Do(Request{Op: OpStatus, Who: f.viewer.who})
		if err == nil && resp.OK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the helper did not recover: %+v, %v", resp, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Whoever writes a container's log chooses its bytes, and some bytes take
// six times the room once they are sent. A reply is sized by what it will
// be on the wire, so no log can be made too large for the agent to read.
func TestContainerLogReplyFitsHoweverItEncodes(t *testing.T) {
	d := newFakeDaemon(t)
	hostile := map[string]string{
		"ampersands":    strings.Repeat("&", MaxLogLineBytes),
		"angle":         strings.Repeat("<>", MaxLogLineBytes/2),
		"control":       strings.Repeat("\x01", MaxLogLineBytes),
		"not UTF-8":     strings.Repeat("\xff", MaxLogLineBytes),
		"separators":    strings.Repeat(" ", MaxLogLineBytes/3),
		"plain":         strings.Repeat("a", MaxLogLineBytes),
		"mostly quotes": strings.Repeat(`"\`, MaxLogLineBytes/2),
	}
	c := NewDockerClient(d.socket)
	for name, text := range hostile {
		lines := make([]fakeLog, 400)
		for i := range lines {
			lines[i] = fakeLog{ns: logBase + int64(i)*1_000_000_007, text: text}
		}
		d.containers = []fakeContainer{{id: hexID(1), name: "web", state: "running", logs: lines}}
		for what, q := range map[string]LogQuery{
			"the end":   {Limit: MaxLogLines},
			"following": {Limit: MaxLogLines, AfterNS: lines[0].ns},
			"paging":    {Limit: MaxLogLines, BeforeNS: lines[399].ns, Depth: 1},
		} {
			res, err := c.Logs(context.Background(), "web", q)
			if err != nil {
				t.Fatalf("%s, %s: %v", name, what, err)
			}
			if len(res.Lines) == 0 {
				t.Errorf("%s, %s: no lines at all", name, what)
			}
			data, err := json.Marshal(Response{OK: true, LogLines: res.Lines, More: res.More, NowNS: res.NowNS})
			if err != nil {
				t.Fatal(err)
			}
			if len(data) > maxResponse-(32<<10) {
				t.Errorf("%s, %s: a reply of %d lines is %d bytes; the agent reads %d", name, what, len(res.Lines), len(data), maxResponse)
			}
			// And the bound is not so loose that it starves a page.
			if name == "plain" && len(res.Lines) < 60 {
				t.Errorf("plain text, %s: only %d lines fit", what, len(res.Lines))
			}
		}
	}
}

// systemd replaces $NAME in a command's arguments. One that reached the
// helper anyway is not passed on.
func TestCommandArgsRefuseDollar(t *testing.T) {
	for _, argv := range [][]string{{"/bin/echo", "$HOME"}, {"/bin/echo", "a${X}b"}, {"/opt/$x/run"}} {
		spec := CommandSpec{Unit: "tailcoat-cmd-x.service", Description: "Tailcoat action: X", User: "deploy", TimeoutSeconds: 60, Argv: argv}
		if args, err := commandArgs(spec); err == nil {
			t.Errorf("%q was accepted: %q", argv, args)
		}
	}
}

// Requests overlap, and each takes its time when it begins, so entries reach
// the log out of order. One that seems to come from before the current
// minute must not open a new allowance.
func TestRefusalBudgetIsNotReopenedByOlderEntries(t *testing.T) {
	f := newFixture(t)
	base := f.now
	for i := 0; i < 800; i++ {
		// Each batch of forty is a millisecond older than the last.
		f.h.opts.Audit.Record(Entry{Time: base.Add(-time.Duration(i/40) * time.Millisecond), Event: "status", Outcome: "refused", Reason: "device is not paired"})
	}
	if n := len(f.auditEntries()); n != maxRefusalsPerWindow {
		t.Errorf("%d entries written for 800 refusals with times running backwards, want %d", n, maxRefusalsPerWindow)
	}
	// Nor does a clock set back a day.
	for i := 0; i < 100; i++ {
		f.h.opts.Audit.Record(Entry{Time: base.Add(-24 * time.Hour), Event: "status", Outcome: "refused", Reason: "device is not paired"})
	}
	if n := len(f.auditEntries()); n != maxRefusalsPerWindow {
		t.Errorf("%d entries after the entries' clock went back a day", n)
	}
}

// panicRunner is a runner that goes wrong in the worst way.
type panicRunner struct{ *fakeRunner }

func (panicRunner) Run(context.Context, string, string) (string, error) { panic("PLANTED fault") }
func (panicRunner) Power(context.Context, string) error                 { panic("PLANTED fault") }

// A fault in the middle of a run does not end the helper, is recorded, and
// does not leave the action stuck as running.
func TestAFaultDuringARunIsContained(t *testing.T) {
	f, timer := powerFixture(t)
	f.h.opts.Runner = panicRunner{f.runner}

	resp := f.runAction(f.operator, "restart-web")
	if !resp.OK || resp.Status != actions.StatusFailed {
		t.Fatalf("run = %+v", resp)
	}
	if e := f.lastAudit(); e.Outcome != actions.StatusFailed || e.ActionID != "restart-web" || strings.Contains(e.Reason, "PLANTED") {
		t.Errorf("audit entry = %+v", e)
	}
	if st := f.statusOf("restart-web"); st.Running || st.Last == nil || st.Last.Status != actions.StatusFailed {
		t.Errorf("status = %+v", st)
	}

	// The same for a reboot whose time has come.
	if resp := f.runAction(f.operator, "reboot"); resp.Status != actions.StatusScheduled {
		t.Fatalf("reboot = %+v", resp)
	}
	timer.fire[0]()
	if st := f.statusOf("reboot"); st.Running || st.PendingUntil != nil || st.Last == nil || st.Last.Status != actions.StatusFailed {
		t.Errorf("status after the reboot faulted = %+v", st)
	}
	// And the helper still answers.
	f.h.opts.Runner = f.runner
	f.now = f.now.Add(time.Minute)
	if resp := f.runAction(f.operator, "restart-web"); !resp.OK || resp.Status != actions.StatusSucceeded {
		t.Errorf("run after the faults = %+v", resp)
	}
}

// A flood of refusals leaves a count in place of entries. A wrong password
// must not be lost in it: whoever holds the agent could otherwise guess at
// the password with nothing in the log to show for it.
func TestAWrongPasswordIsRecordedThroughAFlood(t *testing.T) {
	f := newFixture(t)
	f.setPassword(testPassword)
	for i := 0; i < 200; i++ {
		f.runAction(f.operator, "no-such-action")
	}
	before := len(f.auditEntries())
	for i := 0; i < maxWrongPasswords+3; i++ {
		f.runWith(f.operator, "redeploy", "a guess")
	}
	entries := f.auditEntries()
	if n := len(entries) - before; n != maxWrongPasswords {
		t.Fatalf("%d entries for the guesses, want the %d that were checked", n, maxWrongPasswords)
	}
	for _, e := range entries[before:] {
		if e.Outcome != "refused" || e.Reason != reasonWrongPassword || e.ActionID != "redeploy" {
			t.Errorf("entry = %+v", e)
		}
	}
}

// An edit records who asked as a run does: cleaned and cut short. The
// agent supplies both, and the helper must not write whatever it is sent.
func TestEditRecordsWhoAskedAsARunDoes(t *testing.T) {
	for name, conf := range map[string]string{"edits on": editableConfig, "edits off": testConfig} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.writeConfig(conf)
			who := Who{Login: "eve‮@example.com\n" + strings.Repeat("L", 5000), Node: "phone\x1b[2J" + strings.Repeat("N", 5000)}
			f.h.Handle(context.Background(), Request{Op: OpEdit, Who: who, Edit: &Edit{Kind: EditSection, Section: "processes", Enabled: true}})
			f.h.Handle(context.Background(), Request{Op: OpEdit, Who: who})
			log := f.audit.String()
			if len(log) > 2000 || strings.ContainsAny(log, "‮\x1b") || strings.Contains(log, `‮`) || strings.Contains(log, `\u001b`) {
				t.Errorf("the audit log took the agent's text as it came (%d bytes)", len(log))
			}
			wantLogin, wantNode := recordedWho(who)
			for _, e := range f.auditEntries() {
				if e.Login != wantLogin || e.Node != wantNode {
					t.Errorf("entry = %+v", e)
				}
			}
			if len(f.auditEntries()) != 2 {
				t.Errorf("%d entries", len(f.auditEntries()))
			}
		})
	}
}

// A container's log is added from the page only where the config file has
// [containers] on. That the helper already talks to Docker for some other
// reason, such as one container action, does not open every container's log.
func TestContainerLogNeedsContainersInTheFile(t *testing.T) {
	f := newFixture(t)
	withAction := editableConfig + "\n[[actions]]\nid = \"restart-blog\"\nlabel = \"Restart the blog\"\nkind = \"container.restart\"\ncontainer = \"blog\"\n"
	f.writeConfig(withAction)
	add := Edit{Kind: EditLogAdd, Log: &config.Log{Label: "Vault", Container: "vault"}}
	if resp := f.edit(f.operator, add); resp.OK || resp.Code != CodeBadRequest {
		t.Fatalf("with [containers] off: %+v", resp)
	}
	// Turning the section on from the page is not the file saying so.
	if resp := f.editSection(f.operator, "containers", true); !resp.OK {
		t.Fatalf("turning containers on from the page: %+v", resp)
	}
	if resp := f.edit(f.operator, add); resp.OK {
		t.Fatalf("with [containers] on only from the page: %+v", resp)
	}
	if e := f.edits(); len(e.Logs) != 0 {
		t.Fatalf("edits = %+v", e)
	}

	f.writeConfig(withAction + "\n[containers]\nenabled = true\n")
	if resp := f.edit(f.operator, add); !resp.OK {
		t.Fatalf("with [containers] on: %+v", resp)
	}
	has := func() bool {
		cfg, err := config.Load(f.h.opts.ConfigPath, f.h.loadOptions())
		if err != nil || cfg.EditsProblem != "" {
			t.Fatalf("config: %v %q", err, cfg.EditsProblem)
		}
		for _, l := range cfg.Logs {
			if l.Container == "vault" {
				return true
			}
		}
		return false
	}
	if !has() {
		t.Error("the log was not added")
	}
	// The file stops allowing it: the log is left out, and can still be
	// removed.
	f.writeConfig(withAction)
	if has() {
		t.Error("the log is still offered with [containers] off in the file")
	}
	if resp := f.edit(f.operator, Edit{Kind: EditLogRemove, ID: f.edits().Logs[0].ID}); !resp.OK {
		t.Errorf("removing it: %+v", resp)
	}
}

// An action added from the page was added with the password. Clearing the
// password must not leave it runnable by anyone on the tailnet.
func TestPageActionWaitsForAPassword(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(actionsConfig)
	f.setPassword(testPassword)
	add := Edit{Kind: EditActionAdd, Action: &config.Action{Label: "Restart mail", Kind: config.KindRestart, Unit: "postfix.service"}}
	if resp := f.editWith(f.operator, add, testPassword); !resp.OK {
		t.Fatalf("adding: %+v", resp)
	}
	if resp := f.runAction(f.operator, "restart-mail"); !resp.OK {
		t.Fatalf("with a password set: %+v", resp)
	}
	f.now = f.now.Add(time.Minute)

	if err := os.Remove(filepath.Join(f.dir, "password")); err != nil {
		t.Fatal(err)
	}
	before := len(f.runner.ran())
	resp := f.runAction(f.operator, "restart-mail")
	if resp.OK || resp.Code != CodeForbidden || !strings.Contains(resp.Message, "tailcoat password set") {
		t.Fatalf("with the password cleared: %+v", resp)
	}
	if len(f.runner.ran()) != before {
		t.Error("something ran")
	}
	if last := f.lastAudit(); last.Outcome != "refused" || last.ActionID != "restart-mail" {
		t.Errorf("audit = %+v", last)
	}
	// One from the config file is the owner's own and is not affected.
	if resp := f.runAction(f.operator, "restart-web"); !resp.OK {
		t.Errorf("an action from the file: %+v", resp)
	}
}
