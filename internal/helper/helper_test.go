package helper

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/actions"
	"github.com/olivwebf/tailcoat/internal/security"
)

// fakeRunner stands in for systemctl.
type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	specs []CommandSpec
	err   error
	block chan struct{} // if set, a run waits for it or for ctx
}

func (r *fakeRunner) Run(ctx context.Context, verb, unit string) (string, error) {
	r.mu.Lock()
	r.calls = append(r.calls, verb+" "+unit)
	block, err := r.block, r.err
	r.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return "deactivating", ctx.Err()
		}
	}
	if err != nil {
		return "failed", err
	}
	return "active", nil
}

func (r *fakeRunner) Power(ctx context.Context, verb string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "power "+verb)
	return r.err
}

func (r *fakeRunner) RunCommand(ctx context.Context, spec CommandSpec) error {
	r.mu.Lock()
	r.calls = append(r.calls, "command "+spec.Unit)
	r.specs = append(r.specs, spec)
	block, err := r.block, r.err
	r.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return err
}

func (r *fakeRunner) ran() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.calls...)
}

// phone is someone on the tailnet, as the agent would report them.
type phone struct {
	who Who
}

// fixture is a helper with real config and device-list files on disk.
type fixture struct {
	t        *testing.T
	h        *Helper
	runner   *fakeRunner
	audit    *lockedBuffer
	dir      string
	now      time.Time
	operator phone
	viewer   phone
	docker   *fakeDocker
	// programCheck stands in for the check on a root command's program.
	// Nil accepts everything.
	programCheck func(program string) error
	// auditBroken makes every write to the audit log fail, as a full
	// disk would.
	auditBroken atomic.Bool
}

// lockedBuffer is a buffer the helper can write to on one goroutine while a
// test reads it on another.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type breakableWriter struct {
	w      io.Writer
	broken *atomic.Bool
}

func (b *breakableWriter) Write(p []byte) (int, error) {
	if b.broken.Load() {
		return 0, errors.New("no space left on device")
	}
	return b.w.Write(p)
}

const testConfig = `
[[actions]]
id = "restart-web"
label = "Restart web"
kind = "systemd.restart"
unit = "web.service"

[[actions]]
id = "stop-worker"
label = "Stop worker"
kind = "systemd.stop"
unit = "worker.service"

[[actions]]
id = "redeploy"
label = "Redeploy the site"
kind = "command"
run = ["/usr/local/bin/redeploy.sh", "--site", "my blog; rm -rf /"]
user = "deploy"
timeout_seconds = 120
`

func newPhone(n int) phone {
	return phone{who: Who{Login: fmt.Sprintf("user%d@example.com", n), Node: fmt.Sprintf("laptop-%d", n)}}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, runner: &fakeRunner{}, docker: &fakeDocker{}, audit: &lockedBuffer{}, dir: t.TempDir(),
		now: time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)}
	f.operator = newPhone(1)
	f.viewer = newPhone(2)
	f.writeConfig(testConfig)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	f.h = New(Options{
		ConfigPath:       filepath.Join(f.dir, "tailcoat.toml"),
		AllowUnsafeFiles: true,
		EditsPath:        filepath.Join(f.dir, "page-edits.toml"),
		PasswordPath:     filepath.Join(f.dir, "password"),
		Audit:            NewAudit(&breakableWriter{w: f.audit, broken: &f.auditBroken}, log),
		Runner:           f.runner,
		Docker:           f.docker,
		RootProgramCheck: func(program string) error {
			if f.programCheck != nil {
				return f.programCheck(program)
			}
			return nil
		},
		Log: log,
		Now: func() time.Time { return f.now },
	})
	f.h.opts.Audit.clock = func() time.Time { return f.now }
	return f
}

func (f *fixture) writeConfig(content string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, "tailcoat.toml"), []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

// runAction asks for an action as p.
func (f *fixture) runAction(p phone, actionID string) Response {
	return f.h.Handle(context.Background(), Request{Op: OpRun, Who: p.who, ActionID: actionID})
}

func (f *fixture) auditEntries() []Entry {
	f.t.Helper()
	var out []Entry
	for _, line := range strings.Split(strings.TrimSpace(f.audit.String()), "\n") {
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			f.t.Fatalf("audit line is not JSON: %q", line)
		}
		out = append(out, e)
	}
	return out
}

func (f *fixture) lastAudit() Entry {
	f.t.Helper()
	entries := f.auditEntries()
	if len(entries) == 0 {
		f.t.Fatal("nothing was written to the audit log")
	}
	return entries[len(entries)-1]
}

func TestRunSucceeds(t *testing.T) {
	f := newFixture(t)
	resp := f.runAction(f.operator, "restart-web")
	if !resp.OK || resp.Status != actions.StatusSucceeded || resp.UnitState != "active" {
		t.Fatalf("run = %+v", resp)
	}
	if got := f.runner.ran(); len(got) != 1 || got[0] != "restart web.service" {
		t.Errorf("ran %v, want exactly: restart web.service", got)
	}
	e := f.lastAudit()
	if e.Event != "run" || e.Outcome != "succeeded" || e.Login != "user1@example.com" || e.Node != "laptop-1" ||
		e.ActionID != "restart-web" || e.Kind != "systemd.restart" || e.Unit != "web.service" || e.UnitState != "active" {
		t.Errorf("audit entry = %+v", e)
	}
}

func TestEachKindMapsToItsVerb(t *testing.T) {
	f := newFixture(t)
	if resp := f.runAction(f.operator, "stop-worker"); !resp.OK {
		t.Fatalf("run = %+v", resp)
	}
	if got := f.runner.ran(); len(got) != 1 || got[0] != "stop worker.service" {
		t.Errorf("ran %v", got)
	}
}

// refusalCase is one way a request can be wrong. Each must run nothing and
// leave an audit entry saying why.
type refusalCase struct {
	name      string
	do        func(f *fixture) Response
	code      string
	reasonHas string
}

func TestEveryRefusalRunsNothingAndIsAudited(t *testing.T) {
	cases := []refusalCase{
		{name: "unknown action",
			do:   func(f *fixture) Response { return f.runAction(f.operator, "format-disk") },
			code: CodeNotFound, reasonHas: "unknown action"},
		{name: "action id that looks like a command",
			do:   func(f *fixture) Response { return f.runAction(f.operator, "restart-web; reboot") },
			code: CodeNotFound, reasonHas: "unknown action"},
		{name: "no action named",
			do:   func(f *fixture) Response { return f.runAction(f.operator, "") },
			code: CodeNotFound, reasonHas: "unknown action"},
		{name: "action removed from the config",
			do: func(f *fixture) Response {
				f.writeConfig("")
				return f.runAction(f.operator, "restart-web")
			},
			code: CodeNotFound, reasonHas: "unknown action"},
		{name: "config becomes invalid",
			do: func(f *fixture) Response {
				f.writeConfig("[[actions]]\nid = \"x\"\nlabel = \"X\"\nkind = \"shell.exec\"\nunit = \"x.service\"\n")
				return f.runAction(f.operator, "restart-web")
			},
			code: CodeInternal, reasonHas: "config unreadable"},
		{name: "config disappears",
			do: func(f *fixture) Response {
				os.Remove(filepath.Join(f.dir, "tailcoat.toml"))
				return f.runAction(f.operator, "restart-web")
			},
			code: CodeInternal, reasonHas: "config unreadable"},
		{name: "unknown operation",
			do: func(f *fixture) Response {
				return f.h.Handle(context.Background(), Request{Op: "exec", Who: f.operator.who})
			},
			code: CodeBadRequest, reasonHas: "unknown operation"},
		{name: "the old challenge operation",
			do: func(f *fixture) Response {
				return f.h.Handle(context.Background(), Request{Op: "challenge", Who: f.operator.who, ActionID: "restart-web"})
			},
			code: CodeBadRequest, reasonHas: "unknown operation"},
		{name: "cancel with nothing scheduled",
			do: func(f *fixture) Response {
				return f.h.Handle(context.Background(), Request{Op: OpCancel, Who: f.operator.who, ActionID: "restart-web"})
			},
			code: CodeConflict, reasonHas: "nothing scheduled"},
	}

	for _, c := range cases {
		f := newFixture(t)
		resp := c.do(f)
		if resp.OK {
			t.Errorf("%s: accepted: %+v", c.name, resp)
			continue
		}
		if resp.Code != c.code {
			t.Errorf("%s: code = %q (%s), want %q", c.name, resp.Code, resp.Message, c.code)
		}
		if got := f.runner.ran(); len(got) != 0 {
			t.Errorf("%s: something ran: %v", c.name, got)
		}
		if resp.Status != "" {
			t.Errorf("%s: a refusal carries result fields: %+v", c.name, resp)
		}
		e := f.lastAudit()
		if e.Outcome != "refused" || !strings.Contains(e.Reason, c.reasonHas) {
			t.Errorf("%s: audit entry = %+v, want a refusal mentioning %q", c.name, e, c.reasonHas)
		}
	}
}

// What a client is told never includes input it sent, and neither does the
// audit log, except who asked, cleaned and cut short.
func TestRefusalMessagesAreGeneral(t *testing.T) {
	f := newFixture(t)
	resp := f.runAction(f.operator, "<script>alert(1)</script>")
	if strings.Contains(resp.Message, "script") {
		t.Errorf("message echoes the request: %q", resp.Message)
	}
	if strings.Contains(f.audit.String(), "script") {
		t.Errorf("the audit log repeats an unknown action id: %s", f.audit.String())
	}

	// Who asked is recorded, but only as plain text of a bounded length.
	hostile := phone{who: Who{Login: "evil\n{\"outcome\":\"succeeded\"}\x1b[2J" + strings.Repeat("x", 500), Node: "box\u202e\u2028"}}
	f.runAction(hostile, "restart-web")
	e := f.lastAudit()
	if strings.ContainsAny(e.Login, "\n\x1b") || len(e.Login) > maxWhoText || strings.ContainsAny(e.Node, "\u202e\u2028") {
		t.Errorf("who asked was recorded raw: %q, %q", e.Login, e.Node)
	}
	if n := strings.Count(strings.TrimSpace(f.audit.String()), "\n"); n != 2 {
		t.Errorf("the audit log has %d line breaks after three entries:\n%s", n, f.audit.String())
	}
}

func TestRunFailureAndTimeout(t *testing.T) {
	f := newFixture(t)
	f.runner.err = errors.New("systemctl restart: exit status 1: Unit web.service not found.")
	resp := f.runAction(f.operator, "restart-web")
	if !resp.OK || resp.Status != actions.StatusFailed || resp.UnitState != "failed" {
		t.Errorf("failed run = %+v", resp)
	}
	if e := f.lastAudit(); e.Outcome != "failed" || !strings.Contains(e.Reason, "not found") {
		t.Errorf("audit entry = %+v", e)
	}
	// The client is not sent systemctl's output.
	if data, _ := json.Marshal(resp); strings.Contains(string(data), "not found") {
		t.Errorf("the response carries command output: %s", data)
	}

	// A verb that never returns is cut off at its timeout.
	old := verbTimeout
	verbTimeout = 50 * time.Millisecond
	defer func() { verbTimeout = old }()
	g := newFixture(t)
	g.runner.block = make(chan struct{})
	resp = g.runAction(g.operator, "restart-web")
	if !resp.OK || resp.Status != actions.StatusTimeout {
		t.Errorf("timed-out run = %+v", resp)
	}
	if e := g.lastAudit(); e.Outcome != "timeout" {
		t.Errorf("audit entry = %+v", e)
	}
}

func TestCommandAction(t *testing.T) {
	f := newFixture(t)
	resp := f.runAction(f.operator, "redeploy")
	if !resp.OK || resp.Status != actions.StatusSucceeded {
		t.Fatalf("run = %+v", resp)
	}
	f.runner.mu.Lock()
	specs := append([]CommandSpec{}, f.runner.specs...)
	f.runner.mu.Unlock()
	if len(specs) != 1 {
		t.Fatalf("%d commands ran, want 1", len(specs))
	}
	spec := specs[0]
	if spec.Unit != "tailcoat-cmd-redeploy.service" || spec.User != "deploy" || spec.TimeoutSeconds != 120 {
		t.Errorf("spec = %+v", spec)
	}
	// The arguments are exactly the config's, each one whole. The text
	// that looks like shell is a single argument, not a command.
	want := []string{"/usr/local/bin/redeploy.sh", "--site", "my blog; rm -rf /"}
	if strings.Join(spec.Argv, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("argv = %q, want %q", spec.Argv, want)
	}
	e := f.lastAudit()
	if e.Outcome != "succeeded" || e.Kind != "command" || e.Unit != "tailcoat-cmd-redeploy.service" || e.Program != "/usr/local/bin/redeploy.sh" {
		t.Errorf("audit entry = %+v", e)
	}
	// The audit log names the program, not its arguments.
	if strings.Contains(f.audit.String(), "my blog") {
		t.Errorf("the audit log repeats a command's arguments: %s", f.audit.String())
	}
}

// A request cannot change what a command action runs. Everything about the
// command comes from the config the helper reads itself.
func TestRequestCannotAlterACommand(t *testing.T) {
	f := newFixture(t)
	raw := `{"op":"run","action_id":"redeploy","who":{"login":"a@b"},
		"run":["/bin/sh","-c","id"],"argv":["/bin/sh"],"user":"root","command":"id","unit":"evil.service","timeout_seconds":1}`
	var req Request
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatal(err)
	}
	if resp := f.h.Handle(context.Background(), req); !resp.OK {
		t.Fatalf("run = %+v", resp)
	}
	f.runner.mu.Lock()
	spec := f.runner.specs[0]
	f.runner.mu.Unlock()
	if spec.User != "deploy" || spec.Argv[0] != "/usr/local/bin/redeploy.sh" || spec.Unit != "tailcoat-cmd-redeploy.service" || spec.TimeoutSeconds != 120 {
		t.Errorf("the request changed what ran: %+v", spec)
	}
}

func TestLongRunIsReportedAsRunningAndFinishesLater(t *testing.T) {
	f := newFixture(t)
	f.h.opts.ForegroundWait = 40 * time.Millisecond
	f.runner.block = make(chan struct{})

	resp := f.runAction(f.operator, "redeploy")
	if !resp.OK || resp.Status != actions.StatusRunning {
		t.Fatalf("run = %+v, want running", resp)
	}
	if e := f.lastAudit(); e.Outcome != "running" {
		t.Errorf("audit entry while running = %+v", e)
	}

	status := func() ActionStatus {
		t.Helper()
		r := f.h.Handle(context.Background(), Request{Op: OpStatus, Who: f.viewer.who})
		if !r.OK {
			t.Fatalf("status = %+v", r)
		}
		for _, a := range r.Actions {
			if a.ID == "redeploy" {
				return a
			}
		}
		t.Fatal("redeploy missing from status")
		return ActionStatus{}
	}
	if st := status(); !st.Running || st.Last != nil {
		t.Errorf("status while running = %+v", st)
	}

	// It cannot be started again while it runs, even past the cooldown.
	f.now = f.now.Add(actionCooldown + time.Second)
	if again := f.runAction(f.operator, "redeploy"); again.OK || again.Code != CodeRateLimited {
		t.Errorf("second start while running: %+v", again)
	}

	close(f.runner.block)
	deadline := time.Now().Add(2 * time.Second)
	for status().Running && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	st := status()
	if st.Running || st.Last == nil || st.Last.Status != actions.StatusSucceeded {
		t.Fatalf("status after it finished = %+v", st)
	}
	if e := f.lastAudit(); e.Outcome != "succeeded" || e.ActionID != "redeploy" {
		t.Errorf("final audit entry = %+v", e)
	}
	if n := len(f.runner.ran()); n != 1 {
		t.Errorf("%d runs happened, want 1", n)
	}
}

func TestStatus(t *testing.T) {
	f := newFixture(t)
	r := f.h.Handle(context.Background(), Request{Op: OpStatus, Who: f.viewer.who})
	if !r.OK || len(r.Actions) != 3 {
		t.Fatalf("status = %+v", r)
	}
	for _, a := range r.Actions {
		if a.Running || a.Last != nil {
			t.Errorf("a fresh helper reports activity: %+v", a)
		}
	}
	f.runner.err = errors.New("exit status 3")
	f.runAction(f.operator, "restart-web")
	r = f.h.Handle(context.Background(), Request{Op: OpStatus, Who: f.operator.who})
	if got := r.Actions[0]; got.ID != "restart-web" || got.Last == nil || got.Last.Status != actions.StatusFailed {
		t.Errorf("status after a failed run = %+v", got)
	}

	before := len(f.auditEntries())
	// A granted one is not logged.
	f.h.Handle(context.Background(), Request{Op: OpStatus, Who: f.viewer.who})
	if n := len(f.auditEntries()); n != before {
		t.Errorf("a granted status request was logged (%d entries, want %d)", n, before)
	}
}

const rootCommandConfig = `
[[actions]]
id = "backup"
label = "Back up now"
kind = "command"
run = ["/srv/scripts/backup.sh"]
user = "root"
`

// A command that runs as root is refused if anyone but root could change the
// program. Nothing runs, and the audit log says why.
func TestRootCommandWithAnUnsafeProgramIsRefused(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(rootCommandConfig)
	var asked []string
	f.programCheck = func(program string) error {
		asked = append(asked, program)
		return errors.New("/srv/scripts is writable by group or others")
	}
	resp := f.runAction(f.operator, "backup")
	if resp.OK || resp.Code != CodeInternal {
		t.Fatalf("run = %+v", resp)
	}
	if strings.Contains(resp.Message, "/srv") || strings.Contains(resp.Message, "writable") {
		t.Errorf("the refusal tells the client about the server's files: %q", resp.Message)
	}
	if len(asked) != 1 || asked[0] != "/srv/scripts/backup.sh" {
		t.Errorf("checked %q", asked)
	}
	if ran := f.runner.ran(); len(ran) != 0 {
		t.Errorf("something ran: %q", ran)
	}
	e := f.lastAudit()
	if e.Event != "run" || e.Outcome != "refused" || !strings.HasPrefix(e.Reason, "unsafe program") || e.ActionID != "backup" {
		t.Errorf("audit entry = %+v", e)
	}

	// With the program in order, the same action runs.
	f.programCheck = nil
	f.now = f.now.Add(time.Minute)
	if resp := f.runAction(f.operator, "backup"); !resp.OK || resp.Status != actions.StatusSucceeded {
		t.Errorf("run with a safe program = %+v", resp)
	}
}

// The check is about root. A command that runs as another user can do only
// what that user could already do.
func TestProgramCheckAppliesOnlyToRoot(t *testing.T) {
	f := newFixture(t)
	f.programCheck = func(string) error { return errors.New("would refuse") }
	if resp := f.runAction(f.operator, "redeploy"); !resp.OK {
		t.Errorf("a command for an ordinary user was checked as if it ran as root: %+v", resp)
	}
}

func TestCommandArgs(t *testing.T) {
	good := CommandSpec{Unit: "tailcoat-cmd-redeploy.service", Description: "Tailcoat action: Redeploy", User: "deploy",
		TimeoutSeconds: 120, Argv: []string{"/usr/local/bin/redeploy.sh", "--force", "a b; c"}}
	args, err := commandArgs(good)
	if err != nil {
		t.Fatal(err)
	}
	// Everything before "--" is an option of systemd-run; everything after
	// is the command, untouched.
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 {
		t.Fatalf("no -- separator: %q", args)
	}
	if got := args[sep+1:]; strings.Join(got, "\x00") != strings.Join(good.Argv, "\x00") {
		t.Errorf("command = %q, want %q", got, good.Argv)
	}
	for _, opt := range args[:sep] {
		if !strings.HasPrefix(opt, "--") {
			t.Errorf("a bare value before the separator: %q", opt)
		}
	}
	for _, want := range []string{"--wait", "--collect", "--no-ask-password", "--unit=tailcoat-cmd-redeploy.service", "--uid=deploy", "--property=RuntimeMaxSec=120"} {
		found := false
		for _, a := range args[:sep] {
			found = found || a == want
		}
		if !found {
			t.Errorf("missing %s in %q", want, args[:sep])
		}
	}

	bad := map[string]func(*CommandSpec){
		"unit not ours":       func(s *CommandSpec) { s.Unit = "sshd.service" },
		"unit with option":    func(s *CommandSpec) { s.Unit = "--now" },
		"unit with path":      func(s *CommandSpec) { s.Unit = "tailcoat-cmd-../x.service" },
		"user is an option":   func(s *CommandSpec) { s.User = "--property=User=root" },
		"user empty":          func(s *CommandSpec) { s.User = "" },
		"user numeric":        func(s *CommandSpec) { s.User = "0" },
		"timeout zero":        func(s *CommandSpec) { s.TimeoutSeconds = 0 },
		"timeout huge":        func(s *CommandSpec) { s.TimeoutSeconds = 1 << 30 },
		"no command":          func(s *CommandSpec) { s.Argv = nil },
		"relative program":    func(s *CommandSpec) { s.Argv = []string{"sh", "-c", "id"} },
		"NUL in argument":     func(s *CommandSpec) { s.Argv = []string{"/bin/echo", "a\x00b"} },
		"newline in the name": func(s *CommandSpec) { s.Description = "x\nExecStart=/bin/sh" },
	}
	for name, mutate := range bad {
		spec := good
		spec.Argv = append([]string{}, good.Argv...)
		mutate(&spec)
		if _, err := commandArgs(spec); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCooldownAndRunLimit(t *testing.T) {
	f := newFixture(t)
	if resp := f.runAction(f.operator, "restart-web"); !resp.OK {
		t.Fatalf("first run: %+v", resp)
	}
	// Straight away again: refused, and nothing more runs.
	resp := f.runAction(f.operator, "restart-web")
	if resp.OK || resp.Code != CodeRateLimited {
		t.Errorf("immediate repeat: %+v", resp)
	}
	if e := f.lastAudit(); !strings.Contains(e.Reason, "cooldown") {
		t.Errorf("audit entry = %+v", e)
	}
	// A different action is not held back by the first one's cooldown.
	if resp := f.runAction(f.operator, "stop-worker"); !resp.OK {
		t.Errorf("another action during the cooldown: %+v", resp)
	}
	// After the cooldown the first action runs again.
	f.now = f.now.Add(actionCooldown)
	if resp := f.runAction(f.operator, "restart-web"); !resp.OK {
		t.Errorf("after the cooldown: %+v", resp)
	}
	if n := len(f.runner.ran()); n != 3 {
		t.Errorf("%d runs happened, want 3", n)
	}

	// The limit on everyone together: no more than maxRunsPerMinute in a
	// minute, even with enough actions that none is held back by its own
	// cooldown.
	g := newFixture(t)
	var many strings.Builder
	const count = 6
	for i := 0; i < count; i++ {
		fmt.Fprintf(&many, "[[actions]]\nid = \"restart-%d\"\nlabel = \"Restart %d\"\nkind = \"systemd.restart\"\nunit = \"web%d.service\"\n\n", i, i, i)
	}
	g.writeConfig(many.String())
	step := actionCooldown/count + time.Second
	allowed, limited := 0, 0
	for i := 0; time.Duration(i)*step < time.Minute; i++ {
		resp := g.runAction(g.operator, fmt.Sprintf("restart-%d", i%count))
		switch {
		case resp.OK:
			allowed++
		case resp.Code == CodeRateLimited && g.lastAudit().Reason == "run limit":
			limited++
		default:
			t.Fatalf("run %d: %+v (%s)", i, resp, g.lastAudit().Reason)
		}
		g.now = g.now.Add(step)
	}
	if allowed != maxRunsPerMinute || limited == 0 {
		t.Errorf("%d runs allowed and %d held back in a minute, limit is %d", allowed, limited, maxRunsPerMinute)
	}
	if len(g.runner.ran()) != allowed {
		t.Errorf("runner saw %d runs, %d were reported allowed", len(g.runner.ran()), allowed)
	}
	g.now = g.now.Add(time.Minute)
	if resp := g.runAction(g.operator, "restart-0"); !resp.OK {
		t.Errorf("after a minute the device should be allowed again: %+v", resp)
	}
}

func TestSameActionCannotRunTwiceAtOnce(t *testing.T) {
	f := newFixture(t)
	f.runner.block = make(chan struct{})
	second := newPhone(4)

	first := make(chan Response, 1)
	go func() { first <- f.runAction(f.operator, "restart-web") }()
	deadline := time.Now().Add(2 * time.Second)
	for len(f.runner.ran()) == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	// Someone else asks for the same action while it is running. Move
	// the clock past the cooldown so that only the in-progress rule applies.
	f.now = f.now.Add(actionCooldown + time.Second)
	resp := f.runAction(second, "restart-web")
	if resp.OK || resp.Code != CodeRateLimited {
		t.Errorf("concurrent run: %+v", resp)
	}
	close(f.runner.block)
	if r := <-first; !r.OK {
		t.Errorf("first run: %+v", r)
	}
	if n := len(f.runner.ran()); n != 1 {
		t.Errorf("%d runs happened, want 1", n)
	}
}

func TestAuditLogFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log", "audit.log")
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := OpenAudit(path, log)
	if err != nil {
		t.Fatal(err)
	}
	a.Record(Entry{Time: time.Now(), Event: "run", Outcome: "succeeded", Login: "has \"quotes\"\nand a newline"})
	a.Record(Entry{Time: time.Now(), Event: "run", Outcome: "refused"})

	// Reopening appends; it does not truncate.
	b, err := OpenAudit(path, log)
	if err != nil {
		t.Fatal(err)
	}
	b.Record(Entry{Time: time.Now(), Event: "run", Outcome: "failed"})

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 {
		t.Fatalf("audit log has %d lines, want 3 (one per entry, even with a newline in a field):\n%s", len(lines), data)
	}
	for _, line := range lines {
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Errorf("line is not JSON: %q", line)
		}
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o640 {
		t.Errorf("audit log mode = %04o, want 0640", info.Mode().Perm())
	}
}

func TestSystemctlRefusesBadInputBeforeRunning(t *testing.T) {
	// A path that does not exist: if Run tried to execute, it would fail
	// with a different error than the ones checked here.
	s := &Systemctl{path: "/nonexistent/systemctl"}
	for _, verb := range []string{"", "daemon-reexec", "poweroff", "edit", "restart;reboot", "--help", "RESTART"} {
		if _, err := s.Run(context.Background(), verb, "web.service"); err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("verb %q: err = %v", verb, err)
		}
	}
	for _, unit := range []string{"", "-web.service", "--no-block", "a b.service", "a/b.service", "../x.service", "x.service\nreboot", "x\x00.service"} {
		if _, err := s.Run(context.Background(), "restart", unit); err == nil || !strings.Contains(err.Error(), "not acceptable") {
			t.Errorf("unit %q: err = %v", unit, err)
		}
	}
}

// fakeDocker stands in for the container runtime.
type fakeDocker struct {
	mu    sync.Mutex
	list  []Container
	lists int
	acts  []string
	// logAsks is each request for a container's log.
	logAsks []string
	err     error
	// published is what Published reports, and publishedAsks how often
	// it was asked.
	published     []security.PublishedPort
	publishedAsks int
}

func (d *fakeDocker) Published(context.Context) ([]security.PublishedPort, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.publishedAsks++
	return d.published, d.err
}

func (d *fakeDocker) List(context.Context) ([]Container, bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lists++
	return d.list, false, d.err
}

func (d *fakeDocker) Logs(_ context.Context, name string, q LogQuery) (LogResult, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.logAsks = append(d.logAsks, fmt.Sprintf("%s limit=%d before=%d depth=%d after=%d", name, q.Limit, q.BeforeNS, q.Depth, q.AfterNS))
	return LogResult{Lines: []LogLine{{TimeNS: 5, Depth: 1, Text: "hello from " + name}}, More: true, NowNS: 9}, d.err
}

func (d *fakeDocker) Act(_ context.Context, verb, name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.acts = append(d.acts, verb+" "+name)
	return d.err
}

const containerConfig = `
[containers]
enabled = true

[[actions]]
id = "restart-blog"
label = "Restart the blog"
kind = "container.restart"
container = "blog-web-1"

[[actions]]
id = "stop-blog"
label = "Stop the blog"
kind = "container.stop"
container = "blog-web-1"
`

func TestContainerAction(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(containerConfig)
	resp := f.runAction(f.operator, "restart-blog")
	if !resp.OK || resp.Status != actions.StatusSucceeded {
		t.Fatalf("run = %+v", resp)
	}
	if len(f.docker.acts) != 1 || f.docker.acts[0] != "restart blog-web-1" {
		t.Errorf("docker was asked %q", f.docker.acts)
	}
	if ran := f.runner.ran(); len(ran) != 0 {
		t.Errorf("systemctl was used for a container: %q", ran)
	}
	e := f.lastAudit()
	if e.Outcome != "succeeded" || e.Kind != "container.restart" || e.Container != "blog-web-1" || e.Unit != "" {
		t.Errorf("audit entry = %+v", e)
	}

	// A request cannot say which container, or what to do to it.
	raw := `{"op":"run","action_id":"stop-blog","container":"database","verb":"remove","kind":"container.start"}`
	var req Request
	json.Unmarshal([]byte(raw), &req)
	if resp := f.h.Handle(context.Background(), req); !resp.OK {
		t.Fatalf("run = %+v", resp)
	}
	if got := f.docker.acts[len(f.docker.acts)-1]; got != "stop blog-web-1" {
		t.Errorf("the request changed what was done: %q", got)
	}

	// Docker failing is a failed run, recorded as one.
	f.now = f.now.Add(time.Minute)
	f.docker.err = errors.New("the Docker daemon answered with status 500")
	if resp := f.runAction(f.operator, "restart-blog"); !resp.OK || resp.Status != actions.StatusFailed {
		t.Errorf("run with Docker failing = %+v", resp)
	}
	if e := f.lastAudit(); e.Outcome != "failed" {
		t.Errorf("audit entry = %+v", e)
	}
}

// With no container runtime configured in the helper, a container action is
// refused. Nothing runs, and the audit log says why.
func TestContainerActionWithoutARuntime(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(containerConfig)
	f.h.opts.Docker = nil
	resp := f.runAction(f.operator, "restart-blog")
	if resp.OK || resp.Code != CodeInternal {
		t.Fatalf("run = %+v", resp)
	}
	if len(f.docker.acts) != 0 || len(f.runner.ran()) != 0 {
		t.Error("something ran")
	}
	if e := f.lastAudit(); e.Event != "run" || e.Outcome != "refused" || e.Reason != "no container runtime" {
		t.Errorf("audit entry = %+v", e)
	}
}

func TestListContainers(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(containerConfig)
	f.docker.list = []Container{{ID: "0123456789ab", Name: "blog-web-1", State: "running"}}
	ask := func(p phone) Response {
		return f.h.Handle(context.Background(), Request{Op: OpContainers, Who: p.who})
	}

	// A viewer may look.
	resp := ask(f.viewer)
	if !resp.OK || len(resp.Containers) != 1 || resp.Containers[0].Name != "blog-web-1" {
		t.Fatalf("list = %+v", resp)
	}
	if n := len(f.auditEntries()); n != 0 {
		t.Errorf("a granted list was logged: %d entries", n)
	}
	// Asking again at once does not ask Docker again.
	ask(f.operator)
	ask(f.viewer)
	if f.docker.lists != 1 {
		t.Errorf("Docker was asked %d times for three requests in a row", f.docker.lists)
	}

	// Nothing in the request can widen the question.
	var req Request
	json.Unmarshal([]byte(`{"op":"containers","all":true,"container":"x","inspect":true,"path":"/containers/x/json"}`), &req)
	if resp := f.h.Handle(context.Background(), req); !resp.OK || len(resp.Containers) != 1 {
		t.Errorf("list with extra fields: %+v", resp)
	}
}

// The helper reads the config itself. If the owner has not enabled
// containers, the agent cannot have the list by asking.
func TestListContainersIsOffUnlessTheConfigEnablesIt(t *testing.T) {
	f := newFixture(t) // the usual config has no [containers] section
	f.docker.list = []Container{{ID: "0123456789ab", Name: "secret-project", State: "running"}}
	resp := f.h.Handle(context.Background(), Request{Op: OpContainers, Who: f.operator.who})
	if resp.OK || resp.Code != CodeNotFound || len(resp.Containers) != 0 {
		t.Fatalf("list = %+v", resp)
	}
	if f.docker.lists != 0 {
		t.Error("Docker was asked")
	}
	if e := f.lastAudit(); e.Event != "containers" || e.Outcome != "refused" || e.Reason != "containers not enabled in config" {
		t.Errorf("audit entry = %+v", e)
	}

	// Enabled, but the helper has no runtime: refused and recorded.
	f.writeConfig(containerConfig)
	f.h.opts.Docker = nil
	resp = f.h.Handle(context.Background(), Request{Op: OpContainers, Who: f.operator.who})
	if resp.OK || resp.Code != CodeInternal {
		t.Errorf("with no runtime: %+v", resp)
	}
	if e := f.lastAudit(); e.Reason != "no container runtime" {
		t.Errorf("audit entry = %+v", e)
	}
}

// Docker being stopped is not a refusal and does not fill the audit log.
func TestListContainersWhenDockerIsDown(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(containerConfig)
	f.docker.err = errors.New("cannot reach the Docker daemon at /var/run/docker.sock")
	for i := 0; i < 5; i++ {
		resp := f.h.Handle(context.Background(), Request{Op: OpContainers, Who: f.viewer.who})
		if resp.OK || resp.Code != CodeInternal || strings.Contains(resp.Message, "docker.sock") {
			t.Fatalf("list = %+v", resp)
		}
	}
	if n := len(f.auditEntries()); n != 0 {
		t.Errorf("%d audit entries while Docker was down", n)
	}
	// Five requests in a row did not each wait on Docker.
	if f.docker.lists != 1 {
		t.Errorf("Docker was asked %d times while it was failing", f.docker.lists)
	}
}

const containerLogConfig = `
[[logs]]
id = "blog"
label = "Blog"
container = "blog-web-1"

[[logs]]
id = "syslog"
label = "System log"
path = "/var/log/syslog"
`

func TestContainerLogs(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(containerLogConfig)
	ask := func(p phone, req Request) Response {
		req.Op, req.Who = OpContainerLogs, p.who
		return f.h.Handle(context.Background(), req)
	}

	// A viewer may read a log the config lists. The container read is the
	// one the config names for that ID.
	resp := ask(f.viewer, Request{LogID: "blog", Limit: 50, BeforeNS: 100, Depth: 7})
	if !resp.OK || len(resp.LogLines) != 1 || resp.LogLines[0].Text != "hello from blog-web-1" || !resp.More || resp.NowNS != 9 {
		t.Fatalf("read = %+v", resp)
	}
	if got := f.docker.logAsks; len(got) != 1 || got[0] != "blog-web-1 limit=50 before=100 depth=7 after=0" {
		t.Errorf("docker was asked %q", got)
	}
	if n := len(f.auditEntries()); n != 0 {
		t.Errorf("a granted read was logged: %d entries", n)
	}

	// Refusals. Each asks Docker nothing and is recorded.
	cases := map[string]struct {
		who    phone
		req    Request
		code   string
		reason string
	}{
		"an ID not in config":  {f.viewer, Request{LogID: "database"}, CodeNotFound, "not a container log in the config"},
		"a file log's ID":      {f.viewer, Request{LogID: "syslog"}, CodeNotFound, "not a container log in the config"},
		"a container's name":   {f.viewer, Request{LogID: "blog-web-1"}, CodeNotFound, "not a container log in the config"},
		"no ID":                {f.viewer, Request{}, CodeNotFound, "not a container log in the config"},
		"negative limit":       {f.viewer, Request{LogID: "blog", Limit: -1}, CodeBadRequest, "impossible log query"},
		"negative time":        {f.viewer, Request{LogID: "blog", BeforeNS: -5}, CodeBadRequest, "impossible log query"},
		"before and after":     {f.viewer, Request{LogID: "blog", BeforeNS: 5, AfterNS: 5}, CodeBadRequest, "impossible log query"},
		"an action ID instead": {f.viewer, Request{LogID: "", ActionID: "blog"}, CodeNotFound, "not a container log in the config"},
	}
	for name, c := range cases {
		before := len(f.auditEntries())
		resp := ask(c.who, c.req)
		if resp.OK || resp.Code != c.code || len(resp.LogLines) != 0 {
			t.Errorf("%s: %+v", name, resp)
		}
		e := f.lastAudit()
		if len(f.auditEntries()) != before+1 || e.Event != "container_logs" || e.Outcome != "refused" || e.Reason != c.reason {
			t.Errorf("%s: audit entry = %+v", name, e)
		}
		// The audit log does not repeat an ID the agent made up.
		if strings.Contains(f.audit.String(), "database") {
			t.Errorf("%s: the audit log repeats the requested ID", name)
		}
	}
	if len(f.docker.logAsks) != 1 {
		t.Errorf("a refused request reached Docker: %q", f.docker.logAsks)
	}

	// A request cannot name a container: only the config can.
	var req Request
	json.Unmarshal([]byte(`{"op":"container_logs","log_id":"blog","container":"database","name":"database","path":"/containers/database/logs"}`), &req)
	f.h.Handle(context.Background(), req)
	if got := f.docker.logAsks[len(f.docker.logAsks)-1]; !strings.HasPrefix(got, "blog-web-1 ") {
		t.Errorf("the request chose the container: %q", got)
	}

	// Docker failing is not a refusal and gives no detail.
	f.docker.err = errors.New("the Docker daemon answered with status 501")
	before := len(f.auditEntries())
	if resp := ask(f.viewer, Request{LogID: "blog"}); resp.OK || resp.Code != CodeInternal || strings.Contains(resp.Message, "501") {
		t.Errorf("with Docker failing: %+v", resp)
	}
	if len(f.auditEntries()) != before {
		t.Error("a Docker failure was written to the audit log")
	}
	// No runtime at all.
	f.h.opts.Docker = nil
	if resp := ask(f.viewer, Request{LogID: "blog"}); resp.OK || f.lastAudit().Reason != "no container runtime" {
		t.Errorf("with no runtime: %+v", resp)
	}
}

func TestListCron(t *testing.T) {
	f := newFixture(t)
	f.h.opts.CronRoot = writeTree(t, map[string]string{
		"etc/crontab":                   "0 3 * * * root /usr/local/bin/backup.sh --password=ARG_SECRET\n",
		"var/spool/cron/crontabs/alice": "@daily /home/alice/sync\n",
	})
	ask := func(p phone) Response {
		return f.h.Handle(context.Background(), Request{Op: OpCron, Who: p.who})
	}

	// Off unless the config says otherwise, whoever asks.
	resp := ask(f.operator)
	if resp.OK || resp.Code != CodeNotFound || len(resp.Cron) != 0 {
		t.Fatalf("with cron off: %+v", resp)
	}
	if e := f.lastAudit(); e.Event != "cron" || e.Outcome != "refused" || e.Reason != "cron not enabled in config" {
		t.Errorf("audit entry = %+v", e)
	}

	f.writeConfig("[cron]\nenabled = true\n")
	before := len(f.auditEntries())
	resp = ask(f.viewer)
	if !resp.OK || len(resp.Cron) != 2 || resp.Cron[0].Program != "/usr/local/bin/backup.sh" || resp.Cron[1].User != "alice" {
		t.Fatalf("list = %+v", resp)
	}
	data, _ := json.Marshal(resp)
	if strings.Contains(string(data), "SECRET") || strings.Contains(string(data), "password") {
		t.Errorf("the reply carries an argument: %s", data)
	}
	if len(f.auditEntries()) != before {
		t.Error("a granted read was logged")
	}
	// Nothing in a request can point the helper at another file.
	var req Request
	json.Unmarshal([]byte(`{"op":"cron","path":"/etc/shadow","root":"/root","file":"../../etc/shadow"}`), &req)
	if resp := f.h.Handle(context.Background(), req); !resp.OK || len(resp.Cron) != 2 {
		t.Errorf("with extra fields: %+v", resp)
	}
}
