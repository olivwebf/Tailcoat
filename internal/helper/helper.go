package helper

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/olivwebf/tailcoat/internal/actions"
	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/hardware"
	"github.com/olivwebf/tailcoat/internal/password"
	"github.com/olivwebf/tailcoat/internal/security"
)

const (
	// maxConnections is how many requests are served at once. The agent
	// makes one connection for each request it passes on.
	maxConnections = 32
	// maxLogReads is how many container logs are read at once.
	maxLogReads = 2

	// outcomeStarted marks the audit entry written before a run begins.
	outcomeStarted = "started"

	// No more than this many runs start in any one-minute window,
	// whoever asks for them.
	maxRunsPerMinute = 20

	// The same action cannot be run again within this time, by anyone.
	// Restarting a service in a tight loop is a denial of service.
	actionCooldown = 10 * time.Second
)

// DefaultForegroundWait is how long a run request waits for its action. An
// action still going after that is reported as running and carries on
// without the request. It is shorter than the agent's limit on a call to the
// helper.
const DefaultForegroundWait = 25 * time.Second

// These are variables so that tests can shorten them.
var (
	// verbTimeout bounds one systemctl verb.
	verbTimeout = 30 * time.Second

	// commandGrace is how long past a command's own timeout the helper
	// waits before stopping its unit itself. systemd enforces the timeout;
	// this is the backstop.
	commandGrace = 15 * time.Second
)

// CommandSpec is one command action, ready to run.
type CommandSpec struct {
	// Unit is the transient systemd unit to run it in.
	Unit string
	// Description labels the unit in systemd's own listings.
	Description string
	User        string
	// TimeoutSeconds is enforced by systemd.
	TimeoutSeconds int
	Argv           []string
}

// Runner carries out actions.
type Runner interface {
	// Run performs a systemctl verb on a unit and returns the unit's
	// state afterwards. An error means the verb failed; ctx expiring means
	// it timed out.
	Run(ctx context.Context, verb, unit string) (unitState string, err error)
	// RunCommand runs a command action to completion. An error means it
	// could not be started or exited unsuccessfully; ctx expiring means it
	// overran even the backstop.
	RunCommand(ctx context.Context, spec CommandSpec) error
	// Power restarts the machine or turns it off. The verb is "reboot"
	// or "poweroff".
	Power(ctx context.Context, verb string) error
}

// pendingPower is a reboot or shutdown that has been asked for and not yet
// carried out.
type pendingPower struct {
	actionID string
	kind     string
	verb     string
	at       time.Time
	entry    Entry
	// stop calls off the timer.
	stop func() bool
}

// Options configures a Helper.
type Options struct {
	ConfigPath string
	// AllowUnsafeFiles skips the root-ownership check on the config.
	// Development only.
	AllowUnsafeFiles bool
	// EditsPath is the file of settings changed from the page, which
	// the helper keeps. Empty means config.DefaultEditsPath.
	EditsPath string
	// PasswordPath is the file holding the hash of the server's
	// password, if one has been set. Empty means password.DefaultPath.
	PasswordPath string
	// Audit records every attempt. It must not be nil.
	Audit  *Audit
	Runner Runner
	// Docker reaches the container runtime. Nil means container actions
	// and the container list are refused.
	Docker Docker
	// CronRoot is the directory crontabs are looked for under. Empty
	// means "/". Tests point it elsewhere.
	CronRoot string
	// Smart asks a disk for its health. Nil means disks are listed
	// without it.
	Smart SmartReader
	// DisksRoot is the directory the kernel's list of disks is looked
	// for under. Empty means "/". Tests point it elsewhere.
	DisksRoot string
	// LoginsRoot is the directory the record of failed logins is looked
	// for under. Empty means "/". Tests point it elsewhere.
	LoginsRoot string
	// UFWRoot is the directory ufw's configuration is looked for under.
	// Empty means "/". Tests point it elsewhere.
	UFWRoot string
	// UserExists reports whether a name is an account on this server.
	// Nil means a lookup in the system's user database.
	UserExists func(name string) bool
	// RootProgramCheck decides whether a program may be run as root. Nil
	// means CheckRootProgram.
	RootProgramCheck func(program string) error
	// IsRoot reports whether a user name is root's, under any name. Nil
	// means RunsAsRoot.
	IsRoot func(user string) bool
	// ForegroundWait overrides DefaultForegroundWait. Tests shorten it.
	ForegroundWait time.Duration
	// After calls f once d has passed and returns a function that calls
	// it off. Nil means time.AfterFunc. Tests replace it, so that a
	// power action's delay need not be waited out.
	After func(d time.Duration, f func()) (stop func() bool)
	Log   *slog.Logger
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// Helper checks and runs action requests.
type Helper struct {
	opts Options

	// editMu serialises changes to the page's edits; edits is when the
	// recent ones were made.
	editMu sync.Mutex
	edits  []time.Time

	// passwordMu serialises checks of the password, each of which takes
	// memory; wrong is when the recent wrong ones were given.
	passwordMu sync.Mutex
	wrong      []time.Time

	mu      sync.Mutex
	runs    []time.Time          // when recent runs began, whoever asked
	lastRun map[string]time.Time // action ID → when its last run began
	running map[string]bool      // action ID → a run is in progress
	last    map[string]LastRun   // action ID → how its last run ended
	// pending is the reboot or shutdown waiting out its delay. There is
	// at most one, whichever action asked for it.
	pending *pendingPower

	// logReads holds a slot for each container log being read.
	logReads chan struct{}

	// The last container list, kept for a moment so that the agent
	// cannot make the helper question Docker without pause. It has its
	// own lock: asking Docker can take seconds, and must not hold up an
	// action.
	containersMu        sync.Mutex
	containersAt        time.Time
	containers          []Container
	containersTruncated bool
	// containersFailedAt is when Docker last failed to answer.
	containersFailedAt time.Time

	// The last reading of the crontabs.
	cronMu        sync.Mutex
	cronAt        time.Time
	cron          []CronEntry
	cronTruncated bool

	// The last reading of the disks. Reading takes seconds a disk, so
	// only one runs at a time and its result is kept for minutes.
	disksMu sync.Mutex
	// diskAsked is when each disk was last asked for its health.
	diskAsked   map[string]time.Time
	disksAt     time.Time
	disks       []hardware.Disk
	disksHealth bool

	// The last reading of the failed logins.
	failedMu sync.Mutex
	failedAt time.Time
	failed   *security.FailedLogins
}

// New returns a Helper.
func New(opts Options) *Helper {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.ForegroundWait <= 0 {
		opts.ForegroundWait = DefaultForegroundWait
	}
	if opts.IsRoot == nil {
		opts.IsRoot = RunsAsRoot
	}
	if opts.RootProgramCheck == nil {
		opts.RootProgramCheck = CheckRootProgram
	}
	if opts.After == nil {
		opts.After = func(d time.Duration, f func()) func() bool { return time.AfterFunc(d, f).Stop }
	}
	return &Helper{
		opts:     opts,
		lastRun:  map[string]time.Time{},
		running:  map[string]bool{},
		last:     map[string]LastRun{},
		logReads: make(chan struct{}, maxLogReads),
	}
}

// refusal is a decision not to act, with the reason for the audit log. The
// client is told only the code and a general message.
type refusal struct {
	code    string
	message string
	reason  string
}

func refuse(code, message, reason string) *refusal {
	return &refusal{code: code, message: message, reason: reason}
}

func (r *refusal) response() Response {
	return Response{Code: r.code, Message: r.message}
}

// Handle processes one request.
func (h *Helper) Handle(ctx context.Context, req Request) Response {
	switch req.Op {
	case OpRun:
		return h.run(ctx, req)
	case OpCancel:
		return h.cancel(req)
	case OpStatus:
		return h.status(req)
	case OpContainers:
		return h.listContainers(ctx, req)
	case OpContainerLogs:
		return h.containerLogs(ctx, req)
	case OpCron:
		return h.listCron(req)
	case OpFailedLogins:
		return h.failedLogins(req)
	case OpFirewall:
		return h.firewall(ctx)
	case OpDisks:
		return h.listDisks(ctx, req)
	case OpEdit:
		return h.edit(req)
	}
	h.opts.Audit.Record(Entry{Time: h.opts.Now(), Event: "request", Outcome: "refused", Reason: "unknown operation"})
	return Response{Code: CodeBadRequest, Message: "unknown operation"}
}

// maxWhoText bounds each part of who asked, as recorded.
const maxWhoText = 128

// recordedWho is who asked, as the agent reported it, fit for the audit
// log: cleaned and bounded. The agent took it from tailscaled. The helper
// has no way to check it, so it is the agent's word and is recorded as
// that, never used to decide anything.
func recordedWho(w Who) (login, node string) {
	return clip(security.Clean(w.Login)), clip(security.Clean(w.Node))
}

func clip(s string) string {
	if len(s) <= maxWhoText {
		return s
	}
	s = s[:maxWhoText]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

// loadActions reads the config's actions afresh. They are read on every
// request, so a change, such as an action taken out, takes effect at once
// and there is no cached copy to go stale. If the config cannot be read or
// is invalid, nothing is allowed.
func (h *Helper) loadActions() ([]config.Action, error) {
	cfg, err := h.loadConfig()
	return cfg.Actions, err
}

func (h *Helper) loadConfig() (config.Config, error) {
	cfg, err := config.Load(h.opts.ConfigPath, h.loadOptions())
	if err != nil {
		return config.Config{}, fmt.Errorf("config: %w", err)
	}
	return cfg, nil
}

func findAction(list []config.Action, id string) (config.Action, bool) {
	for _, a := range list {
		if a.ID == id {
			return a, true
		}
	}
	return config.Action{}, false
}

// run answers OpRun.
//
// The helper has no way of its own to know who asked. Whoever can reach the
// agent's account can ask for any action the config allows, and the helper
// will carry it out within the limits below. What it decides from is the
// config alone: which actions exist, what each does, the checks on a
// command that runs as root, and which accounts may run actions at all.
// Who asked is recorded, and held to that list, as the agent said.
func (h *Helper) run(ctx context.Context, req Request) Response {
	now := h.opts.Now()
	entry := Entry{Time: now, Event: "run"}
	entry.Login, entry.Node = recordedWho(req.Who)
	deny := func(ref *refusal) Response {
		entry.Outcome, entry.Reason = "refused", ref.reason
		h.opts.Audit.Record(entry)
		return ref.response()
	}
	cfg, err := h.loadConfig()
	if err != nil {
		h.opts.Log.Error("refusing all actions", "err", err)
		return deny(refuse(CodeInternal, "actions are unavailable", "config unreadable"))
	}
	action, ok := findAction(cfg.Actions, req.ActionID)
	if !ok {
		// Record that it was unknown, not what it was: the ID has been
		// checked against nothing.
		return deny(refuse(CodeNotFound, "no such action", "unknown action"))
	}
	entry.ActionID = action.ID
	// The config may name the accounts that run actions. Who asked is as
	// the agent said: this holds against a device that is not on the
	// list, not against an agent that has been taken over, which the
	// config's own list of actions is the limit for.
	if !cfg.Access.MayAct(req.Who.Login) {
		return deny(refuse(CodeForbidden, "this account may not run actions on this server", "account may not run actions"))
	}
	// An action added from the page was added with the server's password.
	// If the password has since been cleared, nothing stands behind it
	// any more, and it waits until one is set again.
	if cfg.Edits.HasAction(action.ID) {
		if _, err := h.passwordHash(); errors.Is(err, password.ErrNotSet) {
			return deny(refuse(CodeForbidden, "this action was added from the page, and runs only while the server has a password; set one with: sudo tailcoat password set", "page action with no password set"))
		}
	}
	// Work out what will run, from the config alone.
	entry.Kind = action.Kind
	var job func(ctx context.Context) (unitState string, err error)
	var timeout time.Duration
	powerVerb, isPower := actions.PowerVerb(action.Kind)
	if isPower {
		// Nothing to prepare: a power action names nothing. It is
		// scheduled below, once the request has been checked.
	} else if verb, isContainer := actions.ContainerVerb(action.Kind); isContainer {
		if h.opts.Docker == nil {
			return deny(refuse(CodeInternal, "this action is not set up correctly on the server", "no container runtime"))
		}
		name := action.Container
		entry.Container = name
		timeout = verbTimeout
		job = func(ctx context.Context) (string, error) { return "", h.opts.Docker.Act(ctx, verb, name) }
	} else if action.Kind == config.KindCommand {
		spec := CommandSpec{
			Unit:           actions.CommandUnit(action.ID),
			Description:    "Tailcoat action: " + action.Label,
			User:           action.User,
			TimeoutSeconds: action.CommandTimeout(),
			Argv:           append([]string{}, action.Run...),
		}
		entry.Unit, entry.Program = spec.Unit, spec.Argv[0]
		timeout = time.Duration(spec.TimeoutSeconds)*time.Second + commandGrace
		job = func(ctx context.Context) (string, error) { return "", h.opts.Runner.RunCommand(ctx, spec) }
	} else {
		verb, ok := actions.Verb(action.Kind)
		if !ok {
			return deny(refuse(CodeInternal, "actions are unavailable", "unknown action kind"))
		}
		entry.Unit = action.Unit
		timeout = verbTimeout
		job = func(ctx context.Context) (string, error) { return h.opts.Runner.Run(ctx, verb, action.Unit) }
	}

	// A command that runs as root must be a file only root can change.
	if action.Kind == config.KindCommand && h.opts.IsRoot(action.User) {
		if err := h.opts.RootProgramCheck(action.Run[0]); err != nil {
			h.opts.Log.Error("refusing a command that runs as root", "action", action.ID, "err", err)
			return deny(refuse(CodeInternal, "this action is not set up safely on the server", "unsafe program: "+err.Error()))
		}
	}

	// Once the owner has set a password, a command runs only with it.
	if action.Kind == config.KindCommand {
		if ref := h.needPassword(req.Password, false); ref != nil {
			return deny(ref)
		}
	}

	// The limits.
	h.mu.Lock()
	recent := h.runs[:0]
	for _, t := range h.runs {
		if now.Sub(t) < time.Minute && !t.After(now) {
			recent = append(recent, t)
		}
	}
	h.runs = recent
	var limit *refusal
	switch {
	case len(recent) >= maxRunsPerMinute:
		limit = refuse(CodeRateLimited, "too many actions; wait a minute", "run limit")
	case isPower && h.pending != nil:
		limit = refuse(CodeConflict, "a reboot or shutdown is already scheduled; cancel it first", "power action already scheduled")
	case h.running[action.ID]:
		limit = refuse(CodeRateLimited, "this action is already running", "action already running")
	case now.Sub(h.lastRun[action.ID]) < actionCooldown:
		limit = refuse(CodeRateLimited, "this action was run a moment ago; wait a few seconds", "action cooldown")
	}
	if limit != nil {
		h.mu.Unlock()
		return deny(limit)
	}
	h.runs = append(h.runs, now)
	h.lastRun[action.ID] = now
	if isPower {
		// The machine does not go down now. It goes down when the
		// delay has passed, if nobody has cancelled and the action is
		// still in the config; see firePower.
		delay := time.Duration(action.PowerDelay()) * time.Second
		p := &pendingPower{actionID: action.ID, kind: action.Kind, verb: powerVerb, at: now.Add(delay), entry: entry}
		h.pending = p
		p.stop = h.opts.After(delay, func() { h.firePower(p) })
		h.mu.Unlock()
		entry.Outcome, entry.Reason = actions.StatusScheduled, fmt.Sprintf("in %d seconds", action.PowerDelay())
		if err := h.opts.Audit.Record(entry); err != nil {
			// What cannot be recorded is not done.
			h.mu.Lock()
			if h.pending == p {
				h.pending = nil
				p.stop()
			}
			h.mu.Unlock()
			return Response{Code: CodeInternal, Message: "actions are unavailable"}
		}
		at := p.at.UTC()
		return Response{OK: true, Status: actions.StatusScheduled, RunsAt: &at}
	}
	h.running[action.ID] = true
	h.mu.Unlock()

	// Say that it is starting before starting it. A run that outlives
	// the helper, or takes the helper down with it, is then still on the
	// record. And if the record cannot be written, nothing runs.
	begun := entry
	begun.Outcome = outcomeStarted
	if err := h.opts.Audit.Record(begun); err != nil {
		h.mu.Lock()
		delete(h.running, action.ID)
		h.mu.Unlock()
		return Response{Code: CodeInternal, Message: "actions are unavailable"}
	}

	// Run it apart from this request. A command may take minutes, and the
	// request, or the browser's connection, may not last that long. Whatever
	// happens to the request, the action finishes and is recorded.
	done := make(chan Response, 1)
	// The run gets its own copy of the entry: the request below may write
	// a "running" entry from the same one while the run goes on.
	base := entry
	go func() {
		// A fault here must not end the helper either, and must not
		// leave the action marked as running for ever.
		defer func() {
			if r := recover(); r != nil {
				h.opts.Log.Error("a run ended in a fault", "action", action.ID, "kind", fmt.Sprintf("%T", r))
				final := base
				final.Time = h.opts.Now()
				final.Outcome, final.Reason = actions.StatusFailed, "the run ended in a fault in the helper"
				h.opts.Audit.Record(final)
				h.mu.Lock()
				delete(h.running, action.ID)
				h.last[action.ID] = LastRun{Time: final.Time.UTC().Truncate(time.Second), Status: actions.StatusFailed}
				h.mu.Unlock()
				done <- Response{OK: true, Status: actions.StatusFailed}
			}
		}()
		runCtx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		started := time.Now()
		unitState, runErr := job(runCtx)
		duration := time.Since(started)

		resp := Response{OK: true, DurationMS: duration.Milliseconds(), UnitState: unitState}
		switch {
		case runErr == nil:
			resp.Status = actions.StatusSucceeded
		case runCtx.Err() != nil:
			resp.Status = actions.StatusTimeout
		default:
			resp.Status = actions.StatusFailed
		}

		final := base
		final.Time = h.opts.Now()
		final.Outcome, final.DurationMS, final.UnitState = resp.Status, resp.DurationMS, unitState
		if runErr != nil {
			final.Reason = runErr.Error()
		}
		h.opts.Audit.Record(final)

		h.mu.Lock()
		delete(h.running, action.ID)
		h.last[action.ID] = LastRun{Time: final.Time.UTC().Truncate(time.Second), Status: resp.Status, DurationMS: resp.DurationMS}
		h.mu.Unlock()
		done <- resp
	}()

	wait := time.NewTimer(h.opts.ForegroundWait)
	defer wait.Stop()
	select {
	case resp := <-done:
		return resp
	case <-wait.C:
		still := entry
		still.Time = h.opts.Now()
		still.Outcome, still.Reason = actions.StatusRunning, "still running when the request was answered"
		h.opts.Audit.Record(still)
		return Response{OK: true, Status: actions.StatusRunning, DurationMS: h.opts.ForegroundWait.Milliseconds()}
	}
}

// firePower carries out a scheduled reboot or shutdown, if it still should
// be. The config is read again first: in the time since it was asked for,
// the action may have been taken out of the config, which calls it off.
func (h *Helper) firePower(p *pendingPower) {
	h.mu.Lock()
	if h.pending != p {
		// Cancelled, as the timer went off.
		h.mu.Unlock()
		return
	}
	h.pending = nil
	h.mu.Unlock()

	entry := p.entry
	entry.Time = h.opts.Now()
	finish := func(status, reason string, duration time.Duration) {
		entry.Time = h.opts.Now()
		entry.Outcome, entry.Reason, entry.DurationMS = status, reason, duration.Milliseconds()
		h.opts.Audit.Record(entry)
		h.mu.Lock()
		delete(h.running, p.actionID)
		h.last[p.actionID] = LastRun{Time: entry.Time.UTC().Truncate(time.Second), Status: status, DurationMS: duration.Milliseconds()}
		h.mu.Unlock()
	}

	// This runs on a timer's goroutine. A fault here is recorded and
	// the helper carries on.
	defer func() {
		if r := recover(); r != nil {
			h.opts.Log.Error("a scheduled power action ended in a fault", "action", p.actionID, "kind", fmt.Sprintf("%T", r))
			finish(actions.StatusFailed, "ended in a fault in the helper", 0)
		}
	}()

	actionList, err := h.loadActions()
	if err != nil {
		h.opts.Log.Error("calling off a scheduled power action", "err", err)
		finish(actions.StatusCancelled, "config unreadable", 0)
		return
	}
	if a, ok := findAction(actionList, p.actionID); !ok || a.Kind != p.kind {
		finish(actions.StatusCancelled, "action removed from config", 0)
		return
	}

	// Record that it is starting before starting it. If it works, there
	// may be no chance to write anything afterwards.
	h.mu.Lock()
	h.running[p.actionID] = true
	h.mu.Unlock()
	entry.Outcome, entry.Reason = actions.StatusRunning, "delay passed; starting"
	if err := h.opts.Audit.Record(entry); err != nil {
		finish(actions.StatusCancelled, "the audit log cannot be written", 0)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), verbTimeout)
	defer cancel()
	started := time.Now()
	runErr := h.opts.Runner.Power(ctx, p.verb)
	switch {
	case runErr == nil:
		finish(actions.StatusSucceeded, "", time.Since(started))
	case ctx.Err() != nil:
		finish(actions.StatusTimeout, runErr.Error(), time.Since(started))
	default:
		finish(actions.StatusFailed, runErr.Error(), time.Since(started))
	}
}

// cancel answers OpCancel: it calls off a reboot or shutdown that has been
// scheduled and has not happened yet.
//
// Cancelling needs nothing but a request: it only ever stops something.
func (h *Helper) cancel(req Request) Response {
	now := h.opts.Now()
	// The action's ID goes in the record only once it has been matched
	// against what is scheduled. Until then it is only what the agent sent.
	entry := Entry{Time: now, Event: "run"}
	entry.Login, entry.Node = recordedWho(req.Who)
	deny := func(ref *refusal) Response {
		entry.Outcome, entry.Reason = "refused", "cancel: "+ref.reason
		h.opts.Audit.Record(entry)
		return ref.response()
	}

	h.mu.Lock()
	p := h.pending
	if p == nil || p.actionID != req.ActionID {
		h.mu.Unlock()
		return deny(refuse(CodeConflict, "nothing is scheduled to cancel", "nothing scheduled"))
	}
	h.pending = nil
	p.stop()
	h.last[p.actionID] = LastRun{Time: now.UTC().Truncate(time.Second), Status: actions.StatusCancelled}
	h.mu.Unlock()

	entry.ActionID = p.actionID
	entry.Kind, entry.Outcome, entry.Reason = p.kind, actions.StatusCancelled, "cancelled from the web page"
	h.opts.Audit.Record(entry)
	return Response{OK: true, Status: actions.StatusCancelled}
}

// status reports, for each action in the config, whether it is running and
// how its last run ended.
func (h *Helper) status(req Request) Response {
	actionList, err := h.loadActions()
	if err != nil {
		h.opts.Log.Error("refusing all actions", "err", err)
		h.opts.Audit.Record(Entry{Time: h.opts.Now(), Event: "status", Outcome: "refused", Reason: "config unreadable"})
		return Response{Code: CodeInternal, Message: "actions are unavailable"}
	}
	// A granted request is not logged: it changes nothing, and the page
	// asks every few seconds while it shows the list.
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]ActionStatus, 0, len(actionList))
	for _, a := range actionList {
		st := ActionStatus{ID: a.ID, Running: h.running[a.ID]}
		if h.pending != nil && h.pending.actionID == a.ID {
			at := h.pending.at.UTC()
			st.PendingUntil = &at
		}
		if last, ok := h.last[a.ID]; ok {
			st.Last = &last
		}
		out = append(out, st)
	}
	// A password file that cannot be used counts as a password: what
	// needs one is then refused, not let through.
	_, err = h.passwordHash()
	return Response{OK: true, Actions: out, PasswordSet: !errors.Is(err, password.ErrNotSet)}
}

const (
	// containerListFor is how long a container list is reused, and how
	// long after a failure Docker is left alone.
	containerListFor = 3 * time.Second

	// containerListTimeout bounds one reading of the list. It is short
	// enough that the agent can still answer its client in time when
	// Docker has hung.
	containerListTimeout = 6 * time.Second
)

// listContainers answers OpContainers.
//
// This is the helper's first read-only question: something only root can
// see, passed to the agent in a reduced form. The agent cannot choose what
// is asked or about which container. It gets the same fixed list, or
// nothing.
func (h *Helper) listContainers(ctx context.Context, req Request) Response {
	now := h.opts.Now()
	refused := func(code, message, reason string) Response {
		h.opts.Audit.Record(Entry{Time: now, Event: "containers", Outcome: "refused", Reason: reason})
		return Response{Code: code, Message: message}
	}
	cfg, err := config.Load(h.opts.ConfigPath, h.loadOptions())
	if err != nil {
		h.opts.Log.Error("refusing to list containers", "err", err)
		return refused(CodeInternal, "containers are unavailable", "config unreadable")
	}
	if !cfg.Containers.Enabled {
		return refused(CodeNotFound, "containers are not enabled on this server", "containers not enabled in config")
	}
	if h.opts.Docker == nil {
		return refused(CodeInternal, "containers are unavailable", "no container runtime")
	}

	h.containersMu.Lock()
	defer h.containersMu.Unlock()
	// The wall clock decides freshness here, not the injected one: it is
	// about load on Docker, not about anything recorded.
	if h.containers != nil && time.Since(h.containersAt) < containerListFor {
		return Response{OK: true, Containers: h.containers, Truncated: h.containersTruncated}
	}
	// If Docker has just failed to answer, do not make every waiting
	// request find that out again, one timeout after another.
	if time.Since(h.containersFailedAt) < containerListFor {
		return Response{Code: CodeInternal, Message: "containers are unavailable"}
	}
	listCtx, cancel := context.WithTimeout(ctx, containerListTimeout)
	defer cancel()
	list, truncated, err := h.opts.Docker.List(listCtx)
	if err != nil {
		h.containers, h.containersFailedAt = nil, time.Now()
		// Not a refusal: the request was allowed and Docker could not
		// answer. It goes to the log, not the audit log, which would
		// otherwise fill while Docker is stopped.
		h.opts.Log.Warn("cannot list containers", "err", err)
		return Response{Code: CodeInternal, Message: "containers are unavailable"}
	}
	if list == nil {
		list = []Container{}
	}
	h.containers, h.containersTruncated, h.containersAt = list, truncated, time.Now()
	return Response{OK: true, Containers: list, Truncated: truncated}
}

// cronListFor is how long a reading of the crontabs is reused.
const cronListFor = 30 * time.Second

// listCron answers OpCron: every user's cron entries, reduced to schedule,
// user and program name. Only root can read other users' crontabs, which is
// why the helper does it.
func (h *Helper) listCron(req Request) Response {
	now := h.opts.Now()
	refused := func(code, message, reason string) Response {
		h.opts.Audit.Record(Entry{Time: now, Event: "cron", Outcome: "refused", Reason: reason})
		return Response{Code: code, Message: message}
	}
	cfg, err := config.Load(h.opts.ConfigPath, h.loadOptions())
	if err != nil {
		h.opts.Log.Error("refusing to list cron entries", "err", err)
		return refused(CodeInternal, "cron entries are unavailable", "config unreadable")
	}
	if !cfg.Cron.Enabled {
		return refused(CodeNotFound, "cron entries are not enabled on this server", "cron not enabled in config")
	}

	h.cronMu.Lock()
	defer h.cronMu.Unlock()
	if h.cron == nil || time.Since(h.cronAt) >= cronListFor {
		root := h.opts.CronRoot
		if root == "" {
			root = "/"
		}
		list, truncated := ReadCron(root)
		if list == nil {
			list = []CronEntry{}
		}
		h.cron, h.cronTruncated, h.cronAt = list, truncated, time.Now()
	}
	return Response{OK: true, Cron: h.cron, Truncated: h.cronTruncated}
}

// SmartReader asks one disk for its health and returns smartctl's JSON
// report. *Systemctl implements it.
type SmartReader interface {
	CanReadSmart() bool
	ReadSmart(ctx context.Context, disk string) ([]byte, error)
}

const (
	// disksFor is how long a reading of the disks is reused. What a disk
	// says of its health changes over days.
	disksFor = 10 * time.Minute
	// disksBudget bounds one reading of every disk. A disk that would
	// take it past this keeps what was known of it before.
	disksBudget = 30 * time.Second
	// maxUnaskedFor is how long a disk that there was no time to ask
	// keeps a verdict of healthy.
	maxUnaskedFor = time.Hour
	// diskTimeout bounds the reading of one disk, a little beyond the
	// limit systemd is given, which should end it first.
	diskTimeout = (smartTimeoutSeconds + 3) * time.Second
)

// listDisks answers OpDisks: the machine's disks, and for each that keeps
// one, its own verdict on its health and a few figures behind it. Asking a
// disk takes root, which is why the helper does it. The request chooses
// nothing: not which disks, and not what is asked of them.
func (h *Helper) listDisks(ctx context.Context, req Request) Response {
	now := h.opts.Now()
	refused := func(code, message, reason string) Response {
		h.opts.Audit.Record(Entry{Time: now, Event: "disks", Outcome: "refused", Reason: reason})
		return Response{Code: code, Message: message}
	}
	cfg, err := config.Load(h.opts.ConfigPath, h.loadOptions())
	if err != nil {
		h.opts.Log.Error("refusing to read the disks", "err", err)
		return refused(CodeInternal, "disk health is unavailable", "config unreadable")
	}
	if !cfg.Hardware.Enabled {
		return refused(CodeNotFound, "the hardware view is not enabled on this server", "hardware not enabled in config")
	}

	h.disksMu.Lock()
	defer h.disksMu.Unlock()
	if h.disks == nil || time.Since(h.disksAt) >= disksFor {
		root := h.opts.DisksRoot
		if root == "" {
			root = "/"
		}
		list, known := hardware.ListDisks(root)
		if !known {
			return Response{Code: CodeInternal, Message: "disk health is unavailable"}
		}
		h.disks, h.disksHealth, h.disksAt = h.readHealth(ctx, list), h.canReadSmart(), time.Now()
	}
	at := h.disksAt.UTC()
	return Response{OK: true, Disks: h.disks, HealthKnown: h.disksHealth, DisksCheckedAt: &at}
}

func (h *Helper) canReadSmart() bool { return h.opts.Smart != nil && h.opts.Smart.CanReadSmart() }

// readHealth asks each disk in list that can be asked, and returns the
// list with the answers filled in. A disk that is asleep, or that there
// was no time left for, keeps what the last reading said of it. One that
// was asked and gave no usable answer keeps it only if it was failing.
func (h *Helper) readHealth(ctx context.Context, list []hardware.Disk) []hardware.Disk {
	before := map[string]hardware.Disk{}
	for _, d := range h.disks {
		before[d.Name] = d
	}
	keep := func(d *hardware.Disk) {
		// The same name and size is taken to be the same disk.
		if old, ok := before[d.Name]; ok && old.SizeBytes == d.SizeBytes {
			*d = old
		}
	}
	// A disk there was no time to ask keeps its last answer, but not for
	// ever: on a machine with many slow disks the same ones could be
	// passed over every time. After maxUnaskedFor a verdict of healthy
	// is dropped, as for a disk that has gone silent.
	asked := map[string]time.Time{}
	keepForNow := func(d *hardware.Disk) {
		if at, ok := h.diskAsked[d.Name]; ok && time.Since(at) < maxUnaskedFor {
			keep(d)
			asked[d.Name] = at
			return
		}
		if old, ok := before[d.Name]; ok && old.SizeBytes == d.SizeBytes && old.Health == hardware.HealthFailing {
			*d = old
		}
	}
	defer func() { h.diskAsked = asked }()
	// A disk that stops answering does not keep a verdict of healthy: it
	// may have stopped because it died. It does keep a verdict of
	// failing, for the same reason.
	keepIfFailing := func(d *hardware.Disk) {
		if old, ok := before[d.Name]; ok && old.SizeBytes == d.SizeBytes && old.Health == hardware.HealthFailing {
			*d = old
		}
	}
	deadline := time.Now().Add(disksBudget)
	for i := range list {
		d := &list[i]
		if !hardware.HasSmart(d.Name) || !h.canReadSmart() {
			continue
		}
		if time.Now().Add(diskTimeout).After(deadline) || ctx.Err() != nil {
			keepForNow(d)
			continue
		}
		asked[d.Name] = time.Now()
		readCtx, cancel := context.WithTimeout(ctx, diskTimeout)
		report, err := h.opts.Smart.ReadSmart(readCtx, d.Name)
		cancel()
		if err != nil {
			h.opts.Log.Warn("could not read a disk's health", "disk", d.Name, "err", err)
			keepIfFailing(d)
			continue
		}
		switch err := hardware.ApplySmart(d, report); {
		case errors.Is(err, hardware.ErrAsleep):
			keep(d)
			d.Asleep = true
		case errors.Is(err, hardware.ErrNoVerdict):
			// Common and not worth a warning: a disk behind a
			// controller that passes nothing through. But a disk
			// that was failing and now says nothing is still failing.
			keepIfFailing(d)
		case err != nil:
			h.opts.Log.Warn("a disk's health report could not be read", "disk", d.Name)
			keepIfFailing(d)
		}
	}
	return list
}

// failedLoginsFor is how long a reading of the failed logins is reused.
const failedLoginsFor = 30 * time.Second

// failedLogins answers OpFailedLogins: how many logins failed lately, and
// from where. The record is readable only by root, which is why the helper
// reads it. The request chooses nothing: not the file, not how far back.
func (h *Helper) failedLogins(req Request) Response {
	now := h.opts.Now()
	refused := func(code, message, reason string) Response {
		h.opts.Audit.Record(Entry{Time: now, Event: "failed_logins", Outcome: "refused", Reason: reason})
		return Response{Code: code, Message: message}
	}
	cfg, err := config.Load(h.opts.ConfigPath, h.loadOptions())
	if err != nil {
		h.opts.Log.Error("refusing to read failed logins", "err", err)
		return refused(CodeInternal, "failed logins are unavailable", "config unreadable")
	}
	if !cfg.Security.Enabled {
		return refused(CodeNotFound, "the security overview is not enabled on this server", "security not enabled in config")
	}

	h.failedMu.Lock()
	defer h.failedMu.Unlock()
	if h.failed == nil || time.Since(h.failedAt) >= failedLoginsFor {
		root := h.opts.LoginsRoot
		if root == "" {
			root = "/"
		}
		exists := h.opts.UserExists
		if exists == nil {
			exists = userExists
		}
		summary, err := security.ReadFailedLogins(root, now, exists)
		if err != nil {
			// A system that keeps no such record is not a refusal,
			// and the agent learns only that there is no answer.
			return Response{Code: CodeInternal, Message: "failed logins are unavailable"}
		}
		h.failed, h.failedAt = &summary, time.Now()
	}
	return Response{OK: true, FailedLogins: h.failed}
}

// userExists reports whether name is an account on this server.
func userExists(name string) bool {
	if !cronUserPattern.MatchString(name) {
		return false
	}
	_, err := user.Lookup(name)
	return err == nil
}

// containerLogTimeout bounds one reading of a container's log.
const containerLogTimeout = 8 * time.Second

// containerLogs answers OpContainerLogs.
//
// The request names a log source by its ID in the config. The helper looks
// the ID up in the config it reads itself, and reads the container that
// entry names. An ID that is not a container log source in the config gets
// nothing, so the agent cannot use this to read any container it likes.
func (h *Helper) containerLogs(ctx context.Context, req Request) Response {
	now := h.opts.Now()
	refused := func(code, message, reason string) Response {
		h.opts.Audit.Record(Entry{Time: now, Event: "container_logs", Outcome: "refused", Reason: reason})
		return Response{Code: code, Message: message}
	}
	cfg, err := config.Load(h.opts.ConfigPath, h.loadOptions())
	if err != nil {
		h.opts.Log.Error("refusing to read a container log", "err", err)
		return refused(CodeInternal, "the log cannot be read right now", "config unreadable")
	}
	container := ""
	for _, l := range cfg.Logs {
		if l.ID == req.LogID && l.Container != "" {
			container = l.Container
		}
	}
	if container == "" {
		// The ID came from the agent. Record that it was unknown, not
		// what it was.
		return refused(CodeNotFound, "no such log", "not a container log in the config")
	}
	if req.Limit < 0 || req.BeforeNS < 0 || req.AfterNS < 0 || req.Depth < 0 || (req.BeforeNS > 0 && req.AfterNS > 0) {
		return refused(CodeBadRequest, "request is malformed", "impossible log query")
	}
	if h.opts.Docker == nil {
		return refused(CodeInternal, "the log cannot be read right now", "no container runtime")
	}

	// Each reading can hold tens of megabytes while it is sorted. Only a
	// few are made at once, however many the agent asks for.
	select {
	case h.logReads <- struct{}{}:
		defer func() { <-h.logReads }()
	default:
		return refused(CodeRateLimited, "the server is busy; try again shortly", "too many log readings at once")
	}

	logCtx, cancel := context.WithTimeout(ctx, containerLogTimeout)
	defer cancel()
	res, err := h.opts.Docker.Logs(logCtx, container, LogQuery{Limit: req.Limit, BeforeNS: req.BeforeNS, Depth: req.Depth, AfterNS: req.AfterNS})
	if err != nil {
		// As with the container list: Docker failing is not a refusal.
		h.opts.Log.Debug("cannot read a container log", "log", req.LogID, "err", err)
		return Response{Code: CodeInternal, Message: "the log cannot be read right now"}
	}
	return Response{OK: true, LogLines: res.Lines, More: res.More, NowNS: res.NowNS}
}

// Serve accepts connections on a Unix socket at path until ctx is cancelled.
//
// allowedUID is the user the agent runs as. Only that user and root may
// connect; the check uses the kernel's record of who is at the other end,
// not anything the peer says. The socket is created with mode 0660, so the
// directory's and socket's group decide who can reach it at all.
func (h *Helper) Serve(ctx context.Context, path string, allowedUID uint32) error {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer os.Remove(path)
	if err := os.Chmod(path, 0o660); err != nil {
		ln.Close()
		return err
	}
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	// Each request has its own connection, and each connection its own
	// goroutine. The number at once is bounded, so that whoever holds the
	// agent's account cannot make the helper, which is root, use memory
	// and descriptors without limit. One over the limit is closed; the
	// agent reports the helper as busy and the page tries again.
	slots := make(chan struct{}, maxConnections)
	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			// Out of descriptors, most likely. That passes; a helper
			// that gave up here would take every action with it.
			if delay == 0 {
				h.opts.Log.Error("cannot accept a connection; trying again", "err", err)
				delay = 10 * time.Millisecond
			} else if delay *= 2; delay > time.Second {
				delay = time.Second
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(delay):
			}
			continue
		}
		delay = 0
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				h.serveConn(ctx, conn.(*net.UnixConn), allowedUID)
			}()
		default:
			// Turned away, and on the record: a helper kept busy
			// on purpose refuses everything, cancelling a reboot
			// included, and that should not happen unseen.
			conn.Close()
			h.opts.Audit.Record(Entry{Time: h.opts.Now(), Event: "request", Outcome: "refused", Reason: "too many connections at once"})
		}
	}
}

func (h *Helper) serveConn(ctx context.Context, conn *net.UnixConn, allowedUID uint32) {
	defer conn.Close()
	// One request going wrong must not end the helper: its restart would
	// forget who is locked out and what is scheduled. The value is not
	// logged, since it may hold text from the request.
	defer func() {
		if r := recover(); r != nil {
			h.opts.Log.Error("a request ended in a fault and was dropped", "kind", fmt.Sprintf("%T", r))
		}
	}()
	uid, err := peerUID(conn)
	if err != nil || (uid != 0 && uid != allowedUID) {
		h.opts.Log.Warn("connection refused", "uid", uid)
		h.opts.Audit.Record(Entry{Time: h.opts.Now(), Event: "request", Outcome: "refused", Reason: "connection from a user that is not the agent"})
		return
	}

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReaderSize(conn, maxMessage).ReadSlice('\n')
	if err != nil {
		// Too long, cut short, or never sent. A connection that is
		// opened and held without a request is how the helper would
		// be kept busy, so it is recorded.
		h.opts.Audit.Record(Entry{Time: h.opts.Now(), Event: "request", Outcome: "refused", Reason: "no complete request arrived"})
		return
	}
	conn.SetReadDeadline(time.Time{})

	var req Request
	var resp Response
	if err := json.Unmarshal(line, &req); err == nil {
		resp = h.Handle(ctx, req)
	} else {
		h.opts.Audit.Record(Entry{Time: h.opts.Now(), Event: "request", Outcome: "refused", Reason: "malformed request"})
		resp = Response{Code: CodeBadRequest, Message: "request is malformed"}
	}
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	conn.Write(append(data, '\n'))
}

// peerUID returns the user ID of the process at the other end of the socket.
func peerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	if cred == nil {
		return 0, errors.New("no peer credentials")
	}
	return cred.Uid, nil
}

// firewallDockerTimeout bounds the question to Docker about published
// ports, which must not hold up the security overview.
const firewallDockerTimeout = 5 * time.Second

// firewall answers OpFirewall: ufw's setting, default and rules, which
// only root can read, and the host ports Docker publishes.
func (h *Helper) firewall(ctx context.Context) Response {
	now := h.opts.Now()
	cfg, err := config.Load(h.opts.ConfigPath, h.loadOptions())
	if err != nil {
		h.opts.Log.Error("refusing to read the firewall", "err", err)
		h.opts.Audit.Record(Entry{Time: now, Event: "firewall", Outcome: "refused", Reason: "config unreadable"})
		return Response{Code: CodeInternal, Message: "the firewall's rules are unavailable"}
	}
	if !cfg.Security.Enabled {
		h.opts.Audit.Record(Entry{Time: now, Event: "firewall", Outcome: "refused", Reason: "security not enabled in config"})
		return Response{Code: CodeNotFound, Message: "the security overview is not enabled on this server"}
	}
	root := h.opts.UFWRoot
	if root == "" {
		root = "/"
	}
	read := func(name string) ([]byte, error) {
		f, err := os.Open(filepath.Join(root, name))
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return io.ReadAll(io.LimitReader(f, 1<<20))
	}
	conf, err := read("etc/ufw/ufw.conf")
	if err != nil {
		// No ufw: nothing to say, which is not a failure.
		return Response{OK: true}
	}
	fw := security.FirewallRules{Enabled: security.ParseUFWEnabled(conf), Rules: []security.UFWRule{}, Published: []security.PublishedPort{}}
	if data, err := read("etc/default/ufw"); err == nil {
		fw.DefaultIncoming = security.ParseUFWDefaultIncoming(data)
	}
	for _, f := range []struct {
		name string
		v6   bool
	}{{"etc/ufw/user.rules", false}, {"etc/ufw/user6.rules", true}} {
		if data, err := read(f.name); err == nil {
			fw.Rules = append(fw.Rules, security.ParseUFWRules(data, f.v6)...)
		}
	}
	if len(fw.Rules) > security.MaxUFWRules {
		fw.Rules = fw.Rules[:security.MaxUFWRules]
	}

	// Docker is asked only if the config already has the helper talk to
	// it. Otherwise the agent says that published ports cannot be told.
	if usesDocker(cfg) && h.opts.Docker != nil {
		dctx, cancel := context.WithTimeout(ctx, firewallDockerTimeout)
		published, err := h.opts.Docker.Published(dctx)
		cancel()
		if err == nil {
			fw.Published, fw.PublishedKnown = append(fw.Published, published...), true
		} else {
			h.opts.Log.Warn("cannot ask Docker which ports it publishes", "err", err)
		}
	}
	return Response{OK: true, Firewall: &fw}
}

// usesDocker reports whether the config has the helper talk to Docker.
func usesDocker(cfg config.Config) bool {
	if cfg.Containers.Enabled {
		return true
	}
	for _, a := range cfg.Actions {
		if config.IsContainerKind(a.Kind) {
			return true
		}
	}
	for _, l := range cfg.Logs {
		if l.Container != "" {
			return true
		}
	}
	return false
}
