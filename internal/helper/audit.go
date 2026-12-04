package helper

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// Entry is one line of the audit log: an attempt to run an action, whether
// it was carried out or refused.
type Entry struct {
	Time time.Time `json:"time"`
	// Event is "run" for an attempt to carry out an action, or the
	// name of another request that was refused. A read that is granted
	// is not logged: nothing has happened.
	Event string `json:"event"`
	// Login and Node are who asked: the Tailscale account and the
	// tailnet device the web page was opened from. They are what the
	// agent reported, having asked tailscaled; the helper cannot check
	// them.
	Login    string `json:"login,omitempty"`
	Node     string `json:"node,omitempty"`
	ActionID string `json:"action_id,omitempty"`
	Kind     string `json:"kind,omitempty"`
	// Unit is the unit acted on, or for a command action the transient
	// unit the command ran in.
	Unit string `json:"unit,omitempty"`
	// Container is the container a container action acted on.
	Container string `json:"container,omitempty"`
	// Setting and Value are what an edit from the page changed, and to
	// what.
	Setting string `json:"setting,omitempty"`
	Value   string `json:"value,omitempty"`
	// Program is the program a command action ran. Its arguments are in
	// the config and are not repeated here.
	Program string `json:"program,omitempty"`
	// Outcome is "started" for a run that is about to begin, and then
	// "succeeded", "failed" or "timeout" when it ends, with "running" in
	// between for one that outlasted the request that started it. It is
	// "refused" for a request that was turned down, "scheduled" and
	// "cancelled" for a reboot or shutdown, and "suppressed" for the
	// count that stands in for a flood of refusals.
	Outcome string `json:"outcome"`
	// Reason says why a request was refused or a run failed.
	Reason     string `json:"reason,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	UnitState  string `json:"unit_state,omitempty"`
}

// Audit writes entries as JSON lines to a file, and to the helper's own log
// so that they also reach the journal.
//
// The helper writes it, as root, so the agent cannot alter the record of
// what it asked for.
//
// The agent can still ask for things that will be refused, as fast as it
// likes, and each refusal is an entry. So refusals are counted: past
// maxRefusalsPerWindow in a window, the rest are added up and written as
// one entry saying how many there were. A run is always written in full,
// and so is a wrong password.
type Audit struct {
	mu  sync.Mutex
	w   io.Writer
	log *slog.Logger

	// clock times the window. It is the helper's own, not the time in
	// an entry: entries arrive out of order when requests overlap, and
	// the system's clock can be set back.
	clock       func() time.Time
	windowStart time.Time
	refusals    int
	suppressed  int
}

const (
	// refusalWindow and maxRefusalsPerWindow bound how fast refusals
	// can make the audit log grow: a few kilobytes a minute.
	refusalWindow        = time.Minute
	maxRefusalsPerWindow = 30
)

// OpenAudit opens the audit log for appending, creating it if needed with
// mode 0640.
func OpenAudit(path string, log *slog.Logger) (*Audit, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	return &Audit{w: f, log: log}, nil
}

// NewAudit writes entries to w. It is for tests.
func NewAudit(w io.Writer, log *slog.Logger) *Audit {
	return &Audit{w: w, log: log}
}

// Record writes one entry. A failure to write the file is returned, and is
// also reported through the helper's log, which is the journal on a normal
// install, so the record is not lost silently. Before something is started,
// the caller checks the error: what cannot be recorded is not done.
func (a *Audit) Record(e Entry) error {
	e.Time = e.Time.UTC().Truncate(time.Millisecond)
	a.mu.Lock()
	defer a.mu.Unlock()

	// A new window: say first how many were left out of the last one.
	// The window only ever moves forward. If an entry that seemed to
	// come from before it could open a new one, overlapping requests,
	// whose times are taken when they begin, would each get a fresh
	// allowance.
	now := time.Now()
	if a.clock != nil {
		now = a.clock()
	}
	if now.Sub(a.windowStart) >= refusalWindow {
		if a.suppressed > 0 {
			a.write(Entry{Time: e.Time, Event: "audit", Outcome: "suppressed",
				Reason: strconv.Itoa(a.suppressed) + " more refused requests were not recorded one by one"})
		}
		a.windowStart, a.refusals, a.suppressed = now, 0, 0
	}
	// A wrong password is always written. The helper takes only a few of
	// them before it stops checking, so they cannot fill the log, and a
	// flood of other refusals must not be a way to guess unrecorded.
	if e.Outcome == "refused" && e.Reason != reasonWrongPassword {
		a.refusals++
		if a.refusals > maxRefusalsPerWindow {
			if a.suppressed == 0 {
				a.log.Warn("many requests are being refused; the audit log will record a count of the rest for this minute")
			}
			a.suppressed++
			return nil
		}
	}
	return a.write(e)
}

func (a *Audit) write(e Entry) error {
	data, err := json.Marshal(e)
	if err != nil {
		a.log.Error("audit entry could not be encoded", "err", err)
		return err
	}
	_, werr := a.w.Write(append(data, '\n'))
	a.log.Info("action", "event", e.Event, "outcome", e.Outcome, "login", e.Login, "node", e.Node, "action", e.ActionID, "unit", e.Unit, "reason", e.Reason)
	if werr != nil {
		a.log.Error("audit log could not be written", "err", werr)
	}
	return werr
}
