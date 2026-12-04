package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/olivwebf/tailcoat/internal/services"
)

const (
	// checkEvery is how often the audit log and the containers are
	// looked at. Both are cheap: one is in memory, the other a stat.
	checkEvery = 5 * time.Second

	// servicesEvery is how often the watched units' states are read,
	// which runs systemctl.
	servicesEvery = 15 * time.Second

	// maxAuditRead bounds how much of the audit log is read at once, and
	// maxAuditLine how long one entry may be.
	maxAuditRead = 256 << 10
	maxAuditLine = 16 << 10

	// refusalQuiet is how long after recording a refused run further
	// refusals of the same device and action go unrecorded.
	refusalQuiet = 10 * time.Minute
)

// ServiceSource supplies the watched units' states. *services.Reader
// implements it.
type ServiceSource interface {
	Statuses(ctx context.Context) ([]services.Status, error)
}

// ContainerSource supplies each container's state, by name.
type ContainerSource interface {
	ContainerStates(ctx context.Context) (map[string]string, error)
}

// Monitor watches the server and records what changes.
type Monitor struct {
	Log *Log
	// Path is where the record is saved. Empty means memory only.
	Path string
	// AgentVersion goes into the "agent started" event.
	AgentVersion string

	// Services may be nil, if no units are watched.
	Services ServiceSource
	// Containers may be nil, if the config does not show containers.
	Containers ContainerSource
	// AuditPath is the helper's audit log, from which action runs are
	// read. Empty means actions are not recorded.
	AuditPath string
	// ProcDir is /proc. Empty means boots are not recorded.
	ProcDir string

	Logger *slog.Logger
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	// settled is each unit's last settled state.
	settled map[string]string
	// containers is each container's last settled state.
	containers map[string]string
	// refused is when a refused run was last recorded, per person and
	// action.
	refused     map[string]time.Time
	saveFailing bool
}

// Open returns the record saved at path, or a new one if there is none or
// it cannot be used.
func Open(path string, log *slog.Logger) *Log {
	l, err := Load(path)
	switch {
	case err == nil:
		return l
	case errors.Is(err, ErrNoFile):
	default:
		log.Warn("saved events cannot be used; starting a new record", "err", err)
	}
	return NewLog()
}

// Run records the agent's start, then watches until ctx is cancelled, then
// saves and returns.
func (m *Monitor) Run(ctx context.Context) {
	if m.Now == nil {
		m.Now = time.Now
	}
	m.Start()
	m.Check(ctx, true)
	m.save()

	tick := time.NewTicker(checkEvery)
	defer tick.Stop()
	lastServices := time.Now()
	for {
		select {
		case <-ctx.Done():
			m.save()
			return
		case <-tick.C:
			withServices := time.Since(lastServices) >= servicesEvery
			if withServices {
				lastServices = time.Now()
			}
			m.Check(ctx, withServices)
			m.save()
		}
	}
}

// Start records that the agent started and, if the machine has booted since
// the agent last ran, that it booted.
func (m *Monitor) Start() {
	if m.Now == nil {
		m.Now = time.Now
	}
	now := m.Now()
	if m.ProcDir != "" {
		m.checkBoot(now)
	}
	m.Log.Add(Event{Time: now, Kind: KindAgentStarted, Severity: Info, AgentVersion: m.AgentVersion})
}

// Check looks once at everything being watched.
func (m *Monitor) Check(ctx context.Context, withServices bool) {
	if m.Now == nil {
		m.Now = time.Now
	}
	// The audit log first: its entries carry their own, earlier, times,
	// and reading them first keeps the record close to time order.
	if m.AuditPath != "" {
		m.checkAudit()
	}
	if withServices && m.Services != nil {
		m.checkServices(ctx)
	}
	if withServices && m.Containers != nil {
		m.checkContainers(ctx)
	}
}

func (m *Monitor) save() {
	if m.Path == "" {
		return
	}
	err := m.Log.SaveIfChanged(m.Path, m.Now())
	switch {
	case err != nil && !m.saveFailing:
		m.Logger.Warn("cannot save events; they will be lost if the agent stops", "err", err)
	case err == nil && m.saveFailing:
		m.Logger.Info("events are being saved again")
	}
	m.saveFailing = err != nil
}

// checkBoot compares the kernel's boot ID with the one last seen. The ID is
// a random value the kernel makes at each boot.
func (m *Monitor) checkBoot(now time.Time) {
	raw, err := os.ReadFile(m.ProcDir + "/sys/kernel/random/boot_id")
	if err != nil {
		return
	}
	id := clean(strings.TrimSpace(string(raw)))
	base := m.Log.Baseline()
	if id == "" || id == base.BootID {
		return
	}
	base.BootID = id
	m.Log.SetBaseline(base)

	booted := now
	if up, err := os.ReadFile(m.ProcDir + "/uptime"); err == nil {
		if d, ok := parseUptime(string(up)); ok {
			booted = now.Add(-d)
		}
	}
	m.Log.Add(Event{Time: booted, Kind: KindSystemBooted, Severity: Info})
}

// parseUptime reads the first field of /proc/uptime, seconds since boot.
func parseUptime(s string) (time.Duration, bool) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return 0, false
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	// Ten years is longer than any uptime worth believing.
	if err != nil || secs < 0 || secs > 10*365*24*3600 {
		return 0, false
	}
	return time.Duration(secs * float64(time.Second)), true
}

// transitional states are on the way to somewhere else. Recording them
// would turn every restart into four events.
var transitional = map[string]bool{"activating": true, "deactivating": true, "reloading": true, "refreshing": true, "maintenance": true}

// checkServices compares each watched unit's state with the last settled
// state seen. A unit that restarts between two checks, and is back by the
// second, shows no change here.
func (m *Monitor) checkServices(ctx context.Context) {
	statuses, err := m.Services.Statuses(ctx)
	if err != nil {
		return
	}
	first := m.settled == nil
	if first {
		m.settled = map[string]string{}
	}
	now := m.Now()
	for _, st := range statuses {
		state := st.ActiveState
		if state == "" || transitional[state] {
			continue
		}
		old, seen := m.settled[st.Unit]
		m.settled[st.Unit] = state
		if first || !seen || old == state {
			continue
		}
		sev := Info
		switch {
		case state == "failed":
			sev = Error
		case old == "active":
			sev = Warning
		}
		at := now
		if st.Since != nil && !st.Since.After(now) && now.Sub(*st.Since) < time.Hour {
			at = *st.Since
		}
		m.Log.Add(Event{Time: at, Kind: KindServiceChanged, Severity: sev, Unit: st.Unit, From: old, To: state})
	}
}

// checkContainers compares each container's state with the last settled
// state seen. A container seen for the first time, or one that has gone, is
// not an event: Compose replaces containers as a matter of course.
func (m *Monitor) checkContainers(ctx context.Context) {
	states, err := m.Containers.ContainerStates(ctx)
	if err != nil {
		return
	}
	first := m.containers == nil
	if first {
		m.containers = map[string]string{}
	}
	now := m.Now()
	for name, state := range states {
		// On the way somewhere else.
		if state == "" || state == "restarting" || state == "removing" {
			continue
		}
		old, seen := m.containers[name]
		m.containers[name] = state
		if first || !seen || old == state {
			continue
		}
		sev := Info
		switch {
		case state == "dead":
			sev = Error
		case old == "running":
			sev = Warning
		}
		m.Log.Add(Event{Time: now, Kind: KindContainerChanged, Severity: sev, Container: name, From: old, To: state})
	}
	for name := range m.containers {
		if _, still := states[name]; !still {
			delete(m.containers, name)
		}
	}
}

// auditEntry is the part of a helper audit entry that becomes an event.
type auditEntry struct {
	Time       time.Time `json:"time"`
	Event      string    `json:"event"`
	Login      string    `json:"login"`
	Node       string    `json:"node"`
	ActionID   string    `json:"action_id"`
	Outcome    string    `json:"outcome"`
	DurationMS int64     `json:"duration_ms"`
}

// checkAudit reads what the helper has added to its audit log since the
// last look, and records each finished or refused run.
//
// The audit log is the one place every run is written, including runs that
// finish long after the request that started them, so it is read rather
// than having the API report what it saw. The agent can read the file and
// cannot write it.
func (m *Monitor) checkAudit() {
	f, err := os.OpenFile(m.AuditPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		// No log yet, as on a new install before the helper first
		// starts. Remember that, so that when one appears it is known
		// to be new.
		if base := m.Log.Baseline(); errors.Is(err, os.ErrNotExist) && base.AuditInode == 0 && base.AuditAbsentAt == nil {
			now := m.Now().UTC()
			base.AuditAbsentAt = &now
			m.Log.SetBaseline(base)
		}
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	base := m.Log.Baseline()
	replaced := false
	// notBefore, if set, is the time before which entries are history.
	var notBefore time.Time
	switch {
	case base.AuditInode == 0 && base.AuditAbsentAt != nil:
		// The log was looked for earlier and was not there, so all of
		// this one was written since. Read it from the start, leaving
		// out anything dated before the looking began: a file put in
		// place from somewhere else is not news.
		notBefore = *base.AuditAbsentAt
		base.AuditInode, base.AuditOffset, base.AuditAbsentAt = st.Ino, 0, nil
		replaced = true
	case base.AuditInode == 0:
		// First sight of the log: start at its end. What it already
		// holds happened before this record began.
		base.AuditInode, base.AuditOffset = st.Ino, info.Size()
		m.Log.SetBaseline(base)
		return
	case base.AuditInode != st.Ino || info.Size() < base.AuditOffset:
		// Replaced or cut short: a new log, read from its start.
		base.AuditInode, base.AuditOffset = st.Ino, 0
		replaced = true
	}
	if info.Size() == base.AuditOffset {
		if replaced {
			m.Log.SetBaseline(base)
		}
		return
	}

	buf := make([]byte, maxAuditRead)
	n, err := f.ReadAt(buf, base.AuditOffset)
	if err != nil && err != io.EOF {
		return
	}
	buf = buf[:n]
	// Only whole lines. The helper may be part way through writing one.
	end := bytes.LastIndexByte(buf, '\n')
	if end < 0 {
		if n == maxAuditRead {
			// One line longer than the whole buffer: skip past it.
			base.AuditOffset += int64(n)
			m.Log.SetBaseline(base)
		}
		return
	}
	for _, line := range bytes.Split(buf[:end], []byte{'\n'}) {
		if len(line) == 0 || len(line) > maxAuditLine {
			continue
		}
		var e auditEntry
		if json.Unmarshal(line, &e) != nil || e.Time.IsZero() {
			continue
		}
		if !notBefore.IsZero() && e.Time.Before(notBefore.Add(-time.Second)) {
			continue
		}
		if e.Event != "run" {
			continue
		}
		sev := Warning
		switch e.Outcome {
		case "succeeded", "cancelled":
			sev = Info
		case "failed", "timeout":
		case "scheduled":
			// A reboot or shutdown that has been asked for and is
			// waiting out its delay. Worth a warning on its own:
			// the machine is about to go down.
		case "refused":
			// A refusal that names no action is one where the
			// action's ID was never checked against anything, so
			// the helper did not record it. There is nothing to
			// say about it here; it is in the audit log.
			if e.ActionID == "" {
				continue
			}
			// Someone who keeps being refused is one event, not
			// hundreds: otherwise it could push everything else out
			// of the record. The audit log has every attempt.
			key := e.Login + "\x00" + e.Node + "\x00" + e.ActionID
			if last, ok := m.refused[key]; ok && e.Time.Sub(last) < refusalQuiet && !e.Time.Before(last) {
				continue
			}
			if m.refused == nil || len(m.refused) >= 256 {
				m.refused = map[string]time.Time{}
			}
			m.refused[key] = e.Time
		default:
			// "running" is followed by another entry when the run
			// ends. Anything else is not an outcome this version knows.
			continue
		}
		m.Log.Add(Event{Time: e.Time, Kind: KindActionRun, Severity: sev, ActionID: e.ActionID, Outcome: e.Outcome,
			Login: e.Login, Node: e.Node, DurationMS: e.DurationMS})
	}
	base.AuditOffset += int64(end + 1)
	m.Log.SetBaseline(base)
}
