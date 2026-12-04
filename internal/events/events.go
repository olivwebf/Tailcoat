// Package events keeps a short record of what has happened on the server:
// a service changing state, a boot, the agent starting, an action run. A
// client asks for everything after the last event
// it saw, and can show the owner what changed while they were away.
//
// The record is the last MaxEvents events. Like the history store it is a
// fixed size, held in memory and saved to one file.
package events

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Kinds of event.
const (
	// KindAgentStarted: the agent started. AgentVersion is set.
	KindAgentStarted = "agent.started"
	// KindSystemBooted: the machine booted. Time is when, worked out from
	// its uptime.
	KindSystemBooted = "system.booted"
	// KindServiceChanged: a watched unit settled in a different state.
	// Unit, From and To are set.
	KindServiceChanged = "service.changed"
	// KindActionRun: someone ran, or tried to run, an action. ActionID
	// and Outcome are set, and Login and Node say who asked, as far as
	// the helper was told.
	KindActionRun = "action.run"
	// KindContainerChanged: a container settled in a different state.
	// Container, From and To are set.
	KindContainerChanged = "container.changed"
	// KindAlertFired and KindAlertResolved: one of the owner's alert
	// rules started or stopped firing. AlertID is set, and Unit for a
	// rule about a unit.
	KindAlertFired    = "alert.fired"
	KindAlertResolved = "alert.resolved"
)

// Severities.
const (
	Info    = "info"
	Warning = "warning"
	Error   = "error"
)

const (
	// MaxEvents is how many events are kept.
	MaxEvents = 500

	// maxField bounds every text field of an event, in bytes.
	maxField = 128
)

// Event is one thing that happened.
type Event struct {
	// Seq numbers events in the order they were recorded, from 1. A
	// client remembers the last one it saw.
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	Kind     string    `json:"kind"`
	Severity string    `json:"severity"`

	Unit         string `json:"unit,omitempty"`
	From         string `json:"from,omitempty"`
	To           string `json:"to,omitempty"`
	Login        string `json:"login,omitempty"`
	Node         string `json:"node,omitempty"`
	ActionID     string `json:"action_id,omitempty"`
	AlertID      string `json:"alert_id,omitempty"`
	Container    string `json:"container,omitempty"`
	Outcome      string `json:"outcome,omitempty"`
	DurationMS   int64  `json:"duration_ms,omitempty"`
	AgentVersion string `json:"agent_version,omitempty"`
}

// Baseline is what the watchers last saw. It is saved with the events so
// that a change made while the agent was stopped is still noticed.
type Baseline struct {
	// BootID identifies the boot the agent last ran in.
	BootID string `json:"boot_id,omitempty"`
	// AuditInode and AuditOffset are how far the audit log has been read.
	AuditInode  uint64 `json:"audit_inode,omitempty"`
	AuditOffset int64  `json:"audit_offset,omitempty"`
	// AuditAbsentAt is when the audit log was first looked for and found
	// not to exist yet. A log that appears after that is new, and is read
	// from its start.
	AuditAbsentAt *time.Time `json:"audit_absent_at,omitempty"`
}

// Log is the record. It is safe for use by several goroutines.
type Log struct {
	mu sync.Mutex
	// id changes if the record is ever started afresh, so a client can
	// tell that its remembered sequence number belongs to an older one.
	id       string
	next     uint64
	events   []Event
	baseline Baseline
	dirty    bool
}

// NewLog returns an empty record.
func NewLog() *Log {
	b := make([]byte, 8)
	// A failure here leaves an all-zero ID, which still works: it only
	// makes two fresh records indistinguishable.
	rand.Read(b)
	return &Log{id: hex.EncodeToString(b), next: 1}
}

// Add records an event, numbering it. Text fields are cut to a fixed length
// and stripped of anything that is not printable.
func (l *Log) Add(e Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e.Seq = l.next
	l.next++
	e.Time = e.Time.UTC().Truncate(time.Second)
	for _, f := range []*string{&e.Kind, &e.Severity, &e.Unit, &e.From, &e.To, &e.Login, &e.Node, &e.ActionID, &e.AlertID, &e.Container, &e.Outcome, &e.AgentVersion} {
		*f = clean(*f)
	}
	l.events = append(l.events, e)
	if extra := len(l.events) - MaxEvents; extra > 0 {
		l.events = append([]Event(nil), l.events[extra:]...)
	}
	l.dirty = true
}

// Page is a run of events and where it sits in the record.
type Page struct {
	// LogID identifies the record. If it differs from the one a client
	// remembers, the record was started afresh and the client's sequence
	// number means nothing.
	LogID  string
	Events []Event
	// LatestSeq is the newest event's number, or 0 if there are none.
	LatestSeq uint64
	// OldestSeq is the oldest event still kept. If it is more than one
	// past the number a client asked after, events in between were
	// dropped before the client saw them.
	OldestSeq uint64
	// More is true if limit cut the page short.
	More bool
}

// After returns up to limit events numbered above after, oldest first.
func (l *Log) After(after uint64, limit int) Page {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := Page{LogID: l.id, Events: []Event{}}
	if len(l.events) == 0 {
		return p
	}
	p.OldestSeq, p.LatestSeq = l.events[0].Seq, l.events[len(l.events)-1].Seq
	start := 0
	if after >= p.OldestSeq {
		start = int(min(after-p.OldestSeq+1, uint64(len(l.events))))
	}
	rest := l.events[start:]
	if len(rest) > limit {
		rest, p.More = rest[:limit], true
	}
	p.Events = append(p.Events, rest...)
	return p
}

// Latest returns the newest limit events, oldest first.
func (l *Log) Latest(limit int) Page {
	l.mu.Lock()
	latest := l.next - 1
	l.mu.Unlock()
	after := uint64(0)
	if latest > uint64(limit) {
		after = latest - uint64(limit)
	}
	return l.After(after, limit)
}

// Baseline returns what the watchers last saw.
func (l *Log) Baseline() Baseline {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.baseline
}

// SetBaseline replaces what the watchers last saw.
func (l *Log) SetBaseline(b Baseline) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.baseline = b
	l.dirty = true
}

// clean makes a string safe to store and show: valid UTF-8, no control
// characters, and no longer than maxField bytes.
func clean(s string) string {
	out := make([]rune, 0, len(s))
	size := 0
	for _, r := range s {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			r = '�'
		}
		n := utf8.RuneLen(r)
		if size+n > maxField {
			break
		}
		out = append(out, r)
		size += n
	}
	return string(out)
}
