package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/events"
	"github.com/olivwebf/tailcoat/internal/services"
	"github.com/olivwebf/tailcoat/internal/statefile"
	"github.com/olivwebf/tailcoat/internal/sysinfo"
)

const (
	// FileName is the alert states' file inside the state directory.
	FileName = "alerts.json"

	fileVersion = 1
	maxFileSize = 1 << 20

	// checkEvery is how often the rules are evaluated.
	checkEvery = 15 * time.Second

	// clearAfter is how long a firing rule's condition must stay false
	// before the alert is resolved. Without it a figure hovering at its
	// threshold would fire and resolve over and over.
	clearAfter = time.Minute
)

// States of a rule.
const (
	StateOK      = "ok"
	StatePending = "pending"
	StateFiring  = "firing"
)

// Status is one rule and its current state, as served to a client.
type Status struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
	// Above, Mount, Unit, Container and Job are the rule as configured.
	Above      *float64 `json:"above,omitempty"`
	Mount      string   `json:"mount,omitempty"`
	Unit       string   `json:"unit,omitempty"`
	Container  string   `json:"container,omitempty"`
	Job        string   `json:"job,omitempty"`
	Check      string   `json:"check,omitempty"`
	ForSeconds int      `json:"for_seconds"`

	// State is "ok", "pending" (the condition holds but not yet for
	// for_seconds) or "firing".
	State string `json:"state"`
	// Since is when the rule entered that state. Absent until the rule
	// has first been evaluated.
	Since *time.Time `json:"since,omitempty"`
	// Value is the figure last compared with the threshold, and Subject
	// what it belongs to when the rule covers several things.
	Value   *float64 `json:"value,omitempty"`
	Subject string   `json:"subject,omitempty"`
	// NoData is true when the last evaluation had nothing to judge by.
	// The state shown is then the last one known.
	NoData bool `json:"no_data"`
}

// ruleState is what is remembered about a rule between evaluations.
type ruleState struct {
	Kind  string    `json:"kind"`
	State string    `json:"state"`
	Since time.Time `json:"since"`
	// FalseSince is when a firing rule's condition was first seen false.
	FalseSince time.Time `json:"false_since,omitempty"`

	value   float64
	subject string
	hasData bool
	noData  bool
}

// Change is a rule starting or stopping to fire.
type Change struct {
	Rule config.Alert
	// Fired is true when the rule started firing, false when it resolved.
	Fired bool
	At    time.Time
	// Value is the figure that was compared with the threshold, for a
	// rule that has one, and Subject what it belongs to when the rule
	// covers several things. HasValue is false for a rule with no
	// threshold.
	Value    float64
	HasValue bool
	Subject  string
}

// SnapshotSource supplies statistics. *sysinfo.Sampler implements it.
type SnapshotSource interface {
	Snapshot() (sysinfo.Snapshot, error)
}

// ServiceSource supplies the watched units' states. *services.Reader
// implements it.
type ServiceSource interface {
	Statuses(ctx context.Context) ([]services.Status, error)
}

// ContainerSource supplies each container's state, by name.
type ContainerSource interface {
	ContainerStates(ctx context.Context) (map[string]string, error)
}

// JobSource supplies what is known of each reporting job, by ID.
type JobSource interface {
	JobStates() map[string]JobState
}

// UpdateSource supplies what is known about pending package updates.
type UpdateSource interface {
	UpdateState() UpdateState
}

// HardwareSource supplies what is known about the disks and the sensors.
type HardwareSource interface {
	HardwareState() HardwareState
}

// CheckSource supplies how each health check last went, by ID.
type CheckSource interface {
	CheckStates() map[string]CheckState
}

// Engine evaluates the rules and acts on what changes.
type Engine struct {
	Rules  []config.Alert
	System SnapshotSource
	// Services may be nil if no rule is about a unit.
	Services ServiceSource
	// Containers and Jobs may be nil if no rule is about them.
	Containers ContainerSource
	Jobs       JobSource
	Checks     CheckSource
	Updates    UpdateSource
	Hardware   HardwareSource
	// Events may be nil.
	Events *events.Log
	// Notify, if set, is told each time a rule starts or stops firing.
	// It must not wait: it is called between evaluations.
	Notify func(Change)
	// Path is where rule states are saved. Empty means memory only.
	Path string
	Log  *slog.Logger
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	mu          sync.Mutex
	states      map[string]*ruleState
	dirty       bool
	saveFailing bool
}

// Path returns the alert states' place in a state directory.
func Path(stateDir string) string {
	return filepath.Join(stateDir, FileName)
}

type fileFormat struct {
	Version int                   `json:"version"`
	Rules   map[string]*ruleState `json:"rules"`
}

// load reads saved rule states. States are saved so that a restart of the
// agent does not announce every firing alert a second time.
func (e *Engine) load() {
	e.states = map[string]*ruleState{}
	if e.Path == "" {
		return
	}
	data, err := statefile.Read(e.Path, maxFileSize)
	if err != nil {
		if !errors.Is(err, statefile.ErrNotExist) {
			e.Log.Warn("saved alert states cannot be used; starting afresh", "err", fmt.Errorf("the alerts file %w", err))
		}
		return
	}
	var in fileFormat
	if err := json.Unmarshal(data, &in); err != nil || in.Version != fileVersion || len(in.Rules) > config.MaxAlerts {
		e.Log.Warn("saved alert states cannot be used; starting afresh")
		return
	}
	kinds := map[string]string{}
	for _, r := range e.Rules {
		kinds[r.ID] = r.Kind
	}
	for id, st := range in.Rules {
		// Keep a state only if it is for a rule that still exists, of
		// the same kind, and makes sense. A state that is dropped is
		// also dropped from the file at the next save: otherwise a rule
		// removed while firing, and later added again, would come back
		// firing without ever being announced.
		if st == nil || kinds[id] != st.Kind ||
			(st.State != StateOK && st.State != StatePending && st.State != StateFiring) {
			e.dirty = true
			continue
		}
		e.states[id] = st
	}
}

func (e *Engine) save() {
	if e.Path == "" {
		return
	}
	e.mu.Lock()
	if !e.dirty {
		e.mu.Unlock()
		return
	}
	data, err := json.Marshal(fileFormat{Version: fileVersion, Rules: e.states})
	e.dirty = false
	e.mu.Unlock()
	if err == nil {
		err = statefile.Write(e.Path, data)
	}
	if err != nil {
		e.mu.Lock()
		e.dirty = true
		e.mu.Unlock()
		if !e.saveFailing {
			e.Log.Warn("cannot save alert states", "err", err)
		}
	}
	e.saveFailing = err != nil
}

// Run evaluates the rules until ctx is cancelled.
func (e *Engine) Run(ctx context.Context) {
	e.init()
	e.Check(ctx)
	e.save()
	tick := time.NewTicker(checkEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			e.save()
			return
		case <-tick.C:
			e.Check(ctx)
			e.save()
		}
	}
}

func (e *Engine) init() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.states == nil {
		e.load()
	}
}

// read gathers what the rules are judged by.
func (e *Engine) read(ctx context.Context) Reading {
	var r Reading
	if snap, err := e.System.Snapshot(); err == nil {
		r.Snapshot, r.SnapshotOK = snap, true
	}
	needServices, needContainers, needJobs := false, false, false
	for _, rule := range e.Rules {
		needServices = needServices || rule.Kind == config.AlertService
		needContainers = needContainers || rule.Kind == config.AlertContainer
		needJobs = needJobs || rule.Kind == config.AlertJobFailed || rule.Kind == config.AlertJobMissed
	}
	if needContainers && e.Containers != nil {
		if states, err := e.Containers.ContainerStates(ctx); err == nil {
			r.Containers, r.ContainersOK = states, true
		}
	}
	if needJobs && e.Jobs != nil {
		r.Jobs = e.Jobs.JobStates()
	}
	if e.Checks != nil {
		r.Checks = e.Checks.CheckStates()
	}
	if e.Updates != nil {
		r.Updates = e.Updates.UpdateState()
	}
	if e.Hardware != nil {
		r.Hardware = e.Hardware.HardwareState()
	}
	if needServices && e.Services != nil {
		if statuses, err := e.Services.Statuses(ctx); err == nil {
			r.Services, r.ServicesOK = map[string]string{}, true
			for _, st := range statuses {
				r.Services[st.Unit] = st.ActiveState
			}
		}
	}
	return r
}

// Check evaluates every rule once.
func (e *Engine) Check(ctx context.Context) {
	e.init()
	reading := e.read(ctx)
	now := e.Now()

	var changes []Change
	e.mu.Lock()
	for _, rule := range e.Rules {
		st := e.states[rule.ID]
		if st == nil {
			st = &ruleState{Kind: rule.Kind, State: StateOK, Since: now}
			e.states[rule.ID] = st
			e.dirty = true
		}
		res := evaluate(rule, reading)
		st.noData = !res.ok
		if !res.ok {
			// Nothing to judge by: the rule stays as it was, and its
			// timers do not run.
			continue
		}
		st.value, st.subject, st.hasData = res.value, res.subject, true

		before := st.State
		switch {
		case res.active && st.State == StateOK:
			st.State, st.Since = StatePending, now
			fallthrough
		case res.active && st.State == StatePending:
			if now.Sub(st.Since) >= time.Duration(rule.ForSeconds)*time.Second {
				st.State, st.Since = StateFiring, now
			}
		case res.active:
			st.FalseSince = time.Time{}
		case st.State == StatePending:
			st.State, st.Since = StateOK, now
		case st.State == StateFiring:
			if st.FalseSince.IsZero() {
				st.FalseSince = now
			}
			if now.Sub(st.FalseSince) >= clearAfter {
				st.State, st.Since, st.FalseSince = StateOK, now, time.Time{}
			}
		}
		if st.State != before {
			e.dirty = true
		}

		fired := before != StateFiring && st.State == StateFiring
		resolved := before == StateFiring && st.State == StateOK
		if !fired && !resolved {
			continue
		}
		kind, sev := events.KindAlertFired, events.Warning
		if resolved {
			kind, sev = events.KindAlertResolved, events.Info
		}
		if e.Events != nil {
			e.Events.Add(events.Event{Time: now, Kind: kind, Severity: sev, AlertID: rule.ID, Unit: rule.Unit})
		}
		changes = append(changes, Change{Rule: rule, Fired: fired, At: now, Value: st.value, HasValue: rule.Above != nil, Subject: st.subject})
	}
	e.mu.Unlock()
	if e.Notify != nil {
		for _, c := range changes {
			e.Notify(c)
		}
	}
}

// Current returns every rule with its state, in config order.
func (e *Engine) Current() []Status {
	e.init()
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Status, 0, len(e.Rules))
	for _, rule := range e.Rules {
		s := Status{ID: rule.ID, Label: rule.Label, Kind: rule.Kind, Above: rule.Above, Mount: rule.Mount, Unit: rule.Unit,
			Container: rule.Container, Job: rule.Job, Check: rule.Check, ForSeconds: rule.ForSeconds, State: StateOK}
		if st := e.states[rule.ID]; st != nil {
			since := st.Since.UTC().Truncate(time.Second)
			s.State, s.Since, s.NoData = st.State, &since, st.noData
			if st.hasData {
				s.Subject = st.subject
				if rule.Above != nil {
					v := round(st.value)
					s.Value = &v
				}
			}
		} else {
			s.NoData = true
		}
		out = append(out, s)
	}
	return out
}

func round(v float64) float64 {
	return float64(int64(v*100+0.5)) / 100
}
