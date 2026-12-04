package api

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/helper"
	"github.com/olivwebf/tailcoat/internal/tailnet"
)

// Settings is what the page may change, and how. It is nil in Sources
// unless the config has [page_edits] on.
type Settings struct {
	// Config is the config the agent is running with, page edits
	// included.
	Config config.Config
	// Runner passes a change to the helper, which makes it.
	Runner ActionRunner
	// Restart makes the agent start over with the changed settings, once
	// the response has been sent.
	Restart func()
}

// SettingsSection is one part of the page that can be turned on or off.
type SettingsSection struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	// Shows says what turning it on lets every device on the tailnet see.
	Shows   string `json:"shows"`
	Enabled bool   `json:"enabled"`
	// FromPage is true when the page, not the config file, decided it.
	FromPage bool `json:"from_page"`
}

// SettingsAlert is an alert rule that was added from the page.
type SettingsAlert struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	// Rule says what the rule watches, in a few words.
	Rule string `json:"rule"`
}

// SettingsLog is a log that was added from the page.
type SettingsLog struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	// JournalUnit or Container is where it comes from.
	JournalUnit string `json:"journal_unit,omitempty"`
	Container   string `json:"container,omitempty"`
}

// SettingsAction is an action that was added from the page.
type SettingsAction struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
	// What names what it acts on: a unit, a container, or a command's
	// program and user. A command's arguments are left out, as they are
	// from the list of actions.
	What string `json:"what,omitempty"`
}

// AlertKind is a kind of alert rule the page can offer.
type AlertKind struct {
	Kind  string `json:"kind"`
	Label string `json:"label"`
	// Needs is what else the rule takes: "above" for a threshold,
	// "unit", "container", "job" or "check" for the thing it watches, or
	// nothing.
	Needs string `json:"needs,omitempty"`
	// Measure is what a threshold is in: "%", "per core" or "°C".
	Measure string `json:"measure,omitempty"`
	// Unavailable says what must be turned on first, if anything.
	Unavailable string `json:"unavailable,omitempty"`
}

// SettingsOptions is what a form on the page chooses from.
type SettingsOptions struct {
	AlertKinds []AlertKind `json:"alert_kinds"`
	// Units are the watched units, which a service rule may name.
	Units []string `json:"units"`
	// Jobs and Checks are the IDs a job or check rule may name.
	// MissableJobs are the jobs that say how often they should run.
	Jobs         []string `json:"jobs"`
	MissableJobs []string `json:"missable_jobs"`
	Checks       []string `json:"checks"`
	// Containers is whether container logs can be added: the helper
	// reads them, and only if the config already has it talk to Docker.
	Containers bool `json:"containers"`
	// Actions is whether the config file lets the page add actions.
	// PasswordSet is whether a password is set on the server, without
	// which none can be added; only the helper can tell, so it is false
	// if the helper could not be asked.
	Actions     bool `json:"actions"`
	PasswordSet bool `json:"password_set"`
}

// SettingsList is the body of GET /v1/settings.
type SettingsList struct {
	// MayEdit is whether the device asking may change anything.
	MayEdit  bool              `json:"may_edit"`
	Sections []SettingsSection `json:"sections"`
	// Alerts and Logs are the ones added from the page. Those in the
	// config file are not listed: the page cannot change them.
	Alerts  []SettingsAlert  `json:"alerts"`
	Logs    []SettingsLog    `json:"logs"`
	Actions []SettingsAction `json:"actions"`
	Options SettingsOptions  `json:"options"`
	// Problem is true when the settings changed from the page could not
	// be read and are being ignored. The server's log says why.
	Problem bool `json:"problem"`
}

// SettingsChanged is the body of a change that was made. Status is
// "restarting": the agent starts over a moment later, so the page loses it
// briefly. It is "unchanged" if the setting was already as asked.
type SettingsChanged struct {
	Status string `json:"status"`
}

// AlertRequest is the body of a request to add an alert rule.
type AlertRequest struct {
	Label      string   `json:"label"`
	Kind       string   `json:"kind"`
	Above      *float64 `json:"above"`
	ForSeconds int      `json:"for_seconds"`
	Mount      string   `json:"mount"`
	Unit       string   `json:"unit"`
	Container  string   `json:"container"`
	Job        string   `json:"job"`
	Check      string   `json:"check"`
}

// LogRequest is the body of a request to add a log. It names a unit's
// journal or a container, never a file.
type LogRequest struct {
	Label       string `json:"label"`
	JournalUnit string `json:"journal_unit"`
	Container   string `json:"container"`
}

// maxSettingsBody bounds the body of a request to add something.
const maxSettingsBody = 8 << 10

// alertKinds are the kinds of rule, in the order the page offers them.
func alertKinds(c config.Config) []AlertKind {
	needs := func(on bool, section string) string {
		if on {
			return ""
		}
		return "Turn on " + section + " first."
	}
	hardware := needs(c.Hardware.Enabled, "Hardware")
	updates := needs(c.Updates.Enabled, "Updates")
	return []AlertKind{
		{Kind: config.AlertDisk, Label: "A disk is nearly full", Needs: "above", Measure: "%"},
		{Kind: config.AlertMemory, Label: "Memory is nearly full", Needs: "above", Measure: "%"},
		{Kind: config.AlertSwap, Label: "Swap is in use", Needs: "above", Measure: "%"},
		{Kind: config.AlertCPU, Label: "The CPU is busy", Needs: "above", Measure: "%"},
		{Kind: config.AlertLoad, Label: "The load is high", Needs: "above", Measure: "per core"},
		{Kind: config.AlertTemperature, Label: "The machine is hot", Needs: "above", Measure: "°C", Unavailable: hardware},
		{Kind: config.AlertDiskFailing, Label: "A disk reports that it is failing", Unavailable: hardware},
		{Kind: config.AlertStorage, Label: "A RAID array or storage pool is degraded", Unavailable: hardware},
		{Kind: config.AlertService, Label: "A watched service is not running", Needs: "unit",
			Unavailable: map[bool]string{true: "The config file's services.watch lists no units."}[len(c.Services.Watch) == 0]},
		{Kind: config.AlertContainer, Label: "A container is not running", Needs: "container", Unavailable: needs(c.Containers.Enabled, "Containers")},
		{Kind: config.AlertJobFailed, Label: "A job failed", Needs: "job",
			Unavailable: map[bool]string{true: "The config file lists no jobs."}[len(c.Jobs) == 0]},
		{Kind: config.AlertJobMissed, Label: "A job did not run", Needs: "job",
			Unavailable: map[bool]string{true: "No job in the config file says how often it should run."}[len(missableJobs(c)) == 0]},
		{Kind: config.AlertCheck, Label: "A health check is failing", Needs: "check",
			Unavailable: map[bool]string{true: "The config file lists no health checks."}[len(c.Checks) == 0]},
		{Kind: config.AlertSecurityUpdates, Label: "Security updates are waiting", Unavailable: updates},
		{Kind: config.AlertReboot, Label: "A reboot is required", Unavailable: updates},
	}
}

func missableJobs(c config.Config) []string {
	out := []string{}
	for _, j := range c.Jobs {
		if j.ExpectEverySeconds > 0 {
			out = append(out, j.ID)
		}
	}
	return out
}

// describeAlert says what a rule watches, in a few words.
func describeAlert(a config.Alert) string {
	out := a.Kind
	for _, subject := range []string{a.Mount, a.Unit, a.Container, a.Job, a.Check} {
		if subject != "" {
			out += " " + subject
		}
	}
	if a.Above != nil {
		out += fmt.Sprintf(" above %v", *a.Above)
	}
	if a.ForSeconds > 0 {
		out += fmt.Sprintf(" for %d s", a.ForSeconds)
	}
	return out
}

// ActionRequest is the body of a request to add an action. Password is the
// server's password, which the helper checks.
type ActionRequest struct {
	Password       string   `json:"password"`
	Label          string   `json:"label"`
	Kind           string   `json:"kind"`
	Unit           string   `json:"unit"`
	Container      string   `json:"container"`
	Run            []string `json:"run"`
	User           string   `json:"user"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	DelaySeconds   int      `json:"delay_seconds"`
}

// PasswordRequest is the body of a request that carries only the server's
// password.
type PasswordRequest struct {
	Password string `json:"password"`
}

// describeAction says what an action acts on, in a few words.
func describeAction(a config.Action) string {
	switch {
	case a.Kind == config.KindCommand && len(a.Run) > 0:
		return a.Run[0] + " as " + a.User
	case a.Container != "":
		return "container " + a.Container
	}
	return a.Unit
}

// readBody decodes a small JSON object, and nothing else, from a request.
// If it cannot, it writes the error.
func readBody(w http.ResponseWriter, r *http.Request, into any) bool {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSettingsBody))
	if err == nil {
		dec := json.NewDecoder(strings.NewReader(string(data)))
		dec.DisallowUnknownFields()
		if err = dec.Decode(into); err == nil && dec.More() {
			err = fmt.Errorf("more than one value")
		}
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "the request is not what this endpoint takes")
		return false
	}
	return true
}

// registerSettings adds the settings endpoints to mux.
//
// The agent decides who may change a setting, from what tailscaled says
// about the connection. The helper makes the change: it checks that the
// config allows it, records it, and keeps it in a file the agent cannot
// write.
func registerSettings(mux *http.ServeMux, s *Settings, log *slog.Logger) {
	mayEdit := func(r *http.Request) bool {
		p, _ := tailnet.PeerFrom(r.Context())
		return s.Config.PageEdits.MayEdit(p.Login)
	}

	mux.HandleFunc("GET /v1/settings", func(w http.ResponseWriter, r *http.Request) {
		c := s.Config
		out := SettingsList{MayEdit: mayEdit(r), Sections: []SettingsSection{}, Problem: c.EditsProblem != "",
			Alerts: []SettingsAlert{}, Logs: []SettingsLog{}, Actions: []SettingsAction{},
			Options: SettingsOptions{AlertKinds: alertKinds(c), Units: append([]string{}, c.Services.Watch...),
				Jobs: []string{}, MissableJobs: missableJobs(c), Checks: []string{}, Containers: c.ContainersInFile()}}
		for _, j := range c.Jobs {
			out.Options.Jobs = append(out.Options.Jobs, j.ID)
		}
		for _, ch := range c.Checks {
			out.Options.Checks = append(out.Options.Checks, ch.ID)
		}
		for _, a := range c.Edits.Alerts {
			out.Alerts = append(out.Alerts, SettingsAlert{ID: a.ID, Label: a.Label, Rule: describeAlert(a)})
		}
		for _, l := range c.Edits.Logs {
			out.Logs = append(out.Logs, SettingsLog{ID: l.ID, Label: l.Label, JournalUnit: l.JournalUnit, Container: l.Container})
		}
		for _, a := range c.Edits.Actions {
			out.Actions = append(out.Actions, SettingsAction{ID: a.ID, Label: a.Label, Kind: a.Kind, What: describeAction(a)})
		}
		if out.Options.Actions = c.PageEdits.Actions; out.Options.Actions {
			if resp, err := s.Runner.Do(helper.Request{Op: helper.OpStatus, Who: whoFrom(r.Context())}); err == nil && resp.OK {
				out.Options.PasswordSet = resp.PasswordSet
			}
		}
		for _, sec := range config.EditableSections {
			_, fromPage := s.Config.Edits.Sections[sec.ID]
			out.Sections = append(out.Sections, SettingsSection{ID: sec.ID, Label: sec.Label, Shows: sec.Shows,
				Enabled: s.Config.SectionEnabled(sec.ID), FromPage: fromPage})
		}
		writeJSON(w, http.StatusOK, out)
	})

	// changeWith passes one edit to the helper and, if it was made, has
	// the agent start over. The caller has read the request's body.
	// password is the server's password, for the edits that take it; the
	// agent hands it on and neither checks nor keeps it.
	changeWith := func(w http.ResponseWriter, r *http.Request, edit helper.Edit, password string) {
		if !mayEdit(r) {
			writeError(w, http.StatusForbidden, "forbidden", "this account may not change settings on this server")
			return
		}
		resp, err := s.Runner.Do(helper.Request{Op: helper.OpEdit, Who: whoFrom(r.Context()), Edit: &edit, Password: password})
		if !helperOK(w, log, resp, err) {
			return
		}
		writeJSON(w, http.StatusOK, SettingsChanged{Status: "restarting"})
		if s.Restart != nil {
			s.Restart()
		}
	}

	change := func(w http.ResponseWriter, r *http.Request, edit helper.Edit) { changeWith(w, r, edit, "") }

	// An action is added only where the config file allows it, and with
	// the server's password: the helper checks both.
	mux.HandleFunc("POST /v1/settings/actions", func(w http.ResponseWriter, r *http.Request) {
		var req ActionRequest
		if !readBody(w, r, &req) {
			return
		}
		changeWith(w, r, helper.Edit{Kind: helper.EditActionAdd, Action: &config.Action{Label: strings.TrimSpace(req.Label), Kind: req.Kind,
			Unit: strings.TrimSpace(req.Unit), Container: strings.TrimSpace(req.Container), Run: req.Run, User: strings.TrimSpace(req.User),
			TimeoutSeconds: req.TimeoutSeconds, DelaySeconds: req.DelaySeconds}}, req.Password)
	})
	mux.HandleFunc("POST /v1/settings/actions/{id}/remove", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !s.Config.Edits.HasAction(id) {
			writeError(w, http.StatusNotFound, "not_found", "no such setting")
			return
		}
		var req PasswordRequest
		if !readBody(w, r, &req) {
			return
		}
		changeWith(w, r, helper.Edit{Kind: helper.EditActionRemove, ID: id}, req.Password)
	})

	set := func(enabled bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			id := r.PathValue("id")
			known := false
			for _, sec := range config.EditableSections {
				known = known || sec.ID == id
			}
			if !known {
				writeError(w, http.StatusNotFound, "not_found", "no such setting")
				return
			}
			if !emptyBody(w, r) {
				return
			}
			// Nothing to change: answer without a change being made or
			// the agent starting over. Each start is an entry in the
			// timeline, and a device repeating one request must not be
			// able to push everything else out of it.
			if mayEdit(r) && s.Config.EditsProblem == "" && s.Config.SectionEnabled(id) == enabled {
				writeJSON(w, http.StatusOK, SettingsChanged{Status: "unchanged"})
				return
			}
			change(w, r, helper.Edit{Kind: helper.EditSection, Section: id, Enabled: enabled})
		}
	}
	mux.HandleFunc("POST /v1/settings/sections/{id}/on", set(true))
	mux.HandleFunc("POST /v1/settings/sections/{id}/off", set(false))

	// What is asked for is checked by the helper, against the config as
	// it would then be. Its reason for refusing is passed on.
	mux.HandleFunc("POST /v1/settings/alerts", func(w http.ResponseWriter, r *http.Request) {
		var req AlertRequest
		if !readBody(w, r, &req) {
			return
		}
		change(w, r, helper.Edit{Kind: helper.EditAlertAdd, Alert: &config.Alert{Label: strings.TrimSpace(req.Label), Kind: req.Kind,
			Above: req.Above, ForSeconds: req.ForSeconds, Mount: req.Mount, Unit: req.Unit, Container: req.Container, Job: req.Job, Check: req.Check}})
	})
	mux.HandleFunc("POST /v1/settings/logs", func(w http.ResponseWriter, r *http.Request) {
		var req LogRequest
		if !readBody(w, r, &req) {
			return
		}
		change(w, r, helper.Edit{Kind: helper.EditLogAdd, Log: &config.Log{Label: strings.TrimSpace(req.Label),
			JournalUnit: req.JournalUnit, Container: req.Container}})
	})
	// Only what was added from the page can be taken away from it.
	remove := func(kind string, has func(id string) bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			id := r.PathValue("id")
			if !has(id) {
				writeError(w, http.StatusNotFound, "not_found", "no such setting")
				return
			}
			if !emptyBody(w, r) {
				return
			}
			change(w, r, helper.Edit{Kind: kind, ID: id})
		}
	}
	mux.HandleFunc("POST /v1/settings/alerts/{id}/remove", remove(helper.EditAlertRemove, s.Config.Edits.HasAlert))
	mux.HandleFunc("POST /v1/settings/logs/{id}/remove", remove(helper.EditLogRemove, s.Config.Edits.HasLog))
}
