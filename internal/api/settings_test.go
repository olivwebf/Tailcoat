package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/helper"
	"github.com/olivwebf/tailcoat/internal/tailnet"
)

// recordingHelper answers every request the same way and keeps what it was
// asked.
type recordingHelper struct {
	resp helper.Response
	got  []helper.Request
}

func (r *recordingHelper) Do(req helper.Request) (helper.Response, error) {
	r.got = append(r.got, req)
	return r.resp, nil
}

func doAs(t *testing.T, h http.Handler, login, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = req.WithContext(tailnet.WithPeer(req.Context(), tailnet.Peer{Login: login, Node: "laptop"}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func settingsHandler(edits config.PageEdits, runner *recordingHelper, restarted *int) http.Handler {
	cfg := config.Default()
	cfg.PageEdits = edits
	cfg.Security.Enabled = true
	cfg.Processes.Enabled = true
	cfg.Edits = config.Edits{Sections: map[string]bool{"processes": true}}
	return NewHandler(Sources{System: goodSystem(), Settings: &Settings{Config: cfg, Runner: runner, Restart: func() { *restarted++ }}}, quietLogger())
}

func TestSettingsList(t *testing.T) {
	restarted := 0
	h := settingsHandler(config.PageEdits{Enabled: true, Logins: []string{"alice@example.com"}}, &recordingHelper{}, &restarted)

	var info Info
	json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "settings"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}
	var list SettingsList
	rec := doAs(t, h, "alice@example.com", "GET", "/v1/settings", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("status %d: %v", rec.Code, err)
	}
	if !list.MayEdit || list.Problem || len(list.Sections) != len(config.EditableSections) {
		t.Fatalf("list = %+v", list)
	}
	byID := map[string]SettingsSection{}
	for _, s := range list.Sections {
		byID[s.ID] = s
	}
	if s := byID["security"]; !s.Enabled || s.FromPage || s.Label == "" || s.Shows == "" {
		t.Errorf("security = %+v", s)
	}
	if s := byID["processes"]; !s.Enabled || !s.FromPage {
		t.Errorf("processes = %+v", s)
	}
	if s := byID["updates"]; s.Enabled || s.FromPage {
		t.Errorf("updates = %+v", s)
	}
	// Someone not on the list may look, and is told they may not change.
	json.Unmarshal(doAs(t, h, "bob@example.com", "GET", "/v1/settings", "").Body.Bytes(), &list)
	if list.MayEdit {
		t.Error("an account not on the list was told it may edit")
	}

	// With page edits off there is no such endpoint.
	bare := NewHandler(Sources{System: goodSystem()}, quietLogger())
	if rec := do(t, bare, "GET", "/v1/settings"); rec.Code != http.StatusNotFound {
		t.Errorf("with page edits off: %d", rec.Code)
	}
	if rec := doAs(t, bare, "alice@example.com", "POST", "/v1/settings/sections/security/on", ""); rec.Code != http.StatusNotFound {
		t.Errorf("a change with page edits off: %d", rec.Code)
	}
}

func TestSettingsChange(t *testing.T) {
	restarted := 0
	runner := &recordingHelper{resp: helper.Response{OK: true}}
	h := settingsHandler(config.PageEdits{Enabled: true, Logins: []string{"alice@example.com"}}, runner, &restarted)

	rec := doAs(t, h, "alice@example.com", "POST", "/v1/settings/sections/updates/on", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"restarting"`) {
		t.Fatalf("turning updates on: %d %s", rec.Code, rec.Body)
	}
	if len(runner.got) != 1 || restarted != 1 {
		t.Fatalf("helper asked %d times, restarted %d times", len(runner.got), restarted)
	}
	req := runner.got[0]
	if req.Op != helper.OpEdit || req.Who.Login != "alice@example.com" || req.Who.Node != "laptop" ||
		req.Edit == nil || req.Edit.Kind != helper.EditSection || req.Edit.Section != "updates" || !req.Edit.Enabled {
		t.Errorf("request = %+v %+v", req, req.Edit)
	}
	doAs(t, h, "alice@example.com", "POST", "/v1/settings/sections/security/off", "{}")
	if len(runner.got) != 2 || runner.got[1].Edit.Section != "security" || runner.got[1].Edit.Enabled {
		t.Errorf("turning security off: %+v", runner.got)
	}

	// Asking for what is already so changes nothing and restarts nothing:
	// each start is an entry in the timeline, and one device repeating a
	// request must not be able to fill it.
	for i := 0; i < 5; i++ {
		rec := doAs(t, h, "alice@example.com", "POST", "/v1/settings/sections/updates/off", "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"unchanged"`) {
			t.Fatalf("turning off what is off: %d %s", rec.Code, rec.Body)
		}
	}
	if len(runner.got) != 2 || restarted != 2 {
		t.Fatalf("after changing nothing: helper asked %d times, restarted %d times", len(runner.got), restarted)
	}

	// None of these reaches the helper or restarts anything.
	before := len(runner.got)
	for name, c := range map[string]struct {
		login, method, path, body string
		want                      int
	}{
		"not on the list":    {"bob@example.com", "POST", "/v1/settings/sections/updates/on", "", http.StatusForbidden},
		"a tagged device":    {"", "POST", "/v1/settings/sections/updates/on", "", http.StatusForbidden},
		"unknown section":    {"alice@example.com", "POST", "/v1/settings/sections/actions/on", "", http.StatusNotFound},
		"a body":             {"alice@example.com", "POST", "/v1/settings/sections/updates/on", `{"enabled":false}`, http.StatusBadRequest},
		"GET is not a way":   {"alice@example.com", "GET", "/v1/settings/sections/updates/on", "", http.StatusNotFound},
		"neither on nor off": {"alice@example.com", "POST", "/v1/settings/sections/updates/toggle", "", http.StatusNotFound},
	} {
		if rec := doAs(t, h, c.login, c.method, c.path, c.body); rec.Code != c.want {
			t.Errorf("%s: status %d, want %d", name, rec.Code, c.want)
		}
	}
	if len(runner.got) != before || restarted != 2 {
		t.Errorf("helper asked %d more times, restarted %d times", len(runner.got)-before, restarted)
	}

	// The helper's refusal is passed on, and nothing restarts.
	runner.resp = helper.Response{Code: helper.CodeForbidden, Message: "changing settings from the page is not enabled on this server"}
	if rec := doAs(t, h, "alice@example.com", "POST", "/v1/settings/sections/updates/on", ""); rec.Code != http.StatusForbidden || restarted != 2 {
		t.Errorf("refused by the helper: %d, restarted %d", rec.Code, restarted)
	}

	// With nobody named, any device on the tailnet may change settings.
	open := settingsHandler(config.PageEdits{Enabled: true}, &recordingHelper{resp: helper.Response{OK: true}}, &restarted)
	if rec := doAs(t, open, "", "POST", "/v1/settings/sections/updates/on", ""); rec.Code != http.StatusOK {
		t.Errorf("a tagged device with nobody named: %d", rec.Code)
	}
}

func TestSettingsAlertsAndLogs(t *testing.T) {
	restarted := 0
	runner := &recordingHelper{resp: helper.Response{OK: true}}
	above := 90.0
	cfg := config.Default()
	cfg.PageEdits = config.PageEdits{Enabled: true}
	cfg.Services.Watch = []string{"web.service"}
	cfg.Edits = config.Edits{
		Alerts: []config.Alert{{ID: "memory", Label: "Memory", Kind: config.AlertMemory, Above: &above, ForSeconds: 60}},
		Logs:   []config.Log{{ID: "my-app", Label: "My app", JournalUnit: "myapp.service"}},
	}
	cfg.Alerts = append([]config.Alert{{ID: "from-file", Label: "From the file", Kind: config.AlertMemory, Above: &above}}, cfg.Edits.Alerts...)
	h := NewHandler(Sources{System: goodSystem(), Settings: &Settings{Config: cfg, Runner: runner, Restart: func() { restarted++ }}}, quietLogger())

	var list SettingsList
	rec := doAs(t, h, "alice@example.com", "GET", "/v1/settings", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("status %d: %v", rec.Code, err)
	}
	// Only what the page added is listed.
	if len(list.Alerts) != 1 || list.Alerts[0].ID != "memory" || !strings.Contains(list.Alerts[0].Rule, "90") ||
		len(list.Logs) != 1 || list.Logs[0].JournalUnit != "myapp.service" {
		t.Errorf("list = %+v %+v", list.Alerts, list.Logs)
	}
	o := list.Options
	if len(o.AlertKinds) == 0 || !reflect.DeepEqual(o.Units, []string{"web.service"}) || o.Containers ||
		o.Jobs == nil || o.MissableJobs == nil || o.Checks == nil {
		t.Errorf("options = %+v", o)
	}
	for _, k := range o.AlertKinds {
		if (k.Kind == config.AlertContainer || k.Kind == config.AlertJobFailed) && k.Unavailable == "" {
			t.Errorf("%s is offered though nothing is there for it", k.Kind)
		}
		if k.Kind == config.AlertService && k.Unavailable != "" {
			t.Errorf("service rules are not offered: %s", k.Unavailable)
		}
	}

	rec = doAs(t, h, "alice@example.com", "POST", "/v1/settings/alerts", `{"label":"  Disk  ","kind":"disk.used_percent","above":85,"mount":"/data","for_seconds":30}`)
	if rec.Code != http.StatusOK || len(runner.got) != 1 || restarted != 1 {
		t.Fatalf("adding an alert: %d %s", rec.Code, rec.Body)
	}
	e := runner.got[0].Edit
	if e.Kind != helper.EditAlertAdd || e.Alert == nil || e.Alert.Label != "Disk" || e.Alert.Kind != config.AlertDisk ||
		e.Alert.Above == nil || *e.Alert.Above != 85 || e.Alert.Mount != "/data" || e.Alert.ForSeconds != 30 || e.Alert.ID != "" {
		t.Errorf("edit = %+v %+v", e, e.Alert)
	}
	rec = doAs(t, h, "alice@example.com", "POST", "/v1/settings/logs", `{"label":"Web","journal_unit":"web.service"}`)
	if rec.Code != http.StatusOK || len(runner.got) != 2 || runner.got[1].Edit.Kind != helper.EditLogAdd ||
		runner.got[1].Edit.Log.JournalUnit != "web.service" || runner.got[1].Edit.Log.Path != "" {
		t.Fatalf("adding a log: %d %s", rec.Code, rec.Body)
	}
	if rec = doAs(t, h, "alice@example.com", "POST", "/v1/settings/alerts/memory/remove", ""); rec.Code != http.StatusOK ||
		runner.got[2].Edit.Kind != helper.EditAlertRemove || runner.got[2].Edit.ID != "memory" {
		t.Errorf("removing an alert: %d %s", rec.Code, rec.Body)
	}
	if rec = doAs(t, h, "alice@example.com", "POST", "/v1/settings/logs/my-app/remove", ""); rec.Code != http.StatusOK ||
		runner.got[3].Edit.Kind != helper.EditLogRemove || runner.got[3].Edit.ID != "my-app" {
		t.Errorf("removing a log: %d %s", rec.Code, rec.Body)
	}

	before, restarts := len(runner.got), restarted
	for name, c := range map[string]struct {
		path, body string
		want       int
	}{
		"no body":                  {"/v1/settings/alerts", "", http.StatusBadRequest},
		"not JSON":                 {"/v1/settings/alerts", "label=x", http.StatusBadRequest},
		"a setting of its own":     {"/v1/settings/alerts", `{"label":"x","kind":"memory.used_percent","above":1,"id":"mine"}`, http.StatusBadRequest},
		"a log read from a file":   {"/v1/settings/logs", `{"label":"Shadow","path":"/etc/shadow"}`, http.StatusBadRequest},
		"too much":                 {"/v1/settings/logs", `{"label":"` + strings.Repeat("x", 9000) + `"}`, http.StatusBadRequest},
		"the file's own rule":      {"/v1/settings/alerts/from-file/remove", "", http.StatusNotFound},
		"a log nobody added":       {"/v1/settings/logs/nope/remove", "", http.StatusNotFound},
		"a body where none is due": {"/v1/settings/logs/my-app/remove", `{"x":1}`, http.StatusBadRequest},
	} {
		if rec := doAs(t, h, "alice@example.com", "POST", c.path, c.body); rec.Code != c.want {
			t.Errorf("%s: status %d, want %d: %s", name, rec.Code, c.want, rec.Body)
		}
	}
	if len(runner.got) != before || restarted != restarts {
		t.Errorf("helper asked %d more times, restarted %d more times", len(runner.got)-before, restarted-restarts)
	}

	// What the helper finds wrong is shown as it said it.
	runner.resp = helper.Response{Code: helper.CodeBadRequest, Message: "above: must be set"}
	rec = doAs(t, h, "alice@example.com", "POST", "/v1/settings/alerts", `{"label":"CPU","kind":"cpu.usage_percent"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "above: must be set") || restarted != restarts {
		t.Errorf("refused by the helper: %d %s", rec.Code, rec.Body)
	}

	// Somebody not named may add nothing.
	named := settingsHandler(config.PageEdits{Enabled: true, Logins: []string{"alice@example.com"}}, runner, &restarted)
	if rec := doAs(t, named, "bob@example.com", "POST", "/v1/settings/logs", `{"label":"Web","journal_unit":"web.service"}`); rec.Code != http.StatusForbidden {
		t.Errorf("not on the list: %d", rec.Code)
	}
}

func TestSettingsActions(t *testing.T) {
	restarted := 0
	runner := &recordingHelper{resp: helper.Response{OK: true, PasswordSet: true}}
	cfg := config.Default()
	cfg.PageEdits = config.PageEdits{Enabled: true, Actions: true}
	cfg.Edits = config.Edits{Actions: []config.Action{
		{ID: "back-up", Label: "Back up", Kind: config.KindCommand, Run: []string{"/usr/local/bin/backup.sh", "--key", "s3cret-argument"}, User: "root"},
		{ID: "restart-plex", Label: "Restart Plex", Kind: config.KindContainerRestart, Container: "plex"},
	}}
	cfg.Actions = append([]config.Action{{ID: "from-file", Label: "From the file", Kind: config.KindRestart, Unit: "web.service"}}, cfg.Edits.Actions...)
	h := NewHandler(Sources{System: goodSystem(), Settings: &Settings{Config: cfg, Runner: runner, Restart: func() { restarted++ }}}, quietLogger())

	rec := doAs(t, h, "alice@example.com", "GET", "/v1/settings", "")
	var list SettingsList
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("status %d: %v", rec.Code, err)
	}
	if !list.Options.Actions || !list.Options.PasswordSet || len(list.Actions) != 2 ||
		list.Actions[0].What != "/usr/local/bin/backup.sh as root" || list.Actions[1].What != "container plex" {
		t.Errorf("list = %+v %+v", list.Options, list.Actions)
	}
	// A command's arguments stay on the server.
	if strings.Contains(rec.Body.String(), "s3cret-argument") {
		t.Error("the list gives a command's arguments")
	}
	runner.got = nil

	body := `{"password":"correct horse","label":" Back up again ","kind":"command","run":["/usr/local/bin/backup.sh","--full"],"user":"root","timeout_seconds":300}`
	rec = doAs(t, h, "alice@example.com", "POST", "/v1/settings/actions", body)
	if rec.Code != http.StatusOK || len(runner.got) != 1 || restarted != 1 {
		t.Fatalf("adding an action: %d %s", rec.Code, rec.Body)
	}
	req := runner.got[0]
	if req.Op != helper.OpEdit || req.Password != "correct horse" || req.Edit.Kind != helper.EditActionAdd || req.Edit.Action == nil ||
		req.Edit.Action.Label != "Back up again" || req.Edit.Action.ID != "" || req.Edit.Action.User != "root" ||
		!reflect.DeepEqual(req.Edit.Action.Run, []string{"/usr/local/bin/backup.sh", "--full"}) || req.Edit.Action.TimeoutSeconds != 300 {
		t.Errorf("request = %+v %+v", req, req.Edit.Action)
	}
	rec = doAs(t, h, "alice@example.com", "POST", "/v1/settings/actions/back-up/remove", `{"password":"correct horse"}`)
	if rec.Code != http.StatusOK || runner.got[1].Edit.Kind != helper.EditActionRemove || runner.got[1].Edit.ID != "back-up" || runner.got[1].Password != "correct horse" {
		t.Errorf("removing an action: %d %s", rec.Code, rec.Body)
	}

	before, restarts := len(runner.got), restarted
	for name, c := range map[string]struct {
		path, body string
		want       int
	}{
		"an id of its own":    {"/v1/settings/actions", `{"password":"x","label":"x","kind":"systemd.restart","unit":"a.service","id":"mine"}`, http.StatusBadRequest},
		"no body":             {"/v1/settings/actions", "", http.StatusBadRequest},
		"the file's action":   {"/v1/settings/actions/from-file/remove", `{"password":"correct horse"}`, http.StatusNotFound},
		"one nobody added":    {"/v1/settings/actions/nope/remove", `{"password":"correct horse"}`, http.StatusNotFound},
		"removing, no body":   {"/v1/settings/actions/restart-plex/remove", "", http.StatusBadRequest},
		"removing, more sent": {"/v1/settings/actions/restart-plex/remove", `{"password":"x","id":"from-file"}`, http.StatusBadRequest},
	} {
		if rec := doAs(t, h, "alice@example.com", "POST", c.path, c.body); rec.Code != c.want {
			t.Errorf("%s: status %d, want %d: %s", name, rec.Code, c.want, rec.Body)
		}
	}
	if len(runner.got) != before || restarted != restarts {
		t.Errorf("helper asked %d more times, restarted %d more times", len(runner.got)-before, restarted-restarts)
	}

	// The helper's word on the password reaches the page as it is, and
	// nothing restarts.
	for code, want := range map[string]string{helper.CodePasswordWrong: "password_wrong", helper.CodePasswordRequired: "password_required"} {
		runner.resp = helper.Response{Code: code, Message: "incorrect password"}
		rec = doAs(t, h, "alice@example.com", "POST", "/v1/settings/actions", body)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"`+want+`"`) || restarted != restarts {
			t.Errorf("%s: %d %s", code, rec.Code, rec.Body)
		}
	}

	// Where the config does not allow it, the page is told so and the
	// helper is not asked whether a password is set.
	asked := &recordingHelper{resp: helper.Response{OK: true, PasswordSet: true}}
	plain := settingsHandler(config.PageEdits{Enabled: true}, asked, &restarted)
	json.Unmarshal(doAs(t, plain, "alice@example.com", "GET", "/v1/settings", "").Body.Bytes(), &list)
	if list.Options.Actions || list.Options.PasswordSet || len(asked.got) != 0 || list.Actions == nil {
		t.Errorf("with actions off: %+v, helper asked %d times", list.Options, len(asked.got))
	}
}
