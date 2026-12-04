package helper

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
)

const editableConfig = "[page_edits]\nenabled = true\n\n[security]\nenabled = true\n" + testConfig

func (f *fixture) editSection(p phone, section string, on bool) Response {
	return f.h.Handle(context.Background(), Request{Op: OpEdit, Who: p.who, Edit: &Edit{Kind: EditSection, Section: section, Enabled: on}})
}

func (f *fixture) edits() config.Edits {
	f.t.Helper()
	e, err := config.ReadEdits(f.h.loadOptions())
	if err != nil {
		f.t.Fatalf("the file of edits cannot be read back: %v", err)
	}
	return e
}

func TestEditTurnsASectionOnAndOff(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(editableConfig)

	if resp := f.editSection(f.operator, "processes", true); !resp.OK {
		t.Fatalf("turning processes on: %+v", resp)
	}
	if e := f.edits(); len(e.Sections) != 1 || !e.Sections["processes"] {
		t.Errorf("edits = %+v", e)
	}
	last := f.lastAudit()
	if last.Event != "edit" || last.Outcome != "changed" || last.Setting != "sections.processes" || last.Value != "true" ||
		last.Login != f.operator.who.Login || last.Node != f.operator.who.Node {
		t.Errorf("audit = %+v", last)
	}
	info, err := os.Stat(filepath.Join(f.dir, "page-edits.toml"))
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("the file of edits: %v %v", info, err)
	}
	// The helper now reads the config with the edit laid over it.
	cfg, err := config.Load(f.h.opts.ConfigPath, f.h.loadOptions())
	if err != nil || !cfg.Processes.Enabled || !cfg.Security.Enabled {
		t.Errorf("merged config: %v %v %v", cfg.Processes.Enabled, cfg.Security.Enabled, err)
	}

	// Turning off what the config file turns on is kept as an edit.
	if resp := f.editSection(f.operator, "security", false); !resp.OK {
		t.Fatalf("turning security off: %+v", resp)
	}
	if e := f.edits(); len(e.Sections) != 2 || e.Sections["security"] {
		t.Errorf("edits = %+v", e)
	}
	// Putting a section back to what the config file says keeps nothing.
	if resp := f.editSection(f.operator, "security", true); !resp.OK {
		t.Fatalf("turning security back on: %+v", resp)
	}
	if resp := f.editSection(f.operator, "processes", false); !resp.OK {
		t.Fatalf("turning processes back off: %+v", resp)
	}
	if e := f.edits(); len(e.Sections) != 0 {
		t.Errorf("edits after going back = %+v", e)
	}
	// No temporary files are left beside it.
	names, _ := filepath.Glob(filepath.Join(f.dir, ".page-edits-*"))
	if len(names) != 0 {
		t.Errorf("left behind: %v", names)
	}
}

func TestEditIsRefused(t *testing.T) {
	// Unless the config file allows edits, nothing is written, whatever
	// the agent asks.
	f := newFixture(t)
	resp := f.editSection(f.operator, "security", true)
	if resp.OK || resp.Code != CodeForbidden {
		t.Errorf("with page edits off: %+v", resp)
	}
	if last := f.lastAudit(); last.Event != "edit" || last.Outcome != "refused" || last.Login != f.operator.who.Login {
		t.Errorf("audit = %+v", last)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "page-edits.toml")); !os.IsNotExist(err) {
		t.Errorf("a file of edits was written: %v", err)
	}

	f.writeConfig(editableConfig)
	// Only the sections on the list. Actions, above all, are not on it.
	for _, section := range []string{"actions", "page_edits", "web", "", "../security", strings.Repeat("a", 4000)} {
		resp := f.editSection(f.operator, section, true)
		if resp.OK || resp.Code != CodeNotFound {
			t.Errorf("section %q: %+v", section, resp)
		}
		if last := f.lastAudit(); last.Setting != "" || strings.Contains(last.Reason, "actions") {
			t.Errorf("section %q: the audit repeats the name: %+v", section, last)
		}
	}
	for name, req := range map[string]Request{
		"no edit":      {Op: OpEdit, Who: f.operator.who},
		"unknown kind": {Op: OpEdit, Who: f.operator.who, Edit: &Edit{Kind: "action", Section: "security"}},
	} {
		if resp := f.h.Handle(context.Background(), req); resp.OK || resp.Code != CodeBadRequest {
			t.Errorf("%s: %+v", name, resp)
		}
	}
	if e := f.edits(); len(e.Sections) != 0 {
		t.Errorf("edits = %+v", e)
	}

	// What cannot be recorded is not done.
	f.auditBroken.Store(true)
	if resp := f.editSection(f.operator, "processes", true); resp.OK {
		t.Error("an edit was made with the audit log broken")
	}
	f.auditBroken.Store(false)
	if e := f.edits(); len(e.Sections) != 0 {
		t.Errorf("edits with the audit log broken = %+v", e)
	}
}

func TestEditLimitAndRepair(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(editableConfig)
	allowed := 0
	for i := 0; i < maxEditsPerMinute+5; i++ {
		resp := f.editSection(f.operator, "processes", i%2 == 0)
		if resp.OK {
			allowed++
		} else if resp.Code != CodeRateLimited {
			t.Fatalf("edit %d: %+v", i, resp)
		}
		f.now = f.now.Add(time.Second)
	}
	if allowed != maxEditsPerMinute {
		t.Errorf("%d edits in under a minute, limit is %d", allowed, maxEditsPerMinute)
	}
	f.now = f.now.Add(time.Minute)

	// A damaged file is being ignored already. The next edit replaces it.
	if err := os.WriteFile(filepath.Join(f.dir, "page-edits.toml"), []byte("[sections\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if resp := f.editSection(f.operator, "updates", true); !resp.OK {
		t.Fatalf("over a damaged file: %+v", resp)
	}
	if e := f.edits(); len(e.Sections) != 1 || !e.Sections["updates"] {
		t.Errorf("edits = %+v", e)
	}
}

func (f *fixture) edit(p phone, e Edit) Response {
	return f.h.Handle(context.Background(), Request{Op: OpEdit, Who: p.who, Edit: &e})
}

func TestEditAddsAndRemovesAlertsAndLogs(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(editableConfig + "\n[[alerts]]\nid = \"memory\"\nlabel = \"Memory\"\nkind = \"memory.used_percent\"\nabove = 90.0\n")
	above := 95.0

	// The id comes from the label, and steps round one the file uses.
	resp := f.edit(f.operator, Edit{Kind: EditAlertAdd, Alert: &config.Alert{ID: "chosen-by-the-page", Label: "Memory", Kind: config.AlertMemory, Above: &above}})
	if !resp.OK {
		t.Fatalf("adding an alert: %+v", resp)
	}
	if e := f.edits(); len(e.Alerts) != 1 || e.Alerts[0].ID != "memory-2" || *e.Alerts[0].Above != 95 {
		t.Fatalf("edits = %+v", e)
	}
	if last := f.lastAudit(); last.Event != "edit" || last.Outcome != "changed" || last.Setting != "alerts.memory-2" || last.Value != "added" {
		t.Errorf("audit = %+v", last)
	}
	if resp := f.edit(f.operator, Edit{Kind: EditLogAdd, Log: &config.Log{Label: "My app", JournalUnit: "myapp.service"}}); !resp.OK {
		t.Fatalf("adding a log: %+v", resp)
	}
	if e := f.edits(); len(e.Logs) != 1 || e.Logs[0].ID != "my-app" || len(e.Alerts) != 1 {
		t.Fatalf("edits = %+v", e)
	}
	cfg, err := config.Load(f.h.opts.ConfigPath, f.h.loadOptions())
	if err != nil || cfg.EditsProblem != "" || len(cfg.Alerts) != 2 {
		t.Fatalf("merged config: %+v %q %v", cfg.Alerts, cfg.EditsProblem, err)
	}

	// None of these changes anything.
	before := f.edits()
	for name, c := range map[string]struct {
		edit Edit
		code string
		says string
	}{
		"a rule with no limit":       {Edit{Kind: EditAlertAdd, Alert: &config.Alert{Label: "CPU", Kind: config.AlertCPU}}, CodeBadRequest, "above"},
		"a rule of no known kind":    {Edit{Kind: EditAlertAdd, Alert: &config.Alert{Label: "Odd", Kind: "odd.kind"}}, CodeBadRequest, "kind"},
		"a rule with no name":        {Edit{Kind: EditAlertAdd, Alert: &config.Alert{Kind: config.AlertMemory, Above: &above}}, CodeBadRequest, "label"},
		"no rule at all":             {Edit{Kind: EditAlertAdd}, CodeBadRequest, ""},
		"a log read from a file":     {Edit{Kind: EditLogAdd, Log: &config.Log{Label: "Shadow", Path: "/etc/shadow"}}, CodeBadRequest, ""},
		"a log from nowhere":         {Edit{Kind: EditLogAdd, Log: &config.Log{Label: "Nothing"}}, CodeBadRequest, ""},
		"a container log, no Docker": {Edit{Kind: EditLogAdd, Log: &config.Log{Label: "Plex", Container: "plex"}}, CodeBadRequest, "[containers]"},
		"removing the file's rule":   {Edit{Kind: EditAlertRemove, ID: "memory"}, CodeNotFound, ""},
		"removing an unknown log":    {Edit{Kind: EditLogRemove, ID: "nope"}, CodeNotFound, ""},
		"an unknown kind of edit":    {Edit{Kind: "job.add"}, CodeBadRequest, ""},
	} {
		resp := f.edit(f.operator, c.edit)
		if resp.OK || resp.Code != c.code || !strings.Contains(resp.Message, c.says) || strings.Contains(resp.Message, "alerts[") {
			t.Errorf("%s: %+v", name, resp)
		}
	}
	if after := f.edits(); len(after.Alerts) != len(before.Alerts) || len(after.Logs) != len(before.Logs) {
		t.Errorf("edits changed: %+v", after)
	}

	if resp := f.edit(f.operator, Edit{Kind: EditAlertRemove, ID: "memory-2"}); !resp.OK {
		t.Fatalf("removing the alert: %+v", resp)
	}
	if last := f.lastAudit(); last.Setting != "alerts.memory-2" || last.Value != "removed" {
		t.Errorf("audit = %+v", last)
	}
	if resp := f.edit(f.operator, Edit{Kind: EditLogRemove, ID: "my-app"}); !resp.OK {
		t.Fatalf("removing the log: %+v", resp)
	}
	if e := f.edits(); !e.Empty() {
		t.Errorf("edits after removing both = %+v", e)
	}
}

func TestEditAddsAContainerLogWhereDockerIsUsed(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(editableConfig + "\n[containers]\nenabled = true\n")
	if resp := f.edit(f.operator, Edit{Kind: EditLogAdd, Log: &config.Log{Label: "Plex", Container: "plex"}}); !resp.OK {
		t.Fatalf("adding a container log: %+v", resp)
	}
	if e := f.edits(); len(e.Logs) != 1 || e.Logs[0].Container != "plex" {
		t.Errorf("edits = %+v", e)
	}
}

const actionsConfig = "[page_edits]\nenabled = true\nactions = true\n" + testConfig

func (f *fixture) editWith(p phone, e Edit, pass string) Response {
	return f.h.Handle(context.Background(), Request{Op: OpEdit, Who: p.who, Edit: &e, Password: pass})
}

func TestEditAddsAndRemovesActions(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(actionsConfig)
	f.h.opts.UserExists = func(name string) bool { return name == "deploy" || name == "root" }
	restart := Edit{Kind: EditActionAdd, Action: &config.Action{ID: "chosen-by-the-page", Label: "Restart web", Kind: config.KindRestart, Unit: "nginx.service"}}

	// Until a password is set on the server, nothing is added.
	if resp := f.editWith(f.operator, restart, "anything at all"); resp.OK || resp.Code != CodeForbidden || !strings.Contains(resp.Message, "tailcoat password set") {
		t.Fatalf("with no password set: %+v", resp)
	}
	f.setPassword(testPassword)
	if resp := f.edit(f.operator, restart); resp.OK || resp.Code != CodePasswordRequired {
		t.Fatalf("with no password given: %+v", resp)
	}
	if resp := f.editWith(f.operator, restart, "not the password"); resp.OK || resp.Code != CodePasswordWrong {
		t.Fatalf("with the wrong password: %+v", resp)
	}
	if last := f.lastAudit(); last.Event != "edit" || last.Outcome != "refused" || last.Reason != "wrong password" {
		t.Errorf("audit = %+v", last)
	}
	if e := f.edits(); !e.Empty() {
		t.Fatalf("something was added: %+v", e)
	}

	// With it, the action is added under an id made from its name, which
	// steps round the one the config file uses.
	if resp := f.editWith(f.operator, restart, testPassword); !resp.OK {
		t.Fatalf("adding an action: %+v", resp)
	}
	e := f.edits()
	if len(e.Actions) != 1 || e.Actions[0].ID != "restart-web-2" || e.Actions[0].Unit != "nginx.service" {
		t.Fatalf("edits = %+v", e)
	}
	last := f.lastAudit()
	if last.Outcome != "changed" || last.Setting != "actions.restart-web-2" || last.Value != "added" || last.Kind != config.KindRestart ||
		last.Unit != "nginx.service" || last.Login != f.operator.who.Login {
		t.Errorf("audit = %+v", last)
	}
	// The helper will now run it, like one from the config file.
	if resp := f.runAction(f.operator, "restart-web-2"); !resp.OK {
		t.Errorf("running the new action: %+v", resp)
	}

	command := Edit{Kind: EditActionAdd, Action: &config.Action{Label: "Back up", Kind: config.KindCommand,
		Run: []string{"/usr/local/bin/backup.sh", "--full"}, User: "root", TimeoutSeconds: 300}}
	if resp := f.editWith(f.operator, command, testPassword); !resp.OK {
		t.Fatalf("adding a command: %+v", resp)
	}
	if last := f.lastAudit(); last.Program != "/usr/local/bin/backup.sh" || last.Kind != config.KindCommand || last.Setting != "actions.back-up" {
		t.Errorf("audit = %+v", last)
	}
	// A command added from the page asks for the password to run, as
	// any command does.
	if resp := f.runAction(f.operator, "back-up"); resp.Code != CodePasswordRequired {
		t.Errorf("running the new command with no password: %+v", resp)
	}
	if resp := f.runWith(f.operator, "back-up", testPassword); !resp.OK {
		t.Errorf("running the new command: %+v", resp)
	}

	// None of these is added.
	before := len(f.edits().Actions)
	f.programCheck = func(string) error { return errors.New("/opt/x.sh: writable by others") }
	for name, c := range map[string]struct {
		action *config.Action
		code   string
		says   string
	}{
		"a root command others can change": {&config.Action{Label: "Unsafe", Kind: config.KindCommand, Run: []string{"/opt/x.sh"}, User: "root"}, CodeBadRequest, "writable by root alone"},
		"a user who does not exist":        {&config.Action{Label: "Nobody", Kind: config.KindCommand, Run: []string{"/opt/x.sh"}, User: "ghost"}, CodeBadRequest, "no such user"},
		"a command with no user":           {&config.Action{Label: "No user", Kind: config.KindCommand, Run: []string{"/opt/x.sh"}}, CodeBadRequest, "user"},
		"a command that is not a path":     {&config.Action{Label: "Shell", Kind: config.KindCommand, Run: []string{"rm -rf /"}, User: "deploy"}, CodeBadRequest, "run"},
		"no command at all":                {&config.Action{Label: "Empty", Kind: config.KindCommand, User: "deploy"}, CodeBadRequest, "run"},
		"Tailcoat's own unit":              {&config.Action{Label: "Stop the helper", Kind: config.KindStop, Unit: "tailcoat-helper.service"}, CodeBadRequest, "unit"},
		"a unit that takes it down":        {&config.Action{Label: "Off", Kind: config.KindStart, Unit: "poweroff.target"}, CodeBadRequest, "unit"},
		"a kind there is not":              {&config.Action{Label: "Odd", Kind: "shell"}, CodeBadRequest, "kind"},
		"no name":                          {&config.Action{Kind: config.KindRestart, Unit: "nginx.service"}, CodeBadRequest, "label"},
		"nothing":                          {nil, CodeBadRequest, ""},
	} {
		resp := f.editWith(f.operator, Edit{Kind: EditActionAdd, Action: c.action}, testPassword)
		if resp.OK || resp.Code != c.code || !strings.Contains(resp.Message, c.says) || strings.Contains(resp.Message, "actions[") {
			t.Errorf("%s: %+v", name, resp)
		}
	}
	// A command for another user is not held to root's rule.
	if resp := f.editWith(f.operator, Edit{Kind: EditActionAdd, Action: &config.Action{Label: "Deploy again", Kind: config.KindCommand,
		Run: []string{"/opt/x.sh"}, User: "deploy"}}, testPassword); !resp.OK {
		t.Errorf("a command as another user: %+v", resp)
	}
	if got := len(f.edits().Actions); got != before+1 {
		t.Errorf("%d actions were added", got-before)
	}

	// Taking one away needs the password too, and only what the page
	// added can go.
	if resp := f.edit(f.operator, Edit{Kind: EditActionRemove, ID: "back-up"}); resp.Code != CodePasswordRequired {
		t.Errorf("removing with no password: %+v", resp)
	}
	if resp := f.editWith(f.operator, Edit{Kind: EditActionRemove, ID: "redeploy"}, testPassword); resp.Code != CodeNotFound {
		t.Errorf("removing the config file's action: %+v", resp)
	}
	if resp := f.editWith(f.operator, Edit{Kind: EditActionRemove, ID: "back-up"}, testPassword); !resp.OK {
		t.Fatalf("removing: %+v", resp)
	}
	if last := f.lastAudit(); last.Setting != "actions.back-up" || last.Value != "removed" {
		t.Errorf("audit = %+v", last)
	}
	if f.edits().HasAction("back-up") {
		t.Error("the action is still there")
	}
	f.now = f.now.Add(time.Minute)
	if resp := f.runWith(f.operator, "back-up", testPassword); resp.Code != CodeNotFound {
		t.Errorf("running what was removed: %+v", resp)
	}
	if log := f.audit.String(); strings.Contains(log, testPassword) || strings.Contains(log, "not the password") {
		t.Error("a password is in the audit log")
	}
}

func TestActionsAreNotAddedUnlessTheConfigSaysSo(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(editableConfig)
	f.setPassword(testPassword)
	add := Edit{Kind: EditActionAdd, Action: &config.Action{Label: "Restart web", Kind: config.KindRestart, Unit: "nginx.service"}}
	if resp := f.editWith(f.operator, add, testPassword); resp.OK || resp.Code != CodeForbidden {
		t.Fatalf("with actions off: %+v", resp)
	}
	if last := f.lastAudit(); last.Reason != "page actions not enabled in config" {
		t.Errorf("audit = %+v", last)
	}
	// One that was added while it was allowed stops working, and comes
	// back if the config allows it again.
	f.writeConfig(actionsConfig)
	if resp := f.editWith(f.operator, add, testPassword); !resp.OK {
		t.Fatalf("with actions on: %+v", resp)
	}
	f.writeConfig(editableConfig)
	if resp := f.runAction(f.operator, "restart-web-2"); resp.Code != CodeNotFound {
		t.Errorf("running a page action the config no longer allows: %+v", resp)
	}
	// Other edits leave it in the file.
	if resp := f.editSection(f.operator, "processes", true); !resp.OK {
		t.Fatalf("%+v", resp)
	}
	if !f.edits().HasAction("restart-web-2") {
		t.Error("another edit dropped the page's action")
	}
	f.writeConfig(actionsConfig)
	if resp := f.runAction(f.operator, "restart-web-2"); !resp.OK {
		t.Errorf("running it once allowed again: %+v", resp)
	}
}
