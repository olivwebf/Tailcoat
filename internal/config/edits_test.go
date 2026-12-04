package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFiles(t *testing.T, main, edits string) (string, LoadOptions) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "tailcoat.toml")
	if err := os.WriteFile(path, []byte(main), 0o644); err != nil {
		t.Fatal(err)
	}
	opts := LoadOptions{AllowUnsafeFile: true, EditsPath: filepath.Join(dir, "page-edits.toml")}
	if edits != "" {
		if err := os.WriteFile(opts.EditsPath, []byte(edits), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return path, opts
}

func TestPageEditsAreLaidOverTheConfig(t *testing.T) {
	const main = "[page_edits]\nenabled = true\n\n[security]\nenabled = true\n"
	path, opts := writeFiles(t, main, "[sections]\nsecurity = false\nprocesses = true\n")
	cfg, err := Load(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Security.Enabled || !cfg.Processes.Enabled || cfg.Updates.Enabled || !cfg.TailcoatLogs.Enabled || cfg.EditsProblem != "" {
		t.Errorf("merged: security %v processes %v updates %v own logs %v problem %q",
			cfg.Security.Enabled, cfg.Processes.Enabled, cfg.Updates.Enabled, cfg.TailcoatLogs.Enabled, cfg.EditsProblem)
	}
	if len(cfg.Edits.Sections) != 2 {
		t.Errorf("edits = %+v", cfg.Edits)
	}
	// The file alone is as it was written.
	base, err := LoadFile(path, opts)
	if err != nil || !base.Security.Enabled || base.Processes.Enabled {
		t.Errorf("the file alone: %+v %v", base.Security, err)
	}

	// With no file of edits, nothing changes.
	path, opts = writeFiles(t, main, "")
	if cfg, err := Load(path, opts); err != nil || !cfg.Security.Enabled || cfg.EditsProblem != "" {
		t.Errorf("no edits: %v %q", err, cfg.EditsProblem)
	}
}

// Unless the config file turns page edits on, the helper's file is not
// even read: the config file alone decides what the page may do.
func TestPageEditsAreIgnoredUnlessEnabled(t *testing.T) {
	path, opts := writeFiles(t, "[security]\nenabled = false\n", "[sections]\nsecurity = true\n")
	cfg, err := Load(path, opts)
	if err != nil || cfg.Security.Enabled || len(cfg.Edits.Sections) != 0 {
		t.Errorf("edits were used without [page_edits]: %+v %v", cfg.Security, err)
	}
}

// A damaged file of edits must not stop the agent or the helper.
func TestUnusablePageEditsAreLeftOut(t *testing.T) {
	for name, edits := range map[string]string{
		"not TOML":        "[sections\n",
		"unknown section": "[sections]\nactions = true\n",
		"unknown setting": "[[jobs]]\nid = \"x\"\n",
		"wrong type":      "[sections]\nsecurity = \"yes\"\n",
	} {
		path, opts := writeFiles(t, "[page_edits]\nenabled = true\n", edits)
		cfg, err := Load(path, opts)
		if err != nil {
			t.Errorf("%s: the config was refused: %v", name, err)
			continue
		}
		if cfg.EditsProblem == "" || cfg.Security.Enabled || len(cfg.Edits.Sections) != 0 {
			t.Errorf("%s: problem %q, security %v, edits %+v", name, cfg.EditsProblem, cfg.Security.Enabled, cfg.Edits)
		}
	}
}

func TestEditsRoundTrip(t *testing.T) {
	in := Edits{Sections: map[string]bool{"security": true, "tailcoat_logs": false}}
	data, err := in.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(data), "# ") {
		t.Errorf("no explanation at the top:\n%s", data)
	}
	out, err := ParseEdits(data)
	if err != nil || len(out.Sections) != 2 || !out.Sections["security"] || out.Sections["tailcoat_logs"] {
		t.Errorf("round trip: %+v %v\n%s", out, err, data)
	}
	// Every section offered has a setting behind it.
	var c Config
	for _, s := range EditableSections {
		if c.section(s.ID) == nil || s.Label == "" || s.Shows == "" {
			t.Errorf("section %q is incomplete", s.ID)
		}
	}
}

func TestPageEditsLogins(t *testing.T) {
	open := PageEdits{Enabled: true}
	listed := PageEdits{Enabled: true, Logins: []string{"alice@example.com"}}
	for _, c := range []struct {
		p     PageEdits
		login string
		want  bool
	}{
		{PageEdits{}, "alice@example.com", false},
		{open, "alice@example.com", true},
		{open, "", true}, // a tagged device, when nobody is named
		{listed, "alice@example.com", true},
		{listed, "Alice@Example.com", true},
		{listed, "bob@example.com", false},
		{listed, "", false},
	} {
		if got := c.p.MayEdit(c.login); got != c.want {
			t.Errorf("MayEdit(%+v, %q) = %v", c.p, c.login, got)
		}
	}
	for _, bad := range []string{"", "has space@example.com", "new\nline", strings.Repeat("a", MaxEditLoginLen+1)} {
		c := Default()
		c.PageEdits = PageEdits{Enabled: true, Logins: []string{bad}}
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "page_edits.logins[0]") {
			t.Errorf("login %q: %v", bad, err)
		}
	}
}

func TestPageAlertsAndLogsAreLaidOverTheConfig(t *testing.T) {
	const main = "[page_edits]\nenabled = true\n\n[[alerts]]\nid = \"root-disk\"\nlabel = \"Root disk\"\nkind = \"disk.used_percent\"\nabove = 90.0\n"
	const edits = "[[alerts]]\nid = \"memory\"\nlabel = \"Memory\"\nkind = \"memory.used_percent\"\nabove = 95.0\nfor_seconds = 60\n\n" +
		"[[logs]]\nid = \"my-app\"\nlabel = \"My app\"\njournal_unit = \"myapp.service\"\n"
	path, opts := writeFiles(t, main, edits)
	cfg, err := Load(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.EditsProblem != "" {
		t.Fatalf("problem: %s", cfg.EditsProblem)
	}
	// What the page added comes after what the file has.
	if len(cfg.Alerts) != 2 || cfg.Alerts[0].ID != "root-disk" || cfg.Alerts[1].ID != "memory" || cfg.Alerts[1].ForSeconds != 60 {
		t.Errorf("alerts = %+v", cfg.Alerts)
	}
	found := false
	for _, l := range cfg.Logs {
		found = found || (l.ID == "my-app" && l.JournalUnit == "myapp.service")
	}
	if !found {
		t.Errorf("logs = %+v", cfg.Logs)
	}
	if !cfg.Edits.HasAlert("memory") || cfg.Edits.HasAlert("root-disk") || !cfg.Edits.HasLog("my-app") {
		t.Errorf("edits = %+v", cfg.Edits)
	}

	// The file alone has neither.
	alone, err := LoadFile(path, opts)
	if err != nil || len(alone.Alerts) != 1 {
		t.Errorf("file alone: %+v %v", alone.Alerts, err)
	}
}

func TestPageEditsThatDoNotFitAreLeftOut(t *testing.T) {
	const main = "[page_edits]\nenabled = true\n\n[[alerts]]\nid = \"memory\"\nlabel = \"Memory\"\nkind = \"memory.used_percent\"\nabove = 90.0\n"
	for name, edits := range map[string]string{
		"a log read from a file": "[[logs]]\nid = \"auth\"\nlabel = \"Auth\"\npath = \"/var/log/auth.log\"\n",
		"an id the file uses":    "[[alerts]]\nid = \"memory\"\nlabel = \"Again\"\nkind = \"memory.used_percent\"\nabove = 95.0\n",
		"a rule with no limit":   "[[alerts]]\nid = \"cpu\"\nlabel = \"CPU\"\nkind = \"cpu.usage_percent\"\n",
		"a reserved log id":      "[[logs]]\nid = \"tailcoat-mine\"\nlabel = \"Mine\"\njournal_unit = \"x.service\"\n",
	} {
		path, opts := writeFiles(t, main, edits)
		cfg, err := Load(path, opts)
		if err != nil {
			t.Errorf("%s: the config no longer loads: %v", name, err)
			continue
		}
		if cfg.EditsProblem == "" || len(cfg.Alerts) != 1 || !cfg.Edits.Empty() {
			t.Errorf("%s: problem %q, alerts %+v, edits %+v", name, cfg.EditsProblem, cfg.Alerts, cfg.Edits)
		}
	}
}

func TestNewID(t *testing.T) {
	none := func(string) bool { return false }
	for label, want := range map[string]string{
		"The data disk is nearly full":  "the-data-disk-is-nearly-full",
		"  CPU > 90%!  ":                "cpu-90",
		"Ünïcödé":                       "n-c-d",
		"日本語":                           "page",
		"":                              "page",
		"Tailcoat agent":                "page-tailcoat-agent",
		strings.Repeat("long name ", 9): "long-name-long-name-long-name-long-name",
	} {
		if got := NewID(label, none); got != want {
			t.Errorf("NewID(%q) = %q, want %q", label, got, want)
		}
	}
	taken := map[string]bool{"memory": true, "memory-2": true}
	if got := NewID("Memory", func(id string) bool { return taken[id] }); got != "memory-3" {
		t.Errorf("a taken id: %q", got)
	}
	// Whatever the label, the id is one the config accepts.
	for _, label := range []string{"a", "-", "x--y", "9 lives", strings.Repeat("é", 100), "a" + strings.Repeat(" ", 60) + "b"} {
		cfg := Default()
		above := 1.0
		cfg.Alerts = []Alert{{ID: NewID(label, none), Label: "x", Kind: AlertMemory, Above: &above}}
		if err := cfg.Validate(); err != nil {
			t.Errorf("NewID(%q) = %q is not accepted: %v", label, cfg.Alerts[0].ID, err)
		}
	}
}

func TestEditProblem(t *testing.T) {
	cfg := Default()
	above := 1.0
	cfg.Alerts = []Alert{{ID: "ok", Label: "Fine", Kind: AlertMemory, Above: &above}, {ID: "cpu", Label: "CPU", Kind: AlertCPU}}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("a rule with no limit was accepted")
	}
	got := EditProblem(err, "alerts")
	if got == "" || strings.Contains(got, "alerts[") || strings.HasPrefix(got, ".") || strings.HasPrefix(got, ":") {
		t.Errorf("problem = %q (from %q)", got, err)
	}
	if got := EditProblem(err, "logs"); got != strings.Split(err.Error(), "\n")[0] {
		t.Errorf("with nothing about the list: %q", got)
	}
}

func TestPageActionsCountOnlyWhereTheConfigAllowsThem(t *testing.T) {
	const action = "[[actions]]\nid = \"restart-web\"\nlabel = \"Restart web\"\nkind = \"systemd.restart\"\nunit = \"web.service\"\n"
	const edits = "[sections]\nprocesses = true\n\n[[actions]]\nid = \"backup\"\nlabel = \"Back up\"\nkind = \"command\"\nrun = [\"/usr/local/bin/backup.sh\", \"--full\"]\nuser = \"root\"\n"

	path, opts := writeFiles(t, "[page_edits]\nenabled = true\nactions = true\n\n"+action, edits)
	cfg, err := Load(path, opts)
	if err != nil || cfg.EditsProblem != "" {
		t.Fatalf("%v %q", err, cfg.EditsProblem)
	}
	if len(cfg.Actions) != 2 || cfg.Actions[0].ID != "restart-web" || cfg.Actions[1].ID != "backup" || len(cfg.Actions[1].Run) != 2 {
		t.Errorf("actions = %+v", cfg.Actions)
	}
	if !cfg.Edits.HasAction("backup") || cfg.Edits.HasAction("restart-web") {
		t.Errorf("edits = %+v", cfg.Edits)
	}

	// Without actions = true the page's actions are left out, and its
	// other choices stand.
	path, opts = writeFiles(t, "[page_edits]\nenabled = true\n\n"+action, edits)
	cfg, err = Load(path, opts)
	if err != nil || cfg.EditsProblem != "" {
		t.Fatalf("%v %q", err, cfg.EditsProblem)
	}
	if len(cfg.Actions) != 1 || cfg.Edits.HasAction("backup") || !cfg.Processes.Enabled {
		t.Errorf("actions = %+v, edits = %+v", cfg.Actions, cfg.Edits)
	}
	// The file still holds them, for when the config allows them again.
	if raw, err := ReadEdits(opts); err != nil || !raw.HasAction("backup") {
		t.Errorf("the file of edits: %+v %v", raw, err)
	}

	// An action the config would not take is not taken from the page.
	path, opts = writeFiles(t, "[page_edits]\nenabled = true\nactions = true\n\n"+action,
		"[[actions]]\nid = \"restart-web\"\nlabel = \"Again\"\nkind = \"systemd.restart\"\nunit = \"web.service\"\n")
	if cfg, err = Load(path, opts); err != nil || cfg.EditsProblem == "" || len(cfg.Actions) != 1 {
		t.Errorf("a duplicate id: %v %q %+v", err, cfg.EditsProblem, cfg.Actions)
	}

	// actions = true means nothing without enabled = true, and says so.
	path, opts = writeFiles(t, "[page_edits]\nactions = true\n", "")
	if _, err := Load(path, opts); err == nil || !strings.Contains(err.Error(), "page_edits.actions") {
		t.Errorf("actions without enabled: %v", err)
	}

	// A copy shares no command line with the original.
	e := Edits{Actions: []Action{{ID: "a", Run: []string{"/bin/true", "x"}}}}
	c := e.Clone()
	c.Actions[0].Run[1] = "changed"
	if e.Actions[0].Run[1] != "x" || e.Empty() {
		t.Errorf("clone shares the command line: %+v", e)
	}
}
