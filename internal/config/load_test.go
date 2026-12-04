package config

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

const fullTOML = `
[web]
port = 8443

[services]
watch = ["apache2.service", "myapp.service"]

[[logs]]
id = "apache-access"
label = "Apache access"
path = "/var/log/apache2/access.log"

[[logs]]
id = "myapp"
label = "My app"
journal_unit = "myapp.service"

[[actions]]
id = "restart-myapp"
label = "Restart My app"
kind = "systemd.restart"
unit = "myapp.service"
`

func TestParseFull(t *testing.T) {
	got, err := Parse([]byte(fullTOML))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Web:      Web{Port: 8443},
		Services: Services{Watch: []string{"apache2.service", "myapp.service"}},
		Logs: []Log{
			{ID: "apache-access", Label: "Apache access", Path: "/var/log/apache2/access.log"},
			{ID: "myapp", Label: "My app", JournalUnit: "myapp.service"},
		},
		Actions: []Action{
			{ID: "restart-myapp", Label: "Restart My app", Kind: KindRestart, Unit: "myapp.service"},
		},
		TailcoatLogs: TailcoatLogs{Enabled: true}, // the default, left alone by the file
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseEmptyGivesDefaults(t *testing.T) {
	for _, in := range []string{"", "# only a comment\n", "[web]\n", "[services]\nwatch = []\n"} {
		got, err := Parse([]byte(in))
		if err != nil {
			t.Errorf("Parse(%q): %v", in, err)
			continue
		}
		if got.Web.WebPort() != DefaultWebPort {
			t.Errorf("Parse(%q): port = %d, want the default", in, got.Web.WebPort())
		}
		if len(got.Logs) != 0 || len(got.Actions) != 0 {
			t.Errorf("Parse(%q): exposes logs or actions", in)
		}
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]struct{ in, want string }{
		"misspelled key":      {"[web]\nprot = 8443\n", "web.prot"},
		"old listen setting":  {"[agent]\nlisten = [\"127.0.0.1:7443\"]\n", "Tailscale"},
		"a listen address":    {"[web]\nlisten = [\"0.0.0.0:7443\"]\n", "web.listen"},
		"an address to bind":  {"[web]\naddress = \"0.0.0.0\"\n", "web.address"},
		"an interface":        {"[web]\ninterface = \"eth0\"\n", "web.interface"},
		"plain http":          {"[web]\ntls = false\n", "web.tls"},
		"the old terminal":    {"[terminal]\nenabled = true\nuser = \"alice\"\n", "terminal"},
		"unknown section":     {"[shell]\ncommand = \"id\"\n", "shell"},
		"unknown action key":  {"[[actions]]\nid = \"a\"\nlabel = \"A\"\nkind = \"systemd.restart\"\nunit = \"a.service\"\nargs = \"--now\"\n", "actions.args"},
		"run as one string":   {"[[actions]]\nid = \"a\"\nlabel = \"A\"\nkind = \"command\"\nuser = \"root\"\nrun = \"/bin/sh -c id\"\n", "run"},
		"shell key":           {"[[actions]]\nid = \"a\"\nlabel = \"A\"\nkind = \"command\"\nuser = \"root\"\nrun = [\"/bin/true\"]\nshell = true\n", "actions.shell"},
		"unknown log key":     {"[[logs]]\nid = \"a\"\nlabel = \"A\"\npath = \"/var/log/a\"\nglob = \"*\"\n", "logs.glob"},
		"wrong type":          {"[web]\nport = \"7443\"\n", "port"},
		"syntax error":        {"[web\nport = 1\n", "line"},
		"fails validation":    {"[web]\nport = 80\n", "web.port"},
		"bad unit in actions": {"[[actions]]\nid = \"a\"\nlabel = \"A\"\nkind = \"systemd.restart\"\nunit = \"--force.service\"\n", "actions[0].unit"},
		"duplicate key":       {"[web]\nport = 8443\nport = 9443\n", "port"},
	}
	for name, c := range cases {
		_, err := Parse([]byte(c.in))
		if err == nil {
			t.Errorf("%s: want error", name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", name, err, c.want)
		}
	}
}

func TestExampleFileIsValid(t *testing.T) {
	data, err := os.ReadFile("../../packaging/tailcoat.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(data)
	if err != nil {
		t.Fatalf("the shipped example config does not load: %v", err)
	}
	if len(cfg.Logs) == 0 || len(cfg.Actions) == 0 || len(cfg.Services.Watch) == 0 {
		t.Error("the example should show every section")
	}
}

// The example also holds entries an owner enables by removing the "# " in
// front. They must be valid too, or the first thing a new owner tries fails.
func TestExampleFilesCommentedEntriesAreValid(t *testing.T) {
	data, err := os.ReadFile("../../packaging/tailcoat.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	setting := regexp.MustCompile(`^# (\[\[[a-z]+\]\]|\[[a-z_]+\]|[a-z_]+ = .+)$`)
	var lines []string
	enabled := 0
	for _, line := range strings.Split(string(data), "\n") {
		if setting.MatchString(line) {
			line = strings.TrimPrefix(line, "# ")
			enabled++
		}
		lines = append(lines, line)
	}
	cfg, err := Parse([]byte(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatalf("the example config with its commented entries enabled does not load: %v", err)
	}
	if !cfg.Access.MayAct("you@example.com") || cfg.Access.MayAct("partner@example.com") || !cfg.Access.MayView("partner@example.com") || cfg.Access.MayView("") {
		t.Errorf("the example's [access] = %+v", cfg.Access)
	}
	if enabled == 0 || len(cfg.Alerts) == 0 || len(cfg.Actions) < 2 {
		t.Errorf("enabled %d lines; got %d alerts, %d actions", enabled, len(cfg.Alerts), len(cfg.Actions))
	}
}

func writeConfig(t *testing.T, dir string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(dir, "tailcoat.toml")
	if err := os.WriteFile(path, []byte(fullTOML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadUnsafeAllowed(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	path := writeConfig(t, dir, 0o666)
	cfg, err := Load(path, LoadOptions{AllowUnsafeFile: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Actions) != 1 {
		t.Errorf("actions = %+v", cfg.Actions)
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "absent.toml"), LoadOptions{})
	if err == nil || !IsNotExist(err) {
		t.Errorf("err = %v, want a not-exist error", err)
	}
}

func TestLoadRejectsDirectoryAndOversize(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(dir, LoadOptions{AllowUnsafeFile: true}); err == nil {
		t.Error("a directory was accepted as a config file")
	}
	big := filepath.Join(dir, "big.toml")
	if err := os.WriteFile(big, []byte("# "+strings.Repeat("x", MaxFileSize)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big, LoadOptions{AllowUnsafeFile: true}); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversize file: err = %v", err)
	}
}

// The ownership checks behave differently depending on who runs the tests:
// root owns the files it creates, an ordinary user does not own them as root.
func TestLoadFilePermissionChecks(t *testing.T) {
	if os.Geteuid() == 0 {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}

		path := writeConfig(t, dir, 0o644)
		if _, err := Load(path, LoadOptions{}); err != nil {
			t.Errorf("root-owned 0644 file in a 0755 directory rejected: %v", err)
		}

		for _, mode := range []os.FileMode{0o664, 0o646, 0o666} {
			path := writeConfig(t, dir, mode)
			if _, err := Load(path, LoadOptions{}); err == nil || !strings.Contains(err.Error(), "writable") {
				t.Errorf("mode %04o: err = %v, want a writable error", mode, err)
			}
		}

		path = writeConfig(t, dir, 0o644)
		if err := os.Chmod(dir, 0o775); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path, LoadOptions{}); err == nil || !strings.Contains(err.Error(), "writable") {
			t.Errorf("group-writable directory: err = %v, want a writable error", err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}

		// A file owned by another user must be refused even with safe
		// permission bits.
		if err := os.Chown(path, 65534, 65534); err != nil {
			t.Skipf("cannot chown in this environment: %v", err)
		}
		if _, err := Load(path, LoadOptions{}); err == nil || !strings.Contains(err.Error(), "owned by root") {
			t.Errorf("file owned by uid 65534: err = %v, want an ownership error", err)
		}
		return
	}

	// Not root: a file this user owns must be refused.
	path := writeConfig(t, t.TempDir(), 0o644)
	if _, err := Load(path, LoadOptions{}); err == nil || !strings.Contains(err.Error(), "owned by root") {
		t.Errorf("file owned by a non-root user: err = %v, want an ownership error", err)
	}
}
