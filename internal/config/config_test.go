package config

import (
	"fmt"
	"strings"
	"testing"
)

// valid returns a config that uses every section and passes validation.
func valid() Config {
	return Config{
		Web:      Web{Port: 8443},
		Services: Services{Watch: []string{"apache2.service", "myapp.service", "backup.timer"}},
		Logs: []Log{
			{ID: "apache-access", Label: "Apache access", Path: "/var/log/apache2/access.log"},
			{ID: "myapp", Label: "My app", JournalUnit: "myapp.service"},
		},
		Actions: []Action{
			{ID: "restart-myapp", Label: "Restart My app", Kind: KindRestart, Unit: "myapp.service"},
		},
	}
}

func TestValidConfigs(t *testing.T) {
	if err := valid().Validate(); err != nil {
		t.Errorf("full config: %v", err)
	}
	if err := Default().Validate(); err != nil {
		t.Errorf("default config: %v", err)
	}
	d := Default()
	if len(d.Logs) != 0 || len(d.Actions) != 0 || len(d.Services.Watch) != 0 {
		t.Error("the default config must expose nothing")
	}
	if d.Web.WebPort() != DefaultWebPort {
		t.Errorf("default port = %d", d.Web.WebPort())
	}
}

// expectError mutates a valid config and checks that validation fails with a
// message that names the field.
func expectError(t *testing.T, name, wantField string, mutate func(*Config)) {
	t.Helper()
	c := valid()
	mutate(&c)
	err := c.Validate()
	if err == nil {
		t.Errorf("%s: want error, got nil", name)
		return
	}
	if !strings.Contains(err.Error(), wantField) {
		t.Errorf("%s: error %q does not name %q", name, err, wantField)
	}
}

func TestWebPortRules(t *testing.T) {
	for _, port := range []int{-1, 1, 22, 80, 443, 1023, 65536, 1 << 20} {
		expectError(t, fmt.Sprintf("port %d", port), "web.port", func(c *Config) { c.Web.Port = port })
	}
	for _, port := range []int{0, 1024, 7443, 8443, 65535} {
		c := valid()
		c.Web.Port = port
		if err := c.Validate(); err != nil {
			t.Errorf("port %d: %v", port, err)
		}
	}
}

// An old config that still says where to listen is told that it no longer
// can, rather than having the setting quietly ignored.
func TestOldListenSettingIsExplained(t *testing.T) {
	for _, mutate := range []func(c *Config){
		func(c *Config) { c.Agent.Listen = []string{"127.0.0.1:7443"} },
		func(c *Config) { c.Agent.Listen = []string{"0.0.0.0:7443"} },
		func(c *Config) { c.Agent.AllowPublic = true },
	} {
		c := valid()
		mutate(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "Tailscale") {
			t.Errorf("old [agent] setting: %v", err)
		}
	}
}

func TestUnitNameRules(t *testing.T) {
	good := []string{"apache2.service", "my-app_2.service", "getty@tty1.service", "a.b.c.service", "dbus-org.freedesktop.timesync1.service"}
	for _, u := range good {
		if err := checkUnit(u, watchSuffixes); err != nil {
			t.Errorf("checkUnit(%q) = %v, want nil", u, err)
		}
	}
	bad := []string{
		"",
		"apache2",           // no suffix
		".service",          // no name
		"apache2.device",    // suffix not allowed
		"--now.service",     // would read as an option
		"-rf.service",       //
		"../evil.service",   // path
		"a/b.service",       //
		"a b.service",       // space
		"a;reboot.service",  // shell metacharacter
		"a$(id).service",    //
		"a\nb.service",      // newline
		"a\x00b.service",    // NUL
		"caf\u00e9.service", // non-ASCII
		"getty@.service",    // bare template
		`a\x2db.service`,    // escaped names are not supported
		"apache2.service ",  // trailing space
	}
	for _, u := range bad {
		if err := checkUnit(u, watchSuffixes); err == nil {
			t.Errorf("checkUnit(%q) = nil, want error", u)
		}
	}
	if err := checkUnit(strings.Repeat("a", MaxUnitLen)+".service", watchSuffixes); err == nil {
		t.Error("over-long unit name accepted")
	}
}

func TestServicesWatchRules(t *testing.T) {
	expectError(t, "bad unit", "services.watch[0]", func(c *Config) { c.Services.Watch = []string{"--now.service"} })
	expectError(t, "duplicate", "services.watch[1]", func(c *Config) { c.Services.Watch = []string{"a.service", "a.service"} })
	expectError(t, "too many", "services.watch", func(c *Config) {
		c.Services.Watch = nil
		for i := 0; i <= MaxWatch; i++ {
			c.Services.Watch = append(c.Services.Watch, fmt.Sprintf("u%d.service", i))
		}
	})
}

func TestLogRules(t *testing.T) {
	expectError(t, "uppercase id", "logs[0].id", func(c *Config) { c.Logs[0].ID = "Apache" })
	expectError(t, "empty id", "logs[0].id", func(c *Config) { c.Logs[0].ID = "" })
	expectError(t, "id with slash", "logs[0].id", func(c *Config) { c.Logs[0].ID = "a/b" })
	expectError(t, "id with dots", "logs[0].id", func(c *Config) { c.Logs[0].ID = ".." })
	expectError(t, "leading hyphen", "logs[0].id", func(c *Config) { c.Logs[0].ID = "-a" })
	expectError(t, "long id", "logs[0].id", func(c *Config) { c.Logs[0].ID = strings.Repeat("a", 64) })
	expectError(t, "duplicate id", "logs[1].id", func(c *Config) { c.Logs[1].ID = c.Logs[0].ID })
	expectError(t, "no label", "logs[0].label", func(c *Config) { c.Logs[0].Label = "  " })
	expectError(t, "long label", "logs[0].label", func(c *Config) { c.Logs[0].Label = strings.Repeat("x", MaxLabelLen+1) })
	expectError(t, "control char in label", "logs[0].label", func(c *Config) { c.Logs[0].Label = "a\x1b[31mb" })
	expectError(t, "no source", "logs[0]", func(c *Config) { c.Logs[0].Path = "" })
	expectError(t, "two sources", "logs[0]", func(c *Config) { c.Logs[0].JournalUnit = "x.service" })
	expectError(t, "bad journal unit", "logs[1].journal_unit", func(c *Config) { c.Logs[1].JournalUnit = "--all" })
	expectError(t, "too many", "logs:", func(c *Config) {
		c.Logs = nil
		for i := 0; i <= MaxLogs; i++ {
			c.Logs = append(c.Logs, Log{ID: fmt.Sprintf("l%d", i), Label: "x", Path: "/var/log/x"})
		}
	})

	badPaths := []string{
		"var/log/syslog",            // relative
		"/var/log/../../etc/shadow", // dot-dot
		"/var/log/./syslog",         // dot
		"/var//log/syslog",          // doubled slash
		"/var/log/",                 // trailing slash
		"/",                         // not a file
		"/var/log/a\nb",             // newline
		"/var/log/a\x00b",           // NUL
		"/" + strings.Repeat("a", MaxPathLen),
	}
	for _, p := range badPaths {
		expectError(t, fmt.Sprintf("path %.30q", p), "logs[0].path", func(c *Config) { c.Logs[0].Path = p })
	}
	// A multi-byte label within the limit is fine: the limit counts
	// characters, not bytes.
	c := valid()
	c.Logs[0].Label = strings.Repeat("é", MaxLabelLen)
	if err := c.Validate(); err != nil {
		t.Errorf("label of %d two-byte characters rejected: %v", MaxLabelLen, err)
	}
}

func TestActionRules(t *testing.T) {
	expectError(t, "bad id", "actions[0].id", func(c *Config) { c.Actions[0].ID = "Restart!" })
	expectError(t, "duplicate id", "actions[1].id", func(c *Config) { c.Actions = append(c.Actions, c.Actions[0]) })
	expectError(t, "no label", "actions[0].label", func(c *Config) { c.Actions[0].Label = "" })
	expectError(t, "unknown kind", "actions[0].kind", func(c *Config) { c.Actions[0].Kind = "shell.exec" })
	expectError(t, "empty kind", "actions[0].kind", func(c *Config) { c.Actions[0].Kind = "" })
	expectError(t, "no unit", "actions[0].unit", func(c *Config) { c.Actions[0].Unit = "" })
	expectError(t, "option-like unit", "actions[0].unit", func(c *Config) { c.Actions[0].Unit = "--force.service" })
	expectError(t, "target not allowed", "actions[0].unit", func(c *Config) { c.Actions[0].Unit = "multi-user.target" })
	expectError(t, "own unit", "actions[0].unit", func(c *Config) { c.Actions[0].Unit = "tailcoatd.service" })
	// A unit that takes the machine down is not an ordinary action: it
	// would be a reboot with no delay and no cancelling.
	for _, unit := range []string{"systemd-reboot.service", "systemd-poweroff.service", "systemd-halt.service", "systemd-kexec.service", "systemd-suspend.service", "Systemd-Reboot.service"} {
		expectError(t, "power unit "+unit, "actions[0].unit", func(c *Config) { c.Actions[0].Unit = unit })
	}
	expectError(t, "helper unit", "actions[0].unit", func(c *Config) { c.Actions[0].Unit = "tailcoat-helper.service" })
	expectError(t, "too many", "actions:", func(c *Config) {
		c.Actions = nil
		for i := 0; i <= MaxActions; i++ {
			c.Actions = append(c.Actions, Action{ID: fmt.Sprintf("a%d", i), Label: "x", Kind: KindRestart, Unit: "x.service"})
		}
	})

	for _, kind := range []string{KindRestart, KindStart, KindStop, KindReload} {
		c := valid()
		c.Actions[0].Kind = kind
		if err := c.Validate(); err != nil {
			t.Errorf("kind %s rejected: %v", kind, err)
		}
	}
	// The same ID may be used once for a log and once for an action.
	c := valid()
	c.Actions[0].ID = c.Logs[0].ID
	if err := c.Validate(); err != nil {
		t.Errorf("log and action sharing an id rejected: %v", err)
	}
}

func commandConfig(mutate func(*Action)) Config {
	c := valid()
	a := Action{ID: "redeploy", Label: "Redeploy the site", Kind: KindCommand,
		Run: []string{"/usr/local/bin/redeploy.sh", "--site", "my blog"}, User: "deploy", TimeoutSeconds: 120}
	if mutate != nil {
		mutate(&a)
	}
	c.Actions = append(c.Actions, a)
	return c
}

func TestCommandActionRules(t *testing.T) {
	if err := commandConfig(nil).Validate(); err != nil {
		t.Fatalf("a valid command action was rejected: %v", err)
	}
	// Things that look dangerous but are fine, because no shell is used:
	// they are just characters in one argument.
	fine := map[string]func(*Action){
		"shell metacharacters in an argument": func(a *Action) { a.Run = []string{"/bin/echo", "a; rm -rf / && (id) | `whoami` > /etc/passwd"} },
		"argument that looks like an option":  func(a *Action) { a.Run = []string{"/usr/bin/tool", "--force", "-rf"} },
		"empty argument":                      func(a *Action) { a.Run = []string{"/usr/bin/tool", ""} },
		"non-ASCII argument":                  func(a *Action) { a.Run = []string{"/usr/bin/tool", "café"} },
		"program only":                        func(a *Action) { a.Run = []string{"/usr/local/bin/backup"} },
		"explicit root":                       func(a *Action) { a.User = "root" },
		"no timeout given":                    func(a *Action) { a.TimeoutSeconds = 0 },
		"longest timeout":                     func(a *Action) { a.TimeoutSeconds = MaxCommandTimeout },
		"system user":                         func(a *Action) { a.User = "_www-data" },
	}
	for name, mutate := range fine {
		if err := commandConfig(mutate).Validate(); err != nil {
			t.Errorf("%s: rejected: %v", name, err)
		}
	}

	bad := map[string]struct {
		mutate func(*Action)
		field  string
	}{
		"no command":            {func(a *Action) { a.Run = nil }, "run"},
		"relative program":      {func(a *Action) { a.Run = []string{"redeploy.sh"} }, "run"},
		"program found by PATH": {func(a *Action) { a.Run = []string{"sh", "-c", "id"} }, "run"},
		"program with dot-dot":  {func(a *Action) { a.Run = []string{"/usr/local/bin/../../../bin/sh"} }, "run"},
		"program is a dir":      {func(a *Action) { a.Run = []string{"/usr/local/bin/"} }, "run"},
		"program is root dir":   {func(a *Action) { a.Run = []string{"/"} }, "run"},
		"empty program":         {func(a *Action) { a.Run = []string{""} }, "run"},
		"newline in argument":   {func(a *Action) { a.Run = []string{"/bin/echo", "a\nb"} }, "run"},
		"NUL in argument":       {func(a *Action) { a.Run = []string{"/bin/echo", "a\x00b"} }, "run"},
		"escape in argument":    {func(a *Action) { a.Run = []string{"/bin/echo", "\x1b[2J"} }, "run"},
		"invalid UTF-8":         {func(a *Action) { a.Run = []string{"/bin/echo", "\xff"} }, "run"},
		// systemd replaces these, shell or no shell.
		"variable in argument":  {func(a *Action) { a.Run = []string{"/bin/echo", "$HOME"} }, "run"},
		"braced variable":       {func(a *Action) { a.Run = []string{"/bin/echo", "x${PATH}y"} }, "run"},
		"dollar in the program": {func(a *Action) { a.Run = []string{"/opt/$app/run"} }, "run"},
		"too many arguments":    {func(a *Action) { a.Run = append([]string{"/bin/echo"}, make([]string, MaxCommandArgs)...) }, "run"},
		"argument too long":     {func(a *Action) { a.Run = []string{"/bin/echo", strings.Repeat("x", MaxCommandArgLen+1)} }, "run"},
		"no user":               {func(a *Action) { a.User = "" }, "user"},
		"user is an option":     {func(a *Action) { a.User = "--uid=0" }, "user"},
		"user with space":       {func(a *Action) { a.User = "deploy root" }, "user"},
		"numeric user":          {func(a *Action) { a.User = "0" }, "user"},
		"uppercase user":        {func(a *Action) { a.User = "Deploy" }, "user"},
		"user with slash":       {func(a *Action) { a.User = "../root" }, "user"},
		"long user":             {func(a *Action) { a.User = strings.Repeat("a", 33) }, "user"},
		"negative timeout":      {func(a *Action) { a.TimeoutSeconds = -1 }, "timeout_seconds"},
		"timeout too long":      {func(a *Action) { a.TimeoutSeconds = MaxCommandTimeout + 1 }, "timeout_seconds"},
		"command with a unit":   {func(a *Action) { a.Unit = "myapp.service" }, "unit"},
	}
	last := len(valid().Actions)
	for name, c := range bad {
		err := commandConfig(c.mutate).Validate()
		want := fmt.Sprintf("actions[%d].%s", last, c.field)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v, want one naming %s", name, err, want)
		}
	}

	// A systemd action may not carry a command.
	for name, mutate := range map[string]func(*Action){
		"run on a systemd action":     func(a *Action) { a.Run = []string{"/bin/sh"} },
		"user on a systemd action":    func(a *Action) { a.User = "root" },
		"timeout on a systemd action": func(a *Action) { a.TimeoutSeconds = 5 },
	} {
		c := valid()
		mutate(&c.Actions[0])
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "actions[0]") {
			t.Errorf("%s: err = %v", name, err)
		}
	}

	if got := (Action{}).CommandTimeout(); got != DefaultCommandTimeout {
		t.Errorf("default timeout = %d", got)
	}
	if got := (Action{TimeoutSeconds: 5}).CommandTimeout(); got != 5 {
		t.Errorf("timeout = %d", got)
	}
}

func TestValidateReportsEveryProblem(t *testing.T) {
	c := valid()
	c.Web.Port = 80
	c.Services.Watch = []string{"bad name.service"}
	c.Logs[0].Path = "relative/path"
	c.Actions[0].Kind = "nope"
	err := c.Validate()
	if err == nil {
		t.Fatal("want error")
	}
	for _, field := range []string{"web.port", "services.watch[0]", "logs[0].path", "actions[0].kind"} {
		if !strings.Contains(err.Error(), field) {
			t.Errorf("error does not mention %s:\n%v", field, err)
		}
	}
}

// A label names a button and can be written from the page. Characters that
// are not seen but change what is must not get into one.
func TestLabelRejectsInvisibleCharacters(t *testing.T) {
	for name, label := range map[string]string{
		"right-to-left override": "Restart ‮elif",
		"isolate":                "Restart ⁦web⁩",
		"zero width space":       "Restart​web",
		"byte order mark":        "\ufeffRestart web",
		"line separator":         "Restart\u2028web",
		"soft hyphen":            "Re­start web",
		"control":                "Restart\x1b[2Jweb",
		"newline":                "Restart\nweb",
	} {
		if err := checkLabel(label); err == nil {
			t.Errorf("%s: %q was accepted", name, label)
		}
	}
	for _, label := range []string{"Restart web", "Redémarrer le site", "再起動", "إعادة التشغيل", "Backup 💾"} {
		if err := checkLabel(label); err != nil {
			t.Errorf("%q: %v", label, err)
		}
	}
}
