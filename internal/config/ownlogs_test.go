package config

import (
	"strings"
	"testing"
)

const testAudit = "/var/log/tailcoat/audit.log"

func ids(logs []Log) string {
	var out []string
	for _, l := range logs {
		out = append(out, l.ID)
	}
	return strings.Join(out, ",")
}

func TestTailcoatLogsOnByDefault(t *testing.T) {
	cfg, err := Parse([]byte("[web]\nport = 7443\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.TailcoatLogs.Enabled {
		t.Fatal("Tailcoat's own logs should be on unless the config turns them off")
	}
	// With nothing that needs the helper, only the agent's journal is
	// listed: the helper's journal and audit log would be empty.
	if got := ids(cfg.LogSources(testAudit)); got != "tailcoat-agent" {
		t.Errorf("sources = %q, want only the agent", got)
	}
}

func TestTailcoatLogsWithHelper(t *testing.T) {
	cfg := valid() // has an action, so the helper is in use
	cfg.TailcoatLogs.Enabled = true
	got := cfg.LogSources(testAudit)
	if want := "apache-access,myapp,tailcoat-agent,tailcoat-helper,tailcoat-audit"; ids(got) != want {
		t.Fatalf("sources = %q, want %q: the owner's logs first, then Tailcoat's", ids(got), want)
	}
	byID := map[string]Log{}
	for _, l := range got {
		byID[l.ID] = l
	}
	if byID["tailcoat-agent"].JournalUnit != "tailcoatd.service" || byID["tailcoat-helper"].JournalUnit != "tailcoat-helper.service" {
		t.Errorf("journal units are wrong: %+v", got)
	}
	if byID["tailcoat-audit"].Path != testAudit {
		t.Errorf("audit log path = %q", byID["tailcoat-audit"].Path)
	}
	for _, l := range got {
		if checkLabel(l.Label) != nil || checkID(l.ID) != nil {
			t.Errorf("built-in source %+v would not pass validation", l)
		}
	}
	// LogSources must not change the config it was called on.
	if len(cfg.Logs) != 2 {
		t.Errorf("cfg.Logs was changed: %+v", cfg.Logs)
	}
}

func TestTailcoatLogsCanBeTurnedOff(t *testing.T) {
	cfg, err := Parse([]byte("[tailcoat_logs]\nenabled = false\n\n[[logs]]\nid = \"app\"\nlabel = \"App\"\njournal_unit = \"app.service\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(cfg.LogSources(testAudit)); got != "app" {
		t.Errorf("sources = %q, want only the owner's", got)
	}
}

func TestUsesHelper(t *testing.T) {
	cases := map[string]struct {
		mutate func(*Config)
		want   bool
	}{
		"nothing":       {func(c *Config) {}, false},
		"file log":      {func(c *Config) { c.Logs = []Log{{ID: "a", Label: "A", Path: "/var/log/a"}} }, false},
		"action":        {func(c *Config) { c.Actions = []Action{{ID: "r", Label: "R", Kind: KindReboot}} }, true},
		"containers":    {func(c *Config) { c.Containers.Enabled = true }, true},
		"container log": {func(c *Config) { c.Logs = []Log{{ID: "c", Label: "C", Container: "web"}} }, true},
		"cron":          {func(c *Config) { c.Cron.Enabled = true }, true},
		"security":      {func(c *Config) { c.Security.Enabled = true }, true},
		"hardware":      {func(c *Config) { c.Hardware.Enabled = true }, true},
	}
	for name, tc := range cases {
		c := Default()
		tc.mutate(&c)
		if got := c.UsesHelper(); got != tc.want {
			t.Errorf("%s: UsesHelper = %v, want %v", name, got, tc.want)
		}
	}
}

func TestOwnLogIDsAreReserved(t *testing.T) {
	for _, id := range []string{"tailcoat-agent", "tailcoat-audit", "tailcoat-anything"} {
		expectError(t, "log id "+id, "logs[0].id", func(c *Config) { c.Logs[0].ID = id })
	}
	// Only the prefix with its hyphen is kept.
	for _, id := range []string{"tailcoat", "tailcoatd", "my-tailcoat-log"} {
		c := valid()
		c.Logs[0].ID = id
		if err := c.Validate(); err != nil {
			t.Errorf("log id %q: %v", id, err)
		}
	}
}
