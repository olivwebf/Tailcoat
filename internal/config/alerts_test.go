package config

import (
	"math"
	"strings"
	"testing"
)

func f(v float64) *float64 { return &v }

func alertConfig(alerts []Alert) Config {
	c := Default()
	c.Services.Watch = []string{"web.service"}
	c.Alerts = alerts
	return c
}

func TestValidAlerts(t *testing.T) {
	c := alertConfig([]Alert{
		{ID: "disk-any", Label: "A disk is nearly full", Kind: AlertDisk, Above: f(90)},
		{ID: "disk-root", Label: "Root is nearly full", Kind: AlertDisk, Above: f(95.5), Mount: "/"},
		{ID: "disk-home", Label: "Home", Kind: AlertDisk, Above: f(80), Mount: "/home/some dir"},
		{ID: "mem", Label: "Memory", Kind: AlertMemory, Above: f(90), ForSeconds: 300},
		{ID: "swap", Label: "Swap", Kind: AlertSwap, Above: f(50)},
		{ID: "cpu", Label: "CPU", Kind: AlertCPU, Above: f(99.9), ForSeconds: MaxAlertForSeconds},
		{ID: "load", Label: "Load", Kind: AlertLoad, Above: f(2), ForSeconds: 600},
		{ID: "load-high", Label: "Load", Kind: AlertLoad, Above: f(100)},
		{ID: "web", Label: "Web is down", Kind: AlertService, Unit: "web.service", ForSeconds: 60},
	})
	if err := c.Validate(); err != nil {
		t.Fatalf("rejected:\n%v", err)
	}
}

func TestAlertRules(t *testing.T) {
	good := Alert{ID: "disk", Label: "Disk", Kind: AlertDisk, Above: f(90), Mount: "/"}
	bad := map[string]struct {
		mutate func(*Alert)
		field  string
	}{
		"no id":                   {func(a *Alert) { a.ID = "" }, "id"},
		"id with a slash":         {func(a *Alert) { a.ID = "../x" }, "id"},
		"no label":                {func(a *Alert) { a.Label = " " }, "label"},
		"label with escape":       {func(a *Alert) { a.Label = "Disk\x1b[2J" }, "label"},
		"label with newline":      {func(a *Alert) { a.Label = "Disk\nTitle: forged" }, "label"},
		"unknown kind":            {func(a *Alert) { a.Kind = "disk.exploded" }, "kind"},
		"no threshold":            {func(a *Alert) { a.Above = nil }, "above"},
		"threshold zero":          {func(a *Alert) { a.Above = f(0) }, "above"},
		"threshold negative":      {func(a *Alert) { a.Above = f(-5) }, "above"},
		"threshold at 100":        {func(a *Alert) { a.Above = f(100) }, "above"},
		"threshold huge":          {func(a *Alert) { a.Above = f(1e300) }, "above"},
		"threshold NaN":           {func(a *Alert) { a.Above = f(math.NaN()) }, "above"},
		"threshold infinite":      {func(a *Alert) { a.Above = f(math.Inf(1)) }, "above"},
		"negative duration":       {func(a *Alert) { a.ForSeconds = -1 }, "for_seconds"},
		"duration too long":       {func(a *Alert) { a.ForSeconds = MaxAlertForSeconds + 1 }, "for_seconds"},
		"relative mount":          {func(a *Alert) { a.Mount = "home" }, "mount"},
		"mount with dot-dot":      {func(a *Alert) { a.Mount = "/mnt/../etc" }, "mount"},
		"mount with trailing":     {func(a *Alert) { a.Mount = "/home/" }, "mount"},
		"mount with escape":       {func(a *Alert) { a.Mount = "/mnt/\x1b[2J" }, "mount"},
		"mount invalid UTF-8":     {func(a *Alert) { a.Mount = "/mnt/\xff" }, "mount"},
		"mount too long":          {func(a *Alert) { a.Mount = "/" + strings.Repeat("a", MaxPathLen) }, "mount"},
		"unit on a disk alert":    {func(a *Alert) { a.Unit = "web.service" }, "unit"},
		"mount on a memory alert": {func(a *Alert) { a.Kind = AlertMemory }, "mount"},
		"load threshold too high": {func(a *Alert) { a.Kind, a.Mount, a.Above = AlertLoad, "", f(100.5) }, "above"},
		"service with threshold":  {func(a *Alert) { a.Kind, a.Mount, a.Unit = AlertService, "", "web.service" }, "above"},
		"service with no unit":    {func(a *Alert) { a.Kind, a.Mount, a.Above = AlertService, "", nil }, "unit"},
		"service not watched":     {func(a *Alert) { a.Kind, a.Mount, a.Above, a.Unit = AlertService, "", nil, "db.service" }, "unit"},
		"service unit an option":  {func(a *Alert) { a.Kind, a.Mount, a.Above, a.Unit = AlertService, "", nil, "--now.service" }, "unit"},
	}
	for name, c := range bad {
		a := good
		c.mutate(&a)
		err := alertConfig([]Alert{a}).Validate()
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), "alerts[0]."+c.field) {
			t.Errorf("%s: error does not name %s: %v", name, c.field, err)
		}
	}

	dup := alertConfig([]Alert{good, good})
	if err := dup.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate id: %v", err)
	}
	many := make([]Alert, MaxAlerts+1)
	for i := range many {
		many[i] = good
		many[i].ID = "a" + strings.Repeat("x", i)
	}
	if err := alertConfig(many[:MaxAlerts+1]).Validate(); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("too many alerts: %v", err)
	}
}

func TestParseAlertsFromTOML(t *testing.T) {
	cfg, err := Parse([]byte(`
[services]
watch = ["web.service"]

[[alerts]]
id = "disk"
label = "Disk nearly full"
kind = "disk.used_percent"
above = 90

[[alerts]]
id = "web"
label = "Web is down"
kind = "service.not_active"
unit = "web.service"
for_seconds = 60
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Alerts) != 2 || *cfg.Alerts[0].Above != 90 || cfg.Alerts[1].Above != nil || cfg.Alerts[1].ForSeconds != 60 {
		t.Errorf("parsed %+v", cfg.Alerts)
	}
	// TOML has its own spellings of not-a-number and infinity.
	for _, v := range []string{"nan", "inf", "-inf", "+inf"} {
		_, err := Parse([]byte("[[alerts]]\nid = \"a\"\nlabel = \"A\"\nkind = \"cpu.usage_percent\"\nabove = " + v + "\n"))
		if err == nil || !strings.Contains(err.Error(), "above") {
			t.Errorf("above = %s: %v", v, err)
		}
	}
	// A whole number is accepted where a decimal is expected, and a string
	// is not.
	if _, err := Parse([]byte("[[alerts]]\nid = \"a\"\nlabel = \"A\"\nkind = \"cpu.usage_percent\"\nabove = \"90\"\n")); err == nil {
		t.Error("a string threshold was accepted")
	}
	if _, err := Parse([]byte("[[alerts]]\nid = \"a\"\nlabel = \"A\"\nkind = \"cpu.usage_percent\"\nabove = 90\nbelow = 5\n")); err == nil {
		t.Error("an unknown alert setting was accepted")
	}
	// Alerts are shown on the page and sent nowhere. A config that still
	// names a destination is refused, not silently ignored.
	if _, err := Parse([]byte("[[notify]]\nid = \"hook\"\nkind = \"json\"\nurl = \"https://example.com/hook\"\n")); err == nil || !strings.Contains(err.Error(), "notify") {
		t.Errorf("a [[notify]] entry: %v", err)
	}
}
