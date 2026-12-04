package config

import (
	"math"
	"strings"
	"testing"
)

func checkConfig(checks ...Check) Config {
	c := Default()
	c.Checks = checks
	return c
}

func TestValidChecks(t *testing.T) {
	c := checkConfig(
		Check{ID: "blog", Label: "Blog answers", Kind: CheckHTTP, URL: "http://127.0.0.1:8080/health?deep=1"},
		Check{ID: "lan", Label: "NAS", Kind: CheckHTTP, URL: "http://192.168.1.20/", ExpectStatus: 401, IntervalSeconds: 15, TimeoutSeconds: 30},
		Check{ID: "v6", Label: "v6", Kind: CheckHTTP, URL: "http://[::1]:3000/"},
		Check{ID: "db", Label: "Postgres", Kind: CheckTCP, Address: "127.0.0.1:5432", IntervalSeconds: 3600},
		Check{ID: "cert", Label: "Site certificate", Kind: CheckTLS, Address: "example.com:443", WarnDays: 30},
		Check{ID: "cert-ip", Label: "By address", Kind: CheckTLS, Address: "203.0.113.5:8443"},
		Check{ID: "cert-v6", Label: "By v6", Kind: CheckTLS, Address: "[2001:db8::1]:443"},
	)
	c.Alerts = []Alert{{ID: "blog-down", Label: "Blog down", Kind: AlertCheck, Check: "blog", ForSeconds: 120}}
	if err := c.Validate(); err != nil {
		t.Fatalf("rejected:\n%v", err)
	}
	ch := Check{}
	if ch.Interval() != DefaultCheckInterval || ch.Timeout() != DefaultCheckTimeout || ch.Warn() != DefaultWarnDays {
		t.Errorf("defaults = %d %d %d", ch.Interval(), ch.Timeout(), ch.Warn())
	}
}

func TestCheckRules(t *testing.T) {
	http := Check{ID: "c", Label: "C", Kind: CheckHTTP, URL: "http://127.0.0.1:8080/"}
	tcp := Check{ID: "c", Label: "C", Kind: CheckTCP, Address: "127.0.0.1:5432"}
	tls := Check{ID: "c", Label: "C", Kind: CheckTLS, Address: "example.com:443"}
	bad := map[string]struct {
		c     Check
		field string
	}{
		"unknown kind":            {Check{ID: "c", Label: "C", Kind: "ping", Address: "127.0.0.1:1"}, "kind"},
		"exec kind":               {Check{ID: "c", Label: "C", Kind: "command", Address: "/bin/sh"}, "kind"},
		"no id":                   {with(http, func(c *Check) { c.ID = "" }), "id"},
		"label escape":            {with(http, func(c *Check) { c.Label = "x\x1b[2J" }), "label"},
		"interval too short":      {with(http, func(c *Check) { c.IntervalSeconds = 1 }), "interval_seconds"},
		"interval too long":       {with(http, func(c *Check) { c.IntervalSeconds = 99999 }), "interval_seconds"},
		"negative timeout":        {with(http, func(c *Check) { c.TimeoutSeconds = -1 }), "timeout_seconds"},
		"timeout too long":        {with(http, func(c *Check) { c.TimeoutSeconds = 600 }), "timeout_seconds"},
		"http to a public IP":     {with(http, func(c *Check) { c.URL = "http://8.8.8.8/" }), "url"},
		"http to a host name":     {with(http, func(c *Check) { c.URL = "http://example.com/" }), "url"},
		"http to localhost name":  {with(http, func(c *Check) { c.URL = "http://localhost:8080/" }), "url"},
		"http to all interfaces":  {with(http, func(c *Check) { c.URL = "http://0.0.0.0:80/" }), "url"},
		"cloud metadata address":  {with(http, func(c *Check) { c.URL = "http://169.254.169.254/latest/meta-data/" }), "url"},
		"https":                   {with(http, func(c *Check) { c.URL = "https://127.0.0.1/" }), "url"},
		"file scheme":             {with(http, func(c *Check) { c.URL = "file:///etc/passwd" }), "url"},
		"gopher":                  {with(http, func(c *Check) { c.URL = "gopher://127.0.0.1/" }), "url"},
		"credentials in url":      {with(http, func(c *Check) { c.URL = "http://user:pw@127.0.0.1/" }), "url"},
		"fragment":                {with(http, func(c *Check) { c.URL = "http://127.0.0.1/#x" }), "url"},
		"newline in url":          {with(http, func(c *Check) { c.URL = "http://127.0.0.1/\r\nHost: evil" }), "url"},
		"no url":                  {with(http, func(c *Check) { c.URL = "" }), "url"},
		"port zero":               {with(http, func(c *Check) { c.URL = "http://127.0.0.1:0/" }), "url"},
		"status too low":          {with(http, func(c *Check) { c.ExpectStatus = 99 }), "expect_status"},
		"status too high":         {with(http, func(c *Check) { c.ExpectStatus = 600 }), "expect_status"},
		"http with an address":    {with(http, func(c *Check) { c.Address = "127.0.0.1:1" }), "checks[0]"},
		"tcp to a public IP":      {with(tcp, func(c *Check) { c.Address = "1.1.1.1:53" }), "address"},
		"tcp to a host name":      {with(tcp, func(c *Check) { c.Address = "db.internal:5432" }), "address"},
		"tcp with no port":        {with(tcp, func(c *Check) { c.Address = "127.0.0.1" }), "address"},
		"tcp port zero":           {with(tcp, func(c *Check) { c.Address = "127.0.0.1:0" }), "address"},
		"tcp mapped public":       {with(tcp, func(c *Check) { c.Address = "[::ffff:8.8.8.8]:53" }), "address"},
		"tcp with a url":          {with(tcp, func(c *Check) { c.URL = "http://127.0.0.1/" }), "checks[0]"},
		"tls with no port":        {with(tls, func(c *Check) { c.Address = "example.com" }), "address"},
		"tls port not a number":   {with(tls, func(c *Check) { c.Address = "example.com:https" }), "address"},
		"tls port with a plus":    {with(tls, func(c *Check) { c.Address = "example.com:+443" }), "address"},
		"tls host with a slash":   {with(tls, func(c *Check) { c.Address = "example.com/x:443" }), "address"},
		"tls host with a space":   {with(tls, func(c *Check) { c.Address = "exa mple.com:443" }), "address"},
		"tls host an option":      {with(tls, func(c *Check) { c.Address = "-oProxyCommand=x:443" }), "address"},
		"tls host too long":       {with(tls, func(c *Check) { c.Address = strings.Repeat("a.", 200) + "com:443" }), "address"},
		"tls host with newline":   {with(tls, func(c *Check) { c.Address = "example.com\n:443" }), "address"},
		"tls negative warn days":  {with(tls, func(c *Check) { c.WarnDays = -1 }), "warn_days"},
		"tls warn days too large": {with(tls, func(c *Check) { c.WarnDays = 9999 }), "warn_days"},
		"tls with a status":       {with(tls, func(c *Check) { c.ExpectStatus = 200 }), "checks[0]"},
	}
	for name, c := range bad {
		err := checkConfig(c.c).Validate()
		if err == nil || !strings.Contains(err.Error(), c.field) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := checkConfig(http, http).Validate(); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate id: %v", err)
	}
	many := make([]Check, MaxChecks+1)
	for i := range many {
		many[i] = with(tcp, func(c *Check) { c.ID = "c" + strings.Repeat("x", i) })
	}
	if err := checkConfig(many...).Validate(); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("too many checks: %v", err)
	}
	// An alert must name a check that exists, and only a check alert may
	// name one.
	c := checkConfig(http)
	c.Alerts = []Alert{{ID: "a", Label: "A", Kind: AlertCheck, Check: "nope"}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "alerts[0].check") {
		t.Errorf("alert for a missing check: %v", err)
	}
	c.Alerts = []Alert{{ID: "a", Label: "A", Kind: AlertCPU, Above: f(90), Check: "c"}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "alerts[0].check") {
		t.Errorf("check on a cpu alert: %v", err)
	}
}

func with(c Check, mutate func(*Check)) Check {
	mutate(&c)
	return c
}

func TestUpdatesSection(t *testing.T) {
	if Default().Updates.Enabled {
		t.Error("updates are shown by default")
	}
	cfg, err := Parse([]byte("[updates]\nenabled = true\n\n[[alerts]]\nid = \"sec\"\nlabel = \"Security updates\"\nkind = \"updates.security_pending\"\nfor_seconds = 86400\n\n[[alerts]]\nid = \"reboot\"\nlabel = \"Reboot\"\nkind = \"updates.reboot_required\"\n"))
	if err != nil || !cfg.Updates.Enabled || len(cfg.Alerts) != 2 {
		t.Fatalf("parsed %+v, %v", cfg.Updates, err)
	}
	// The alerts need the feature on, and take nothing else.
	c := Default()
	c.Alerts = []Alert{{ID: "sec", Label: "S", Kind: AlertSecurityUpdates}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "[updates]") {
		t.Errorf("alert with updates off: %v", err)
	}
	c.Updates.Enabled = true
	for name, a := range map[string]Alert{
		"a threshold": {ID: "sec", Label: "S", Kind: AlertSecurityUpdates, Above: f(1)},
		"a unit":      {ID: "sec", Label: "S", Kind: AlertReboot, Unit: "web.service"},
		"a mount":     {ID: "sec", Label: "S", Kind: AlertReboot, Mount: "/"},
	} {
		c.Alerts = []Alert{a}
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, bad := range []string{"[updates]\nenabled = 1\n", "[updates]\ncommand = \"apt-get upgrade\"\n", "[updates]\ninstall = true\n"} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSecuritySection(t *testing.T) {
	if Default().Security.Enabled {
		t.Error("the security overview is shown by default")
	}
	cfg, err := Parse([]byte("[security]\nenabled = true\n"))
	if err != nil || !cfg.Security.Enabled {
		t.Fatalf("parsed %+v, %v", cfg.Security, err)
	}
	if cfg, err := Parse([]byte("[security]\n")); err != nil || cfg.Security.Enabled {
		t.Errorf("an empty section: %+v, %v", cfg.Security, err)
	}
	// The section turns the overview on or off and nothing else: no file
	// to read, no command to ask, no way to choose what is shown.
	for _, bad := range []string{
		"[security]\nenabled = 1\n",
		"[security]\nenabled = \"yes\"\n",
		"[security]\nbtmp = \"/etc/shadow\"\n",
		"[security]\npath = \"/var/log/auth.log\"\n",
		"[security]\ncommand = \"last -f /etc/shadow\"\n",
		"[security]\nshow_all_users = true\n",
		"[[security]]\nenabled = true\n",
		"security = true\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestHardwareSection(t *testing.T) {
	if Default().Hardware.Enabled {
		t.Error("the hardware view is shown by default")
	}
	cfg, err := Parse([]byte("[hardware]\nenabled = true\n\n[[alerts]]\nid = \"disk\"\nlabel = \"A disk is failing\"\nkind = \"disk.failing\"\n\n[[alerts]]\nid = \"hot\"\nlabel = \"Hot\"\nkind = \"temperature.celsius\"\nabove = 85\n"))
	if err != nil || !cfg.Hardware.Enabled || len(cfg.Alerts) != 2 {
		t.Fatalf("parsed %+v, %v", cfg.Hardware, err)
	}
	// The section turns the view on or off and nothing else: no disk to
	// name, no program to run, no option to pass.
	for _, bad := range []string{
		"[hardware]\nenabled = 1\n",
		"[hardware]\ndisks = [\"/dev/sda\"]\n",
		"[hardware]\nsmartctl = \"/tmp/smartctl\"\n",
		"[hardware]\nsmartctl_args = \"--test=long\"\n",
		"[hardware]\nself_test = true\n",
		"[[hardware]]\nenabled = true\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}

	// The alerts need the view on.
	c := Default()
	c.Alerts = []Alert{{ID: "disk", Label: "D", Kind: AlertDiskFailing}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "[hardware]") {
		t.Errorf("disk alert with hardware off: %v", err)
	}
	c.Alerts = []Alert{{ID: "raid", Label: "R", Kind: AlertStorage}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "[hardware]") {
		t.Errorf("storage alert with hardware off: %v", err)
	}
	c.Hardware.Enabled = true
	if err := c.Validate(); err != nil {
		t.Errorf("storage alert: %v", err)
	}
	c.Hardware.Enabled = false
	c.Alerts = []Alert{{ID: "hot", Label: "H", Kind: AlertTemperature, Above: f(85)}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "[hardware]") {
		t.Errorf("temperature alert with hardware off: %v", err)
	}
	c.Hardware.Enabled = true
	if err := c.Validate(); err != nil {
		t.Errorf("temperature alert: %v", err)
	}
	// A temperature is not a percentage: 100 and above are thresholds.
	for _, ok := range []float64{1, 60, 99.5, 100, 105, 150} {
		c.Alerts = []Alert{{ID: "hot", Label: "H", Kind: AlertTemperature, Above: f(ok)}}
		if err := c.Validate(); err != nil {
			t.Errorf("above = %v: %v", ok, err)
		}
	}
	for name, a := range map[string]Alert{
		"no threshold":             {ID: "hot", Label: "H", Kind: AlertTemperature},
		"zero":                     {ID: "hot", Label: "H", Kind: AlertTemperature, Above: f(0)},
		"negative":                 {ID: "hot", Label: "H", Kind: AlertTemperature, Above: f(-5)},
		"hotter than the sun":      {ID: "hot", Label: "H", Kind: AlertTemperature, Above: f(151)},
		"not a number":             {ID: "hot", Label: "H", Kind: AlertTemperature, Above: f(math.NaN())},
		"infinite":                 {ID: "hot", Label: "H", Kind: AlertTemperature, Above: f(math.Inf(1))},
		"a mount":                  {ID: "hot", Label: "H", Kind: AlertTemperature, Above: f(85), Mount: "/"},
		"disk with a threshold":    {ID: "disk", Label: "D", Kind: AlertDiskFailing, Above: f(1)},
		"disk with a unit":         {ID: "disk", Label: "D", Kind: AlertDiskFailing, Unit: "web.service"},
		"disk with a mount":        {ID: "disk", Label: "D", Kind: AlertDiskFailing, Mount: "/"},
		"disk with a container":    {ID: "disk", Label: "D", Kind: AlertDiskFailing, Container: "web"},
		"storage with a threshold": {ID: "raid", Label: "R", Kind: AlertStorage, Above: f(1)},
		"storage with a mount":     {ID: "raid", Label: "R", Kind: AlertStorage, Mount: "/"},
		"storage with a unit":      {ID: "raid", Label: "R", Kind: AlertStorage, Unit: "md0.service"},
		"storage with a job":       {ID: "raid", Label: "R", Kind: AlertStorage, Job: "scrub"},
	} {
		c.Alerts = []Alert{a}
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestProcessesSection(t *testing.T) {
	if Default().Processes.Enabled {
		t.Error("processes are shown by default")
	}
	cfg, err := Parse([]byte("[processes]\nenabled = true\n"))
	if err != nil || !cfg.Processes.Enabled {
		t.Fatalf("parsed %+v, %v", cfg.Processes, err)
	}
	// The section turns the view on or off and nothing else. In
	// particular there is no setting that shows arguments, and none
	// that lets a process be ended.
	for _, bad := range []string{
		"[processes]\nenabled = \"true\"\n",
		"[processes]\nshow_arguments = true\n",
		"[processes]\ncmdline = true\n",
		"[processes]\nallow_kill = true\n",
		"[processes]\nlimit = 500\n",
		"[[processes]]\nenabled = true\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestPowerActions(t *testing.T) {
	cfg, err := Parse([]byte("[[actions]]\nid = \"reboot\"\nlabel = \"Reboot\"\nkind = \"power.reboot\"\n\n[[actions]]\nid = \"off\"\nlabel = \"Shut down\"\nkind = \"power.shutdown\"\ndelay_seconds = 120\n"))
	if err != nil || len(cfg.Actions) != 2 {
		t.Fatalf("parsed %+v, %v", cfg.Actions, err)
	}
	if cfg.Actions[0].PowerDelay() != DefaultPowerDelay || cfg.Actions[1].PowerDelay() != 120 {
		t.Errorf("delays = %d, %d", cfg.Actions[0].PowerDelay(), cfg.Actions[1].PowerDelay())
	}
	if len(Default().Actions) != 0 {
		t.Error("a fresh install can reboot from the phone")
	}
	reboot := Action{ID: "reboot", Label: "Reboot", Kind: KindReboot}
	for _, ok := range []int{0, MinPowerDelay, 60, MaxPowerDelay} {
		c := Default()
		a := reboot
		a.DelaySeconds = ok
		c.Actions = []Action{a}
		if err := c.Validate(); err != nil {
			t.Errorf("delay %d: %v", ok, err)
		}
	}
	for name, a := range map[string]Action{
		// There is no way to ask for it to happen at once.
		"one second":           {ID: "r", Label: "R", Kind: KindReboot, DelaySeconds: 1},
		"just too soon":        {ID: "r", Label: "R", Kind: KindReboot, DelaySeconds: MinPowerDelay - 1},
		"negative":             {ID: "r", Label: "R", Kind: KindReboot, DelaySeconds: -60},
		"too long":             {ID: "r", Label: "R", Kind: KindShutdown, DelaySeconds: MaxPowerDelay + 1},
		"a unit":               {ID: "r", Label: "R", Kind: KindReboot, Unit: "web.service"},
		"a container":          {ID: "r", Label: "R", Kind: KindReboot, Container: "web"},
		"a command":            {ID: "r", Label: "R", Kind: KindReboot, Run: []string{"/sbin/reboot", "-f"}},
		"a user":               {ID: "r", Label: "R", Kind: KindShutdown, User: "root"},
		"a timeout":            {ID: "r", Label: "R", Kind: KindShutdown, TimeoutSeconds: 5},
		"a delay on a restart": {ID: "r", Label: "R", Kind: KindRestart, Unit: "web.service", DelaySeconds: 60},
		"a delay on a command": {ID: "r", Label: "R", Kind: KindCommand, Run: []string{"/bin/true"}, User: "root", DelaySeconds: 60},
	} {
		c := Default()
		c.Actions = []Action{a}
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// One of each at most.
	c := Default()
	c.Actions = []Action{reboot, {ID: "reboot-again", Label: "Reboot", Kind: KindReboot}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "already") {
		t.Errorf("two reboot actions: %v", err)
	}
	for _, bad := range []string{
		"[[actions]]\nid = \"r\"\nlabel = \"R\"\nkind = \"power.reboot\"\ndelay_seconds = \"0\"\n",
		"[[actions]]\nid = \"r\"\nlabel = \"R\"\nkind = \"power.reboot\"\nforce = true\n",
		"[[actions]]\nid = \"r\"\nlabel = \"R\"\nkind = \"power.reboot\"\nconfirm = false\n",
		"[[actions]]\nid = \"r\"\nlabel = \"R\"\nkind = \"power.halt\"\n",
		"[[actions]]\nid = \"r\"\nlabel = \"R\"\nkind = \"power.kexec\"\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
