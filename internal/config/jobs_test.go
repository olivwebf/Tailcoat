package config

import (
	"strings"
	"testing"
)

func jobConfig(j Job, alerts ...Alert) Config {
	c := Default()
	c.Jobs = []Job{j}
	c.Alerts = alerts
	return c
}

func TestJobRules(t *testing.T) {
	good := Job{ID: "backup", Label: "Nightly backup", Users: []string{"deploy", "_backup"}, ExpectEverySeconds: 86400, KeepOutput: true}
	if err := jobConfig(good).Validate(); err != nil {
		t.Fatalf("rejected: %v", err)
	}
	if err := jobConfig(Job{ID: "b", Label: "B"}).Validate(); err != nil {
		t.Errorf("a job with only an id and a label: %v", err)
	}
	bad := map[string]struct {
		mutate func(*Job)
		field  string
	}{
		"no id":              {func(j *Job) { j.ID = "" }, "id"},
		"id with slash":      {func(j *Job) { j.ID = "../x" }, "id"},
		"no label":           {func(j *Job) { j.Label = "" }, "label"},
		"label with escape":  {func(j *Job) { j.Label = "x\x1b[2J" }, "label"},
		"user is a number":   {func(j *Job) { j.Users = []string{"0"} }, "users"},
		"user is an option":  {func(j *Job) { j.Users = []string{"-rf"} }, "users"},
		"user with space":    {func(j *Job) { j.Users = []string{"a b"} }, "users"},
		"user empty":         {func(j *Job) { j.Users = []string{""} }, "users"},
		"user huge":          {func(j *Job) { j.Users = []string{strings.Repeat("a", 5000)} }, "users"},
		"too many users":     {func(j *Job) { j.Users = make([]string, MaxJobUsers+1) }, "users"},
		"negative interval":  {func(j *Job) { j.ExpectEverySeconds = -1 }, "expect_every_seconds"},
		"interval too short": {func(j *Job) { j.ExpectEverySeconds = 5 }, "expect_every_seconds"},
		"interval too long":  {func(j *Job) { j.ExpectEverySeconds = MaxJobInterval + 1 }, "expect_every_seconds"},
	}
	for name, c := range bad {
		j := good
		j.Users = append([]string{}, good.Users...)
		c.mutate(&j)
		err := jobConfig(j).Validate()
		if err == nil || !strings.Contains(err.Error(), "jobs[0]."+c.field) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && len(err.Error()) > 600 {
			t.Errorf("%s: the error repeats a huge value (%d bytes)", name, len(err.Error()))
		}
	}
	c := Default()
	c.Jobs = []Job{good, good}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate id: %v", err)
	}
	if _, err := Parse([]byte("[[jobs]]\nid = \"b\"\nlabel = \"B\"\ncommand = \"/bin/sh\"\n")); err == nil {
		t.Error("a job with a command was accepted: the config never says what a job runs")
	}
	if cfg, err := Parse([]byte("[timers]\nenabled = true\n")); err != nil || !cfg.Timers.Enabled {
		t.Errorf("[timers]: %+v %v", cfg.Timers, err)
	}
	if Default().Timers.Enabled {
		t.Error("timers are shown by default")
	}
	if cfg, err := Parse([]byte("[cron]\nenabled = true\n")); err != nil || !cfg.Cron.Enabled {
		t.Errorf("[cron]: %+v %v", cfg.Cron, err)
	}
	if Default().Cron.Enabled {
		t.Error("cron entries are shown by default")
	}
	for _, bad := range []string{"[cron]\nenabled = \"yes\"\n", "[cron]\npath = \"/etc/shadow\"\n", "[cron]\nroot = \"/\"\n", "[timers]\nunits = [\"x.timer\"]\n"} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestJobAndContainerAlertRules(t *testing.T) {
	job := Job{ID: "backup", Label: "Backup", ExpectEverySeconds: 86400}
	plain := Job{ID: "sync", Label: "Sync"}
	base := func(alerts ...Alert) Config {
		c := Default()
		c.Jobs = []Job{job, plain}
		c.Containers.Enabled = true
		c.Alerts = alerts
		return c
	}
	good := []Alert{
		{ID: "a", Label: "Backup failed", Kind: AlertJobFailed, Job: "backup"},
		{ID: "b", Label: "Backup missed", Kind: AlertJobMissed, Job: "backup"},
		{ID: "c", Label: "Sync failed", Kind: AlertJobFailed, Job: "sync", ForSeconds: 60},
		{ID: "d", Label: "Blog down", Kind: AlertContainer, Container: "blog-web-1", ForSeconds: 60},
	}
	if err := base(good...).Validate(); err != nil {
		t.Fatalf("rejected: %v", err)
	}
	bad := map[string]struct {
		a     Alert
		field string
	}{
		"unknown job":            {Alert{ID: "x", Label: "X", Kind: AlertJobFailed, Job: "nope"}, "job"},
		"no job":                 {Alert{ID: "x", Label: "X", Kind: AlertJobFailed}, "job"},
		"missed without a cycle": {Alert{ID: "x", Label: "X", Kind: AlertJobMissed, Job: "sync"}, "job"},
		"job with a threshold":   {Alert{ID: "x", Label: "X", Kind: AlertJobFailed, Job: "backup", Above: f(1)}, "above"},
		"job on a disk rule":     {Alert{ID: "x", Label: "X", Kind: AlertDisk, Above: f(90), Job: "backup"}, "job"},
		"no container":           {Alert{ID: "x", Label: "X", Kind: AlertContainer}, "container"},
		"container is a path":    {Alert{ID: "x", Label: "X", Kind: AlertContainer, Container: "a/../b"}, "container"},
		"container threshold":    {Alert{ID: "x", Label: "X", Kind: AlertContainer, Container: "blog", Above: f(1)}, "above"},
		"container on cpu rule":  {Alert{ID: "x", Label: "X", Kind: AlertCPU, Above: f(90), Container: "blog"}, "container"},
		"mount on a job rule":    {Alert{ID: "x", Label: "X", Kind: AlertJobFailed, Job: "backup", Mount: "/"}, "mount"},
		"unit on a container":    {Alert{ID: "x", Label: "X", Kind: AlertContainer, Container: "blog", Unit: "web.service"}, "unit"},
	}
	for name, c := range bad {
		err := base(c.a).Validate()
		if err == nil || !strings.Contains(err.Error(), "alerts[0]."+c.field) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A container alert needs the container list to be enabled, since
	// that is what the helper checks before it will answer.
	off := base(good[3])
	off.Containers.Enabled = false
	if err := off.Validate(); err == nil || !strings.Contains(err.Error(), "enabled") {
		t.Errorf("container alert with containers off: %v", err)
	}
}
