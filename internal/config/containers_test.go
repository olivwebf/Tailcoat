package config

import (
	"strings"
	"testing"
)

func containerAction(mutate func(*Action)) Config {
	c := Default()
	a := Action{ID: "restart-blog", Label: "Restart the blog", Kind: KindContainerRestart, Container: "blog_web-1"}
	if mutate != nil {
		mutate(&a)
	}
	c.Actions = []Action{a}
	return c
}

func TestContainerActionRules(t *testing.T) {
	fine := map[string]func(*Action){
		"restart":            nil,
		"start":              func(a *Action) { a.Kind = KindContainerStart },
		"stop":               func(a *Action) { a.Kind = KindContainerStop },
		"dots":               func(a *Action) { a.Container = "my.app.v2" },
		"looks like an ID":   func(a *Action) { a.Container = "cafe1234" },
		"single character":   func(a *Action) { a.Container = "a" },
		"longest name":       func(a *Action) { a.Container = strings.Repeat("a", 128) },
		"starts with digits": func(a *Action) { a.Container = "9lives" },
	}
	for name, mutate := range fine {
		if err := containerAction(mutate).Validate(); err != nil {
			t.Errorf("%s: rejected: %v", name, err)
		}
	}
	bad := map[string]struct {
		mutate func(*Action)
		field  string
	}{
		"no container":         {func(a *Action) { a.Container = "" }, "container"},
		"leading slash":        {func(a *Action) { a.Container = "/blog" }, "container"},
		"path":                 {func(a *Action) { a.Container = "blog/../../etc" }, "container"},
		"an option":            {func(a *Action) { a.Container = "--all" }, "container"},
		"leading dot":          {func(a *Action) { a.Container = ".hidden" }, "container"},
		"space":                {func(a *Action) { a.Container = "blog web" }, "container"},
		"query":                {func(a *Action) { a.Container = "blog?t=0" }, "container"},
		"percent escape":       {func(a *Action) { a.Container = "blog%2Fx" }, "container"},
		"newline":              {func(a *Action) { a.Container = "blog\nweb" }, "container"},
		"non-ASCII":            {func(a *Action) { a.Container = "blög" }, "container"},
		"too long":             {func(a *Action) { a.Container = strings.Repeat("a", 129) }, "container"},
		"with a unit":          {func(a *Action) { a.Unit = "web.service" }, "actions[0]"},
		"with a command":       {func(a *Action) { a.Run = []string{"/bin/true"} }, "actions[0]"},
		"with a user":          {func(a *Action) { a.User = "root" }, "actions[0]"},
		"container on systemd": {func(a *Action) { a.Kind, a.Unit = KindRestart, "web.service" }, "container"},
		"container on command": {func(a *Action) { a.Kind, a.Run, a.User = KindCommand, []string{"/bin/true"}, "nobody" }, "container"},
		"unknown verb":         {func(a *Action) { a.Kind = "container.remove" }, "kind"},
		"exec":                 {func(a *Action) { a.Kind = "container.exec" }, "kind"},
	}
	for name, c := range bad {
		err := containerAction(c.mutate).Validate()
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if !strings.Contains(err.Error(), c.field) {
			t.Errorf("%s: error does not name %s: %v", name, c.field, err)
		}
	}
}

func TestContainersSection(t *testing.T) {
	if Default().Containers.Enabled {
		t.Error("containers are shown by default")
	}
	cfg, err := Parse([]byte("[containers]\nenabled = true\n\n[[actions]]\nid = \"r\"\nlabel = \"R\"\nkind = \"container.restart\"\ncontainer = \"blog\"\n"))
	if err != nil || !cfg.Containers.Enabled || cfg.Actions[0].Container != "blog" {
		t.Errorf("parsed %+v, %v", cfg, err)
	}
	for _, bad := range []string{"[containers]\nenabled = \"yes\"\n", "[containers]\nenabled = 1\n", "[containers]\nsocket = \"/var/run/docker.sock\"\n", "[containers]\nshow = [\"all\"]\n"} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
