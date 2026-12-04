package config

import (
	"strings"
	"testing"
)

func TestAccessIsOpenUnlessNarrowed(t *testing.T) {
	a := Default().Access
	for _, login := range []string{"alice@example.com", "", "anyone@elsewhere.example"} {
		if !a.MayView(login) || !a.MayAct(login) {
			t.Errorf("%q is shut out of a fresh install", login)
		}
	}
}

func TestAccessLogins(t *testing.T) {
	for _, c := range []struct {
		a         Access
		login     string
		view, act bool
	}{
		{Access{View: []string{"alice@example.com"}}, "alice@example.com", true, true},
		{Access{View: []string{"alice@example.com"}}, "ALICE@Example.com", true, true},
		{Access{View: []string{"alice@example.com"}}, "bob@example.com", false, false},
		{Access{View: []string{"alice@example.com"}}, "", false, false}, // a tagged device
		{Access{View: []string{"alice@example.com"}}, "alice@example.com.evil.example", false, false},
		{Access{View: []string{"alice@example.com"}}, "alice", false, false},
		{Access{Actions: []string{"alice@example.com"}}, "alice@example.com", true, true},
		{Access{Actions: []string{"alice@example.com"}}, "bob@example.com", true, false},
		{Access{Actions: []string{"alice@example.com"}}, "", true, false},
		{Access{View: []string{"alice@example.com", "bob@example.com"}, Actions: []string{"alice@example.com"}}, "bob@example.com", true, false},
		{Access{View: []string{"alice@example.com", "bob@example.com"}, Actions: []string{"alice@example.com"}}, "alice@example.com", true, true},
		{Access{View: []string{"alice@example.com", "bob@example.com"}, Actions: []string{"alice@example.com"}}, "carol@example.com", false, false},
		// May act but not look: refused both, whatever the file says.
		{Access{View: []string{"bob@example.com"}, Actions: []string{"alice@example.com"}}, "alice@example.com", false, false},
	} {
		if got := c.a.MayView(c.login); got != c.view {
			t.Errorf("MayView(%+v, %q) = %v", c.a, c.login, got)
		}
		if got := c.a.MayAct(c.login); got != c.act {
			t.Errorf("MayAct(%+v, %q) = %v", c.a, c.login, got)
		}
	}
}

func TestAccessSection(t *testing.T) {
	cfg, err := Parse([]byte("[access]\nview = [\"alice@example.com\", \"bob@example.com\"]\nactions = [\"Alice@example.com\"]\n"))
	if err != nil || len(cfg.Access.View) != 2 || len(cfg.Access.Actions) != 1 {
		t.Fatalf("parsed %+v: %v", cfg.Access, err)
	}
	for name, text := range map[string]string{
		"an unknown setting":         "[access]\nadmins = [\"alice@example.com\"]\n",
		"a login that is not one":    "[access]\nview = [\"alice example\"]\n",
		"an empty login":             "[access]\nview = [\"\"]\n",
		"an empty login for actions": "[access]\nactions = [\"\"]\n",
		"a login with a break":       "[access]\nactions = [\"alice@example.com\\nbob@example.com\"]\n",
		"a login with a null":        "[access]\nview = [\"alice@example.com\\u0000\"]\n",
		"a login in other letters":   "[access]\nview = [\"аlice@example.com\"]\n", // a Cyrillic а
		"a word, not a list":         "[access]\nview = \"alice@example.com\"\n",
		"a wildcard":                 "[access]\nview = [\"* @example.com\"]\n",
		"acting without viewing":     "[access]\nview = [\"bob@example.com\"]\nactions = [\"alice@example.com\"]\n",
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	_, err = Parse([]byte("[access]\nview = [\"bob@example.com\"]\nactions = [\"alice@example.com\"]\n"))
	if err == nil || !strings.Contains(err.Error(), "access.actions[0]: alice@example.com is not in access.view") {
		t.Errorf("acting without viewing: %v", err)
	}
	many := Default()
	for i := 0; i <= MaxEditLogins; i++ {
		many.Access.View = append(many.Access.View, "a@example.com")
	}
	if err := many.Validate(); err == nil || !strings.Contains(err.Error(), "access.view: at most") {
		t.Errorf("too many logins: %v", err)
	}
	long := Default()
	long.Access.Actions = []string{strings.Repeat("a", MaxEditLoginLen+1)}
	if err := long.Validate(); err == nil || !strings.Contains(err.Error(), "access.actions[0]") {
		t.Errorf("a long login: %v", err)
	}
}

// Who may use the page is the config file's decision alone.
func TestThePageCannotChangeAccess(t *testing.T) {
	path, opts := writeFiles(t, "[page_edits]\nenabled = true\n\n[access]\nview = [\"alice@example.com\"]\n",
		"[sections]\naccess = false\n")
	cfg, err := Load(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Access.MayView("bob@example.com") {
		t.Error("an edit from the page opened the page to everyone")
	}
	for _, text := range []string{"[access]\nview = []\n", "access = {}\n", "[[access]]\n"} {
		path, opts := writeFiles(t, "[page_edits]\nenabled = true\n\n[access]\nview = [\"alice@example.com\"]\n", text)
		cfg, err := Load(path, opts)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Access.MayView("bob@example.com") {
			t.Errorf("an edit from the page (%q) opened the page to everyone", text)
		}
	}
}
