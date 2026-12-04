package config

import (
	"strings"
	"testing"
)

func TestNotificationsSection(t *testing.T) {
	if Default().Notifications.Enabled {
		t.Error("notifications are on in a fresh install")
	}
	cfg, err := Parse([]byte("[notifications]\nenabled = true\nlogins = [\"alice@example.com\"]\n"))
	if err != nil || !cfg.Notifications.Enabled || len(cfg.Notifications.Logins) != 1 {
		t.Fatalf("parsed %+v: %v", cfg.Notifications, err)
	}
	for name, text := range map[string]string{
		"an unknown setting":        "[notifications]\nenabled = true\nurl = \"https://example.com/hook\"\n",
		"a host to send to":         "[notifications]\nenabled = true\nhosts = [\"example.com\"]\n",
		"a login that is not":       "[notifications]\nenabled = true\nlogins = [\"alice example\"]\n",
		"an empty login":            "[notifications]\nenabled = true\nlogins = [\"\"]\n",
		"a login with a break":      "[notifications]\nenabled = true\nlogins = [\"alice@example.com\\nroot\"]\n",
		"a login of the wrong type": "[notifications]\nenabled = true\nlogins = \"alice@example.com\"\n",
		"enabled as a word":         "[notifications]\nenabled = \"yes\"\n",
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	many := Default()
	many.Notifications.Enabled = true
	for i := 0; i <= MaxEditLogins; i++ {
		many.Notifications.Logins = append(many.Notifications.Logins, "a@example.com")
	}
	if err := many.Validate(); err == nil || !strings.Contains(err.Error(), "notifications.logins: at most") {
		t.Errorf("too many logins: %v", err)
	}
	long := Default()
	long.Notifications = Notifications{Enabled: true, Logins: []string{strings.Repeat("a", MaxEditLoginLen+1)}}
	if err := long.Validate(); err == nil || !strings.Contains(err.Error(), "notifications.logins[0]") {
		t.Errorf("a long login: %v", err)
	}
}

func TestNotificationsLogins(t *testing.T) {
	open := Notifications{Enabled: true}
	listed := Notifications{Enabled: true, Logins: []string{"alice@example.com"}}
	for _, c := range []struct {
		n     Notifications
		login string
		want  bool
	}{
		{Notifications{}, "alice@example.com", false},
		{Notifications{Logins: []string{"alice@example.com"}}, "alice@example.com", false},
		{open, "alice@example.com", true},
		{open, "", true}, // a tagged device, when nobody is named
		{listed, "alice@example.com", true},
		{listed, "ALICE@example.com", true},
		{listed, "bob@example.com", false},
		{listed, "alice@example.com.evil.example", false},
		{listed, "", false},
	} {
		if got := c.n.MayUse(c.login); got != c.want {
			t.Errorf("MayUse(%+v, %q) = %v", c.n, c.login, got)
		}
	}
}

// Turning notifications on makes the agent connect to the internet, so it
// is the config file's decision alone: the page cannot turn it on.
func TestThePageCannotTurnNotificationsOn(t *testing.T) {
	for _, sec := range EditableSections {
		if sec.ID == "notifications" {
			t.Fatal("notifications can be turned on from the page")
		}
	}
	path, opts := writeFiles(t, "[page_edits]\nenabled = true\n", "[sections]\nnotifications = true\n")
	cfg, err := Load(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Notifications.Enabled {
		t.Error("an edit from the page turned notifications on")
	}
}
