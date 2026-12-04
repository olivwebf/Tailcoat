package helper

import (
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
)

// With [access] naming who runs actions, the helper runs them for nobody
// else, and says so in the audit log.
func TestOnlyTheNamedAccountsRunActions(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(testConfig + "\n[access]\nactions = [\"user1@example.com\"]\n")

	if resp := f.runAction(f.operator, "restart-web"); !resp.OK {
		t.Fatalf("the named account: %+v", resp)
	}
	ran := len(f.runner.ran())
	tagged := phone{who: Who{Node: "a-server"}}
	shouting := phone{who: Who{Login: "USER1@EXAMPLE.COM", Node: "laptop-1"}}
	for name, p := range map[string]phone{
		"another account":  f.viewer,
		"a tagged device":  tagged,
		"a look-alike":     {who: Who{Login: "user1@example.com.evil.example", Node: "x"}},
		"a login and more": {who: Who{Login: "user1@example.com\nuser2@example.com", Node: "x"}},
		"a padded login":   {who: Who{Login: " user1@example.com", Node: "x"}},
	} {
		resp := f.runAction(p, "restart-web")
		if resp.OK || resp.Code != CodeForbidden || !strings.Contains(resp.Message, "may not run actions") {
			t.Errorf("%s: %+v", name, resp)
		}
		if e := f.lastAudit(); e.Outcome != "refused" || e.Reason != "account may not run actions" || e.ActionID != "restart-web" {
			t.Errorf("%s: audit entry = %+v", name, e)
		}
	}
	if len(f.runner.ran()) != ran {
		t.Errorf("something ran for an account that may not: %v", f.runner.ran()[ran:])
	}
	// Tailscale logins are not case-sensitive.
	f.now = f.now.Add(30 * time.Second)
	if resp := f.runAction(shouting, "restart-web"); !resp.OK {
		t.Errorf("the named account in capitals: %+v", resp)
	}

	// Taking the list out of the config opens actions again, at once.
	f.writeConfig(testConfig)
	if resp := f.runAction(f.viewer, "stop-worker"); !resp.OK {
		t.Errorf("with no list: %+v", resp)
	}
}

// Whoever may open the page can call off a reboot, whoever asked for it:
// cancelling only ever stops something.
func TestAnyoneWhoMayLookCanCancel(t *testing.T) {
	f, timer := powerFixture(t)
	f.writeConfig(powerConfig + "\n[access]\nactions = [\"user1@example.com\"]\n")
	if resp := f.runAction(f.viewer, "reboot"); resp.OK || resp.Code != CodeForbidden {
		t.Fatalf("a reboot by an account that may not: %+v", resp)
	}
	if resp := f.runAction(f.operator, "reboot"); !resp.OK {
		t.Fatalf("a reboot by the named account: %+v", resp)
	}
	if resp := f.cancel(f.viewer, "reboot"); !resp.OK || !timer.stopped[0] {
		t.Errorf("cancel by another account: %+v", resp)
	}
}

// An account that may not run actions may not add one from the page either,
// and is refused before the password is looked at.
func TestOnlyTheNamedAccountsAddActions(t *testing.T) {
	f := newFixture(t)
	f.writeConfig(actionsConfig + "\n[access]\nactions = [\"user1@example.com\"]\n")
	f.setPassword(testPassword)
	add := Edit{Kind: EditActionAdd, Action: &config.Action{Label: "Restart web", Kind: config.KindRestart, Unit: "nginx.service"}}

	for i := 0; i < 10; i++ {
		resp := f.editWith(f.viewer, add, "a guess")
		if resp.OK || resp.Code != CodeForbidden || !strings.Contains(resp.Message, "may not run actions") {
			t.Fatalf("another account, try %d: %+v", i, resp)
		}
	}
	if e := f.lastAudit(); e.Event != "edit" || e.Outcome != "refused" || e.Reason != "account may not run actions" {
		t.Errorf("audit entry = %+v", e)
	}
	// Those guesses did not count against the password.
	if resp := f.editWith(f.operator, add, testPassword); !resp.OK {
		t.Fatalf("the named account: %+v", resp)
	}
	id := f.edits().Actions[0].ID
	if resp := f.editWith(f.viewer, Edit{Kind: EditActionRemove, ID: id}, testPassword); resp.OK || resp.Code != CodeForbidden {
		t.Errorf("removing as another account: %+v", resp)
	}
	if len(f.edits().Actions) != 1 {
		t.Error("the action was removed")
	}
}
