package api

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/tailnet"
)

var powerActions = []config.Action{
	{ID: "reboot", Label: "Reboot the server", Kind: config.KindReboot},
	{ID: "restart-web", Label: "Restart web", Kind: config.KindRestart, Unit: "web.service"},
}

const powerActionsTOML = `
[[actions]]
id = "reboot"
label = "Reboot the server"
kind = "power.reboot"

[[actions]]
id = "restart-web"
label = "Restart web"
kind = "systemd.restart"
unit = "web.service"
`

// heldTimer keeps what the helper scheduled, for the test to set off.
type heldTimer struct {
	mu      sync.Mutex
	delays  []time.Duration
	fire    []func()
	stopped int
}

func (h *heldTimer) after(d time.Duration, f func()) func() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.delays, h.fire = append(h.delays, d), append(h.fire, f)
	return func() bool { h.mu.Lock(); h.stopped++; h.mu.Unlock(); return true }
}

func TestPowerActionEndToEnd(t *testing.T) {
	timer := &heldTimer{}
	af := newActionFixtureFor(t, 0, powerActionsTOML, powerActions, timer.after)
	c := af.client(true)

	// The list tells the app this one is different: its kind, and how
	// long there is to cancel.
	_, body, _ := af.get(c, "/v1/actions")
	if !strings.Contains(string(body), `{"id":"reboot","label":"Reboot the server","kind":"power.reboot","delay_seconds":60,"running":false}`) {
		t.Errorf("list = %s", body)
	}
	if strings.Contains(string(body), `"restart-web","label":"Restart web","kind":"systemd.restart","unit":"web.service","delay_seconds"`) {
		t.Errorf("an ordinary action has a delay: %s", body)
	}

	// Cancelling when nothing is scheduled.
	if status, m := af.postJSON(c, "/v1/actions/reboot/cancel", map[string]any{}); status != http.StatusConflict || errorCode(m) != "conflict" {
		t.Errorf("cancel with nothing scheduled: %d %v", status, m)
	}

	before := time.Now()
	status, m := af.postJSON(c, "/v1/actions/reboot/run", nil)
	if status != http.StatusOK || m["status"] != "scheduled" {
		t.Fatalf("run: %d %v", status, m)
	}
	runsAt, err := time.Parse(time.RFC3339Nano, m["runs_at"].(string))
	if err != nil || runsAt.Before(before.Add(59*time.Second)) || runsAt.After(time.Now().Add(61*time.Second)) {
		t.Errorf("runs_at = %v (%v)", m["runs_at"], err)
	}
	if len(af.runner.ran()) != 0 {
		t.Fatalf("the machine went down at once: %v", af.runner.ran())
	}
	_, body, _ = af.get(c, "/v1/actions")
	if !strings.Contains(string(body), `"pending_until":"`) {
		t.Errorf("list while scheduled = %s", body)
	}

	// Cancel, by someone else on the tailnet.
	af.as(tailnet.Peer{IP: netip.MustParseAddr("100.64.0.8"), Login: "bob@example.com", Node: "phone"})
	status, m = af.postJSON(c, "/v1/actions/reboot/cancel", nil)
	if status != http.StatusOK || m["status"] != "cancelled" || timer.stopped != 1 {
		t.Fatalf("cancel: %d %v, stopped %d", status, m, timer.stopped)
	}
	timer.fire[0]()
	if len(af.runner.ran()) != 0 {
		t.Fatalf("a cancelled reboot happened: %v", af.runner.ran())
	}
	_, body, _ = af.get(c, "/v1/actions")
	if strings.Contains(string(body), "pending_until") || !strings.Contains(string(body), `"status":"cancelled"`) {
		t.Errorf("list after cancelling = %s", body)
	}
	for _, want := range []string{`"outcome":"scheduled"`, `"outcome":"cancelled"`, `"login":"bob@example.com"`} {
		if !strings.Contains(af.audit.String(), want) {
			t.Errorf("audit log lacks %s:\n%s", want, af.audit.String())
		}
	}
	// An action that does not exist, and one that is not a power action.
	if status, _ := af.postJSON(c, "/v1/actions/nope/cancel", map[string]any{}); status != http.StatusNotFound {
		t.Errorf("cancel of an unknown action: %d", status)
	}
	if status, _ := af.postJSON(c, "/v1/actions/restart-web/cancel", map[string]any{}); status != http.StatusConflict {
		t.Errorf("cancel of an ordinary action: %d", status)
	}
}
