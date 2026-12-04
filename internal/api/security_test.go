package api

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/helper"
	"github.com/olivwebf/tailcoat/internal/security"
)

type fakeSecurity security.Overview

func (f fakeSecurity) Overview(context.Context) security.Overview { return security.Overview(f) }

func sampleOverview() fakeSecurity {
	at := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	on := true
	return fakeSecurity{
		LoggedIn:      []security.Login{{User: "alice", Line: "pts/0", Host: "203.0.113.7", Time: at}},
		RecentLogins:  []security.Login{{User: "alice", Line: "pts/0", Host: "203.0.113.7", Time: at}},
		LoggedInKnown: true, RecentLoginsKnown: true,
		Firewall: security.Firewall{Kind: "ufw", Enabled: &on},
		Listening: []security.Port{{Proto: "tcp", Address: "0.0.0.0", Port: 22, User: "root", Exposed: true, Reach: security.ReachAll},
			{Proto: "tcp", Address: "127.0.0.1", Port: 3306, User: "mysql", Reach: security.ReachLocal}},
		ListeningKnown: true,
	}
}

func TestSecurity(t *testing.T) {
	at := time.Date(2026, 11, 24, 11, 0, 0, 0, time.UTC)
	hlp := &containerHelper{resp: helper.Response{OK: true, FailedLogins: &security.FailedLogins{Last24h: 412, More: true,
		Recent:   []security.FailedLogin{{Time: at, User: "root", KnownUser: true, Host: "198.51.100.9"}, {Time: at, Host: "198.51.100.9"}},
		TopHosts: []security.HostCount{{Host: "198.51.100.9", Count: 400}}}}}
	f := newServer(t, Sources{System: goodSystem(), Security: sampleOverview(), Helper: hlp})
	c := f.client(false)

	_, body, _ := f.get(c, "/v1/info")
	if !strings.Contains(string(body), `"capabilities":["system","security"]`) {
		t.Errorf("info = %s", body)
	}
	resp, body, err := f.get(c, "/v1/security")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("security: %v %v", resp, err)
	}
	want := `{"logged_in":[{"user":"alice","line":"pts/0","host":"203.0.113.7","time":"2026-11-24T12:00:00Z"}],"logged_in_known":true,` +
		`"recent_logins":[{"user":"alice","line":"pts/0","host":"203.0.113.7","time":"2026-11-24T12:00:00Z"}],"recent_logins_known":true,` +
		`"firewall":{"kind":"ufw","enabled":true},` +
		`"listening":[{"proto":"tcp","address":"0.0.0.0","port":22,"user":"root","exposed":true,"reach":"all"},{"proto":"tcp","address":"127.0.0.1","port":3306,"user":"mysql","exposed":false,"reach":"local"}],"listening_known":true,"listening_truncated":false,` +
		`"failed_logins":{"last_24h":412,"more":true,"recent":[{"time":"2026-11-24T11:00:00Z","user":"root","known_user":true,"host":"198.51.100.9"},{"time":"2026-11-24T11:00:00Z","known_user":false,"host":"198.51.100.9"}],"top_hosts":[{"host":"198.51.100.9","count":400}]},` +
		`"failed_logins_known":true,"firewall_rules_known":false,"published_known":false}`
	if got := strings.TrimSpace(string(body)); got != want {
		t.Errorf("body = %s\nwant   %s", got, want)
	}
	// The helper is asked on behalf of the device that asked, with
	// nothing else in the question.
	if len(hlp.calls) != 2 || !reflect.DeepEqual(hlp.calls[0], helper.Request{Op: helper.OpFailedLogins}) || !reflect.DeepEqual(hlp.calls[1], helper.Request{Op: helper.OpFirewall}) {
		t.Errorf("helper calls = %+v", hlp.calls)
	}
	// Reloading does not make the helper read the record again.
	for i := 0; i < 5; i++ {
		f.get(c, "/v1/security?path=/etc/shadow&limit=999999")
	}
	if len(hlp.calls) != 2 {
		t.Errorf("6 requests made %d helper calls", len(hlp.calls))
	}

	// The helper down, or refusing: the rest still comes, and the failed
	// logins are "not known", not "none".
	for name, down := range map[string]*containerHelper{
		"unreachable": {err: helper.ErrUnreachable},
		"refusing":    {resp: helper.Response{Code: helper.CodeNotFound}},
		"no summary":  {resp: helper.Response{OK: true}},
	} {
		f = newServer(t, Sources{System: goodSystem(), Security: sampleOverview(), Helper: down})
		c = f.client(false)
		_, body, _ = f.get(c, "/v1/security")
		if !strings.Contains(string(body), `"failed_logins_known":false`) || strings.Contains(string(body), `"failed_logins":`) || !strings.Contains(string(body), `"port":22`) {
			t.Errorf("helper %s: %s", name, body)
		}
	}
}

func TestSecurityWithoutHelperOrOff(t *testing.T) {
	h := NewHandler(Sources{System: goodSystem(), Security: sampleOverview()}, quietLogger())
	rec := do(t, h, "GET", "/v1/security")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"failed_logins_known":false`) {
		t.Errorf("with no helper: %d %s", rec.Code, rec.Body)
	}
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		if rec := do(t, h, method, "/v1/security"); rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", method, rec.Code)
		}
	}
	off := NewHandler(Sources{System: goodSystem()}, quietLogger())
	var info Info
	json.Unmarshal(do(t, off, "GET", "/v1/info").Body.Bytes(), &info)
	if rec := do(t, off, "GET", "/v1/security"); rec.Code != http.StatusNotFound || !reflect.DeepEqual(info.Capabilities, []string{"system"}) {
		t.Errorf("with the overview off: %d, %v", rec.Code, info.Capabilities)
	}
}

// What the helper sends is bounded again before it goes to a phone.
func TestSecurityBoundsTheHelpersAnswer(t *testing.T) {
	big := &security.FailedLogins{Last24h: 9}
	for i := 0; i < 500; i++ {
		big.Recent = append(big.Recent, security.FailedLogin{Host: "h"})
		big.TopHosts = append(big.TopHosts, security.HostCount{Host: "h", Count: 1})
	}
	reader := &failedReader{runner: &containerHelper{resp: helper.Response{OK: true, FailedLogins: big}}}
	got := reader.read()
	if got == nil || len(got.Recent) != security.MaxLogins || len(got.TopHosts) != security.MaxLogins {
		t.Errorf("recent %d, hosts %d", len(got.Recent), len(got.TopHosts))
	}
	empty := &failedReader{runner: &containerHelper{resp: helper.Response{OK: true, FailedLogins: &security.FailedLogins{}}}}
	data, _ := json.Marshal(empty.read())
	if string(data) != `{"last_24h":0,"more":false,"recent":[],"top_hosts":[]}` {
		t.Errorf("empty summary = %s", data)
	}
}

// opHelper answers each kind of question with its own reply.
type opHelper map[string]helper.Response

func (o opHelper) Do(req helper.Request) (helper.Response, error) { return o[req.Op], nil }

// With ufw's rules read, each listening port says whom they let in.
func TestSecurityFirewallRules(t *testing.T) {
	rules := security.ParseUFWRules([]byte("### tuple ### limit tcp 22 0.0.0.0/0 any 10.0.0.0/24 in\n"), false)
	fw := &security.FirewallRules{Enabled: true, DefaultIncoming: "deny", Rules: rules}
	src := sampleOverview()
	src.Listening = append(src.Listening, security.Port{Proto: "tcp", Address: "::", Port: 22, User: "root", Exposed: true, Reach: security.ReachAll})
	h := NewHandler(Sources{System: goodSystem(), Security: src, Helper: opHelper{helper.OpFirewall: {OK: true, Firewall: fw}}}, quietLogger())
	var out SecurityOverview
	if err := json.Unmarshal(do(t, h, "GET", "/v1/security").Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.FirewallRulesKnown || out.FirewallDefault != "deny" || out.PublishedKnown || !reflect.DeepEqual(out.FirewallRules, rules) {
		t.Errorf("overview = %+v", out)
	}
	ssh4, local, ssh6 := out.Listening[0].Firewall, out.Listening[1].Firewall, out.Listening[2].Firewall
	if ssh4 == nil || len(ssh4.From) != 1 || ssh4.From[0].Source != "10.0.0.0/24" || !ssh4.From[0].Limited {
		t.Errorf("SSH on IPv4 = %+v", ssh4)
	}
	// sshd has an IPv4 socket of its own, so the IPv6 one is IPv6 only,
	// and the IPv4 rule does not reach it.
	if ssh6 == nil || len(ssh6.From) != 0 {
		t.Errorf("SSH on IPv6 = %+v", ssh6)
	}
	if local != nil {
		t.Errorf("loopback = %+v", local)
	}
	// The source's own list is not changed.
	if src.Listening[0].Firewall != nil {
		t.Error("the shared list was written to")
	}

	// ufw off, or the rules unreadable: no claim about any port.
	for name, resp := range map[string]helper.Response{
		"off":      {OK: true, Firewall: &security.FirewallRules{Enabled: false, Rules: rules}},
		"no ufw":   {OK: true},
		"refusing": {Code: helper.CodeNotFound},
	} {
		h := NewHandler(Sources{System: goodSystem(), Security: src, Helper: opHelper{helper.OpFirewall: resp}}, quietLogger())
		body := do(t, h, "GET", "/v1/security").Body.String()
		if strings.Contains(body, `"firewall":{"from"`) || !strings.Contains(body, `"firewall_rules_known":false`) {
			t.Errorf("%s: %s", name, body)
		}
	}
}
