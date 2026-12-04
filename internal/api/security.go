package api

import (
	"context"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/olivwebf/tailcoat/internal/helper"
	"github.com/olivwebf/tailcoat/internal/security"
)

// SecuritySource supplies the part of the security overview the agent can
// gather itself. *security.Reader implements it.
type SecuritySource interface {
	Overview(ctx context.Context) security.Overview
}

// SecurityOverview is the body of GET /v1/security.
type SecurityOverview struct {
	security.Overview
	// FailedLogins is the summary of failed login attempts, which comes
	// from the helper. It is absent, and FailedLoginsKnown false, if the
	// helper is not running or the system keeps no such record.
	FailedLogins      *security.FailedLogins `json:"failed_logins,omitempty"`
	FailedLoginsKnown bool                   `json:"failed_logins_known"`
	// FirewallRulesKnown is true when ufw's rules could be read, through
	// the helper. Each listening port then says whom they let in.
	FirewallRulesKnown bool `json:"firewall_rules_known"`
	// FirewallDefault is what happens to traffic no rule matches.
	FirewallDefault string `json:"firewall_default,omitempty"`
	// FirewallRules are ufw's rules for incoming traffic, in its order.
	FirewallRules []security.UFWRule `json:"firewall_rules,omitempty"`
	// PublishedKnown is true when Docker was asked which ports it
	// publishes. When it was not, a port Docker publishes cannot be told
	// apart, and ufw's rules do not apply to it.
	PublishedKnown bool `json:"published_known"`
}

// firewallReader asks the helper for ufw's rules and remembers the answer
// for a while, like failedReader.
type firewallReader struct {
	runner ActionRunner

	mu     sync.Mutex
	at     time.Time
	cached *security.FirewallRules
}

func (f *firewallReader) read() *security.FirewallRules {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.at.IsZero() && time.Since(f.at) < failedLoginsFor {
		return f.cached
	}
	resp, err := f.runner.Do(helper.Request{Op: helper.OpFirewall})
	f.at, f.cached = time.Now(), nil
	if err == nil && resp.OK && resp.Firewall != nil {
		fw := *resp.Firewall
		// Bound again what the helper read before it is used.
		if len(fw.Rules) > security.MaxUFWRules {
			fw.Rules = fw.Rules[:security.MaxUFWRules]
		}
		if len(fw.Published) > security.MaxPublished {
			fw.Published = fw.Published[:security.MaxPublished]
		}
		f.cached = &fw
	}
	return f.cached
}

// withFirewall returns the ports with what ufw's rules say about each. The
// list is copied: the one passed in may be shared.
func withFirewall(ports []security.Port, fw security.FirewallRules) []security.Port {
	out := append([]security.Port(nil), ports...)
	v4 := map[string]bool{}
	for _, p := range out {
		if p.Address == "0.0.0.0" {
			v4[p.Proto+"/"+strconv.Itoa(p.Port)] = true
		}
	}
	for i, p := range out {
		// An IPv6 wildcard socket takes IPv4 too, unless the program
		// also opened an IPv4 one on the same port, as sshd does.
		dual := p.Address == "::" && !v4[p.Proto+"/"+strconv.Itoa(p.Port)]
		out[i].Firewall = fw.Evaluate(p, dual)
	}
	return out
}

// failedLoginsFor is how long the helper's summary is reused.
const failedLoginsFor = 30 * time.Second

// failedReader asks the helper for the failed logins, on behalf of whichever
// device asks, and remembers the answer for a while.
type failedReader struct {
	runner ActionRunner

	mu     sync.Mutex
	at     time.Time
	cached *security.FailedLogins
}

func (f *failedReader) read() *security.FailedLogins {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.at.IsZero() && time.Since(f.at) < failedLoginsFor {
		return f.cached
	}
	resp, err := f.runner.Do(helper.Request{Op: helper.OpFailedLogins})
	f.at, f.cached = time.Now(), nil
	if err == nil && resp.OK && resp.FailedLogins != nil {
		summary := *resp.FailedLogins
		// The helper is trusted, but what it read is not: bound it
		// again before it goes to the page.
		if len(summary.Recent) > security.MaxLogins {
			summary.Recent = summary.Recent[:security.MaxLogins]
		}
		if len(summary.TopHosts) > security.MaxLogins {
			summary.TopHosts = summary.TopHosts[:security.MaxLogins]
		}
		if summary.Recent == nil {
			summary.Recent = []security.FailedLogin{}
		}
		if summary.TopHosts == nil {
			summary.TopHosts = []security.HostCount{}
		}
		f.cached = &summary
	}
	return f.cached
}

// registerSecurity adds the security overview to mux. It takes no input.
// runner is the helper, or nil if there is none to ask.
func registerSecurity(mux *http.ServeMux, src SecuritySource, runner ActionRunner) {
	var failed *failedReader
	var rules *firewallReader
	if runner != nil {
		failed = &failedReader{runner: runner}
		rules = &firewallReader{runner: runner}
	}
	mux.HandleFunc("GET /v1/security", func(w http.ResponseWriter, r *http.Request) {
		out := SecurityOverview{Overview: src.Overview(r.Context())}
		if failed != nil {
			out.FailedLogins = failed.read()
			out.FailedLoginsKnown = out.FailedLogins != nil
		}
		if rules != nil && out.Firewall.Kind == "ufw" {
			if fw := rules.read(); fw != nil && fw.Enabled {
				out.Listening = withFirewall(out.Listening, *fw)
				out.FirewallRulesKnown, out.FirewallDefault, out.PublishedKnown = true, fw.DefaultIncoming, fw.PublishedKnown
				out.FirewallRules = fw.Rules
			}
		}
		writeJSON(w, http.StatusOK, out)
	})
}
