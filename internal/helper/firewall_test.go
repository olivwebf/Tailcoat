package helper

import (
	"context"
	"testing"

	"github.com/olivwebf/tailcoat/internal/security"
)

func TestFirewall(t *testing.T) {
	f := newFixture(t)
	f.docker.published = []security.PublishedPort{{Proto: "tcp", Port: 8080, IP: "0.0.0.0"}}
	f.h.opts.UFWRoot = writeTree(t, map[string]string{
		"etc/ufw/ufw.conf":    "ENABLED=yes\n",
		"etc/default/ufw":     "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\n",
		"etc/ufw/user.rules":  "### tuple ### limit tcp 22 0.0.0.0/0 any 10.0.0.0/24 in comment=535348\n",
		"etc/ufw/user6.rules": "### tuple ### allow any any ::/0 any ::/0 in_tailscale0\n",
	})
	ask := func() Response { return f.h.Handle(context.Background(), Request{Op: OpFirewall, Who: f.viewer.who}) }

	// Off unless the config enables the security overview.
	if resp := ask(); resp.OK || resp.Code != CodeNotFound || resp.Firewall != nil {
		t.Fatalf("with the overview off: %+v", resp)
	}
	if e := f.lastAudit(); e.Event != "firewall" || e.Outcome != "refused" {
		t.Errorf("audit entry = %+v", e)
	}

	// On, without containers: the rules, and Docker is not asked.
	f.writeConfig("[security]\nenabled = true\n")
	resp := ask()
	if !resp.OK || resp.Firewall == nil {
		t.Fatalf("firewall = %+v", resp)
	}
	fw := resp.Firewall
	if !fw.Enabled || fw.DefaultIncoming != "deny" || len(fw.Rules) != 2 || fw.Rules[0].Action != "limit" || fw.Rules[0].Comment != "SSH" || !fw.Rules[1].V6 {
		t.Errorf("rules = %+v", fw)
	}
	if fw.PublishedKnown || f.docker.publishedAsks != 0 {
		t.Errorf("Docker was asked though the config does not use containers: %+v, %d asks", fw, f.docker.publishedAsks)
	}

	// With containers: Docker is asked which ports it publishes.
	f.writeConfig("[security]\nenabled = true\n\n[containers]\nenabled = true\n")
	resp = ask()
	if !resp.OK || !resp.Firewall.PublishedKnown || len(resp.Firewall.Published) != 1 || resp.Firewall.Published[0].Port != 8080 {
		t.Errorf("published = %+v", resp.Firewall)
	}

	// Docker failing leaves the rules, and published ports unknown.
	f.docker.err = context.DeadlineExceeded
	resp = ask()
	if !resp.OK || resp.Firewall.PublishedKnown || len(resp.Firewall.Rules) != 2 {
		t.Errorf("with Docker failing: %+v", resp.Firewall)
	}

	// No ufw at all is an answer, not a failure.
	f.h.opts.UFWRoot = t.TempDir()
	if resp := ask(); !resp.OK || resp.Firewall != nil {
		t.Errorf("without ufw: %+v", resp)
	}
}
