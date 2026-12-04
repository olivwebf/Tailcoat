package security

import (
	"reflect"
	"strings"
	"testing"
)

// The rules of a real media server, as ufw writes them.
const mediaUserRules = `*filter
:ufw-user-input - [0:0]
### RULES ###

### tuple ### allow any any 0.0.0.0/0 any 0.0.0.0/0 in_tailscale0 comment=5461696c7363616c65207461696c6e6574
-A ufw-user-input -i tailscale0 -j ACCEPT

### tuple ### allow udp 41641 0.0.0.0/0 any 0.0.0.0/0 in comment=5461696c7363616c6520646972656374
-A ufw-user-input -p udp --dport 41641 -j ACCEPT

### tuple ### limit tcp 22 0.0.0.0/0 any 10.0.0.0/24 in comment=535348204c414e2066616c6c6261636b
-A ufw-user-input -p tcp --dport 22 -s 10.0.0.0/24 -j ufw-user-limit-accept

### tuple ### allow tcp 32400 0.0.0.0/0 any 10.0.0.0/24 in comment=506c6578204c414e
### tuple ### allow udp 32410:32414 0.0.0.0/0 any 10.0.0.0/24 in comment=506c65782047444d20646973636f76657279
### tuple ### allow udp 1900 0.0.0.0/0 any 10.0.0.0/24 in comment=506c657820444c4e412f53534450

### END RULES ###
COMMIT
`

const mediaUser6Rules = `### tuple ### allow any any ::/0 any ::/0 in_tailscale0 comment=5461696c7363616c65207461696c6e6574
### tuple ### allow udp 41641 ::/0 any ::/0 in comment=5461696c7363616c6520646972656374
`

func mediaFirewall() FirewallRules {
	return FirewallRules{
		Enabled:         ParseUFWEnabled([]byte("# /etc/ufw/ufw.conf\nENABLED=yes\nLOGLEVEL=low\n")),
		DefaultIncoming: ParseUFWDefaultIncoming([]byte("IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\nDEFAULT_OUTPUT_POLICY=\"ACCEPT\"\n")),
		Rules:           append(ParseUFWRules([]byte(mediaUserRules), false), ParseUFWRules([]byte(mediaUser6Rules), true)...),
		PublishedKnown:  true,
	}
}

func TestParseUFWRules(t *testing.T) {
	f := mediaFirewall()
	if !f.Enabled || f.DefaultIncoming != "deny" {
		t.Fatalf("enabled %v, default %q", f.Enabled, f.DefaultIncoming)
	}
	want := []UFWRule{
		{Action: "allow", Proto: "any", Ports: "any", Dst: "0.0.0.0/0", Src: "0.0.0.0/0", Interface: "tailscale0", Comment: "Tailscale tailnet"},
		{Action: "allow", Proto: "udp", Ports: "41641", Dst: "0.0.0.0/0", Src: "0.0.0.0/0", Comment: "Tailscale direct"},
		{Action: "limit", Proto: "tcp", Ports: "22", Dst: "0.0.0.0/0", Src: "10.0.0.0/24", Comment: "SSH LAN fallback"},
		{Action: "allow", Proto: "tcp", Ports: "32400", Dst: "0.0.0.0/0", Src: "10.0.0.0/24", Comment: "Plex LAN"},
		{Action: "allow", Proto: "udp", Ports: "32410:32414", Dst: "0.0.0.0/0", Src: "10.0.0.0/24", Comment: "Plex GDM discovery"},
		{Action: "allow", Proto: "udp", Ports: "1900", Dst: "0.0.0.0/0", Src: "10.0.0.0/24", Comment: "Plex DLNA/SSDP"},
		{Action: "allow", Proto: "any", Ports: "any", Dst: "::/0", Src: "::/0", Interface: "tailscale0", V6: true, Comment: "Tailscale tailnet"},
		{Action: "allow", Proto: "udp", Ports: "41641", Dst: "::/0", Src: "::/0", V6: true, Comment: "Tailscale direct"},
	}
	if !reflect.DeepEqual(f.Rules, want) {
		t.Errorf("rules =\n%+v\nwant\n%+v", f.Rules, want)
	}
}

func TestParseUFWRulesOddLines(t *testing.T) {
	data := strings.Join([]string{
		// With an application profile: two more fields.
		"### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in",
		// A rule that also logs.
		"### tuple ### allow_log tcp 80,443 0.0.0.0/0 any 0.0.0.0/0 in",
		// Outgoing, and routing: not about who can reach this machine.
		"### tuple ### deny tcp 25 0.0.0.0/0 any 0.0.0.0/0 out",
		"### tuple ### route:allow tcp 80 0.0.0.0/0 any 0.0.0.0/0 in_eth0!out_docker0",
		// Damaged in several ways.
		"### tuple ### allow tcp 99999 0.0.0.0/0 any 0.0.0.0/0 in",
		"### tuple ### allow tcp 22 not-an-address any 0.0.0.0/0 in",
		"### tuple ### allow tcp 22",
		"### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in comment=zz",
		"### tuple ### explode tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
		// A comment holding control characters is cleaned.
		"### tuple ### deny tcp 23 0.0.0.0/0 any 0.0.0.0/0 in comment=1b5b33316d6869",
	}, "\n")
	got := ParseUFWRules([]byte(data), false)
	var summary []string
	for _, r := range got {
		summary = append(summary, r.Action+" "+r.Ports+" "+r.Comment)
	}
	want := []string{"allow 22 ", "allow 80,443 ", "allow 22 ", "deny 23 " + Clean("\x1b[31mhi")}
	if !reflect.DeepEqual(summary, want) {
		t.Errorf("rules = %q, want %q", summary, want)
	}
	// Bounded however long the file.
	many := strings.Repeat("### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in\n", MaxUFWRules+50)
	if n := len(ParseUFWRules([]byte(many), false)); n != MaxUFWRules {
		t.Errorf("%d rules kept, want %d", n, MaxUFWRules)
	}
}

func TestParseUFWDefaults(t *testing.T) {
	for in, want := range map[string]string{
		`DEFAULT_INPUT_POLICY="DROP"`: "deny", `DEFAULT_INPUT_POLICY="REJECT"`: "reject",
		`DEFAULT_INPUT_POLICY="ACCEPT"`: "allow", `DEFAULT_INPUT_POLICY=ACCEPT`: "allow", ``: "", `DEFAULT_INPUT_POLICY="SOMETHING"`: "",
	} {
		if got := ParseUFWDefaultIncoming([]byte(in)); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
	if ParseUFWEnabled([]byte("ENABLED=no\n")) || !ParseUFWEnabled([]byte("ENABLED=yes\n")) {
		t.Error("ENABLED is misread")
	}
}

// What the Security page will say about each of the media server's ports.
func TestEvaluateMedia(t *testing.T) {
	f := mediaFirewall()
	lan := FirewallSource{Source: "10.0.0.0/24"}
	limitedLAN := FirewallSource{Source: "10.0.0.0/24", Limited: true}
	tailnet := FirewallSource{Interface: "tailscale0"}
	anyone := FirewallSource{}
	cases := []struct {
		name      string
		port      Port
		dualStack bool
		want      *PortFirewall
	}{
		{"SSH, IPv4", Port{Proto: "tcp", Address: "0.0.0.0", Port: 22, Reach: ReachAll}, false,
			&PortFirewall{From: []FirewallSource{tailnet, limitedLAN}}},
		// sshd has its own IPv4 socket, so this one is IPv6 alone, and
		// IPv6 has no SSH rule.
		{"SSH, IPv6", Port{Proto: "tcp", Address: "::", Port: 22, Reach: ReachAll}, false,
			&PortFirewall{From: []FirewallSource{tailnet}}},
		// Plex has one socket for both.
		{"Plex web", Port{Proto: "tcp", Address: "::", Port: 32400, Reach: ReachAll}, true,
			&PortFirewall{From: []FirewallSource{tailnet, lan}}},
		{"Plex GDM", Port{Proto: "udp", Address: "0.0.0.0", Port: 32412, Reach: ReachAll}, false,
			&PortFirewall{From: []FirewallSource{tailnet, lan}}},
		// The rule is for 1900; Plex listens on 1901.
		{"Plex 1901", Port{Proto: "udp", Address: "0.0.0.0", Port: 1901, Reach: ReachAll}, false,
			&PortFirewall{From: []FirewallSource{tailnet}}},
		{"WireGuard", Port{Proto: "udp", Address: "0.0.0.0", Port: 41641, Reach: ReachAll}, false,
			&PortFirewall{From: []FirewallSource{tailnet, anyone}}},
		{"Tailcoat", Port{Proto: "tcp", Address: "100.64.0.5", Port: 7443, Reach: ReachTailnet, Interface: "tailscale0"}, false,
			&PortFirewall{From: []FirewallSource{tailnet}}},
		{"DHCP client", Port{Proto: "udp", Address: "10.0.0.20", Port: 68, Reach: ReachNetwork, Interface: "wlp3s0"}, false,
			&PortFirewall{From: []FirewallSource{}, BuiltIn: "dhcp"}},
		{"DHCPv6 client", Port{Proto: "udp", Address: "fe80::1c2d:3eff:fe4f:5a6b", Port: 546, Reach: ReachLink, Interface: "wlp3s0"}, false,
			&PortFirewall{From: []FirewallSource{}, BuiltIn: "dhcp"}},
		{"outgoing", Port{Proto: "udp", Address: "10.0.0.20", Port: 33602, Reach: ReachNetwork, Interface: "wlp3s0", Outgoing: true}, false,
			&PortFirewall{From: []FirewallSource{}, BuiltIn: "replies"}},
		{"loopback", Port{Proto: "tcp", Address: "127.0.0.1", Port: 32401, Reach: ReachLocal}, false, nil},
	}
	for _, c := range cases {
		got := f.Evaluate(c.port, c.dualStack)
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s = %+v, want %+v", c.name, got, c.want)
		}
	}
	if !f.Evaluate(cases[5].port, false).Anyone() || f.Evaluate(cases[0].port, false).Anyone() {
		t.Error("Anyone is wrong for WireGuard or SSH")
	}
}

func TestEvaluateRuleOrderAndDefaults(t *testing.T) {
	rules := func(lines ...string) []UFWRule {
		return ParseUFWRules([]byte(strings.Join(lines, "\n")), false)
	}
	ssh := Port{Proto: "tcp", Address: "0.0.0.0", Port: 22, Reach: ReachAll}

	// The first rule that matches decides: a deny for an address range
	// takes that range out of a later, wider allow.
	f := FirewallRules{Enabled: true, DefaultIncoming: "deny", Rules: rules(
		"### tuple ### deny tcp 22 0.0.0.0/0 any 10.0.0.0/24 in",
		"### tuple ### allow tcp 22 0.0.0.0/0 any 10.0.0.0/16 in",
		"### tuple ### allow tcp 22 0.0.0.0/0 any 10.0.0.128/25 in",
	)}
	got := f.Evaluate(ssh, false)
	if len(got.From) != 1 || got.From[0].Source != "10.0.0.0/16" {
		t.Errorf("deny then allow = %+v", got)
	}

	// A deny from anywhere ends it: nothing after it can let anyone in.
	f.Rules = rules(
		"### tuple ### deny tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
		"### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in",
	)
	if got := f.Evaluate(ssh, false); len(got.From) != 0 {
		t.Errorf("deny all = %+v", got)
	}

	// A default that lets traffic in is said to.
	f = FirewallRules{Enabled: true, DefaultIncoming: "allow"}
	if got := f.Evaluate(ssh, false); len(got.From) != 1 || !got.From[0].ByDefault || !got.Anyone() {
		t.Errorf("default allow = %+v", got)
	}

	// Ranges, lists, protocol and destination are all taken into account.
	f = FirewallRules{Enabled: true, DefaultIncoming: "deny", Rules: rules(
		"### tuple ### allow udp 22 0.0.0.0/0 any 0.0.0.0/0 in",
		"### tuple ### allow tcp 80,443,8000:8100 0.0.0.0/0 any 0.0.0.0/0 in",
		"### tuple ### allow tcp 22 192.168.1.5/32 any 0.0.0.0/0 in",
	)}
	if got := f.Evaluate(ssh, false); len(got.From) != 1 {
		t.Errorf("a rule for one address reaches a wildcard socket: %+v", got)
	}
	if got := f.Evaluate(Port{Proto: "tcp", Address: "10.0.0.2", Port: 22, Reach: ReachNetwork}, false); len(got.From) != 0 {
		t.Errorf("a rule for another address, or for UDP, let SSH in: %+v", got)
	}
	if got := f.Evaluate(Port{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Reach: ReachAll}, false); !got.Anyone() {
		t.Errorf("a port in a listed range: %+v", got)
	}

	// Rules for an interface reach only sockets that interface can carry.
	f.Rules = rules("### tuple ### allow any any 0.0.0.0/0 any 0.0.0.0/0 in_docker0")
	if got := f.Evaluate(Port{Proto: "tcp", Address: "10.0.0.20", Port: 9000, Reach: ReachNetwork, Interface: "wlan0"}, false); len(got.From) != 0 {
		t.Errorf("a docker0 rule let in traffic for wlan0: %+v", got)
	}

	// Off, nothing is claimed.
	f.Enabled = false
	if got := f.Evaluate(ssh, false); got != nil {
		t.Errorf("ufw off = %+v", got)
	}
}

// A port Docker publishes is reached before ufw's rules are consulted, so
// the page must not claim they protect it.
func TestEvaluateDockerPublished(t *testing.T) {
	f := FirewallRules{Enabled: true, DefaultIncoming: "deny", PublishedKnown: true,
		Published: []PublishedPort{{Proto: "tcp", Port: 8080, IP: "0.0.0.0"}, {Proto: "tcp", Port: 9000, IP: "127.0.0.1"}}}
	got := f.Evaluate(Port{Proto: "tcp", Address: "0.0.0.0", Port: 8080, Reach: ReachAll}, false)
	if !got.Docker || !got.Anyone() {
		t.Errorf("published port = %+v", got)
	}
	if got := f.Evaluate(Port{Proto: "udp", Address: "0.0.0.0", Port: 8080, Reach: ReachAll}, false); got.Docker {
		t.Error("UDP 8080 was taken for the published TCP port")
	}
	if got := f.Evaluate(Port{Proto: "tcp", Address: "10.0.0.5", Port: 9000, Reach: ReachNetwork}, false); got.Docker {
		t.Error("a port published on 127.0.0.1 was matched on another address")
	}
}
