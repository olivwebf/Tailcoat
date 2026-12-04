package security

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
)

// Bounds on what is read of ufw's configuration.
const (
	MaxUFWRules     = 512
	MaxPublished    = 512
	maxUFWComment   = 80
	maxUFWRuleBytes = 1 << 20
)

// FirewallRules is what can be read of ufw's configuration. The files that
// hold the rules are readable only by root, so the helper reads them.
type FirewallRules struct {
	// Enabled is ufw's own setting.
	Enabled bool `json:"enabled"`
	// DefaultIncoming is what happens to incoming traffic no rule
	// matches: "deny", "reject" or "allow", or "" if it cannot be read.
	DefaultIncoming string `json:"default_incoming"`
	// Rules are the owner's rules, IPv4 then IPv6, each in ufw's order.
	Rules []UFWRule `json:"rules"`
	// Published are the host ports Docker forwards to containers. Docker
	// handles them before ufw's rules are consulted, so those rules do
	// not apply to them. PublishedKnown is false when Docker was not
	// asked: the config does not use containers.
	Published      []PublishedPort `json:"published"`
	PublishedKnown bool            `json:"published_known"`
}

// UFWRule is one of the owner's ufw rules for incoming traffic.
type UFWRule struct {
	// Action is "allow", "limit" (allow, but not too often from one
	// address), "deny" or "reject".
	Action string `json:"action"`
	// Proto is "tcp", "udp", "any", or another protocol's name.
	Proto string `json:"proto"`
	// Ports is "any", one port, a range "a:b", or a list "a,b,c:d".
	Ports string `json:"ports"`
	// Src and Dst are address ranges. "0.0.0.0/0" or "::/0" is anywhere.
	Src string `json:"src"`
	Dst string `json:"dst"`
	// Interface limits the rule to traffic arriving on one interface.
	Interface string `json:"interface,omitempty"`
	V6        bool   `json:"v6"`
	// Comment is the owner's comment on the rule, if any.
	Comment string `json:"comment,omitempty"`
}

// PublishedPort is a host port Docker forwards to a container.
type PublishedPort struct {
	Proto string `json:"proto"`
	Port  int    `json:"port"`
	// IP is the host address it is published on; "" or a wildcard is
	// every address.
	IP string `json:"ip,omitempty"`
}

// PortFirewall says whom ufw lets reach one listening port.
type PortFirewall struct {
	// From lists who the rules let in. Empty means nobody, unless
	// Docker or BuiltIn says otherwise.
	From []FirewallSource `json:"from"`
	// Docker is true when Docker publishes the port, so that ufw's
	// rules do not apply to it at all.
	Docker bool `json:"docker,omitempty"`
	// BuiltIn names traffic that ufw's own fixed rules let in to this
	// port: "dhcp", "mdns", "ssdp", or "replies" for a socket that only
	// ever receives answers to what it sent.
	BuiltIn string `json:"built_in,omitempty"`
}

// FirewallSource is one kind of traffic the rules let in.
type FirewallSource struct {
	// Source is an address range; empty means anywhere.
	Source string `json:"source,omitempty"`
	// Interface is set when only traffic arriving on it is let in.
	Interface string `json:"interface,omitempty"`
	// Limited is true for a "limit" rule.
	Limited bool `json:"limited,omitempty"`
	// ByDefault is true when no rule matched and the default policy
	// lets traffic in.
	ByDefault bool `json:"by_default,omitempty"`
}

// Anyone reports whether anybody at all can reach the port, as far as ufw
// is concerned.
func (pf *PortFirewall) Anyone() bool {
	if pf == nil {
		return false
	}
	if pf.Docker {
		return true
	}
	for _, s := range pf.From {
		if s.Source == "" && s.Interface == "" {
			return true
		}
	}
	return false
}

// ParseUFWEnabled reads /etc/ufw/ufw.conf.
func ParseUFWEnabled(data []byte) bool {
	v, _ := shellValue(data, "ENABLED")
	return strings.EqualFold(v, "yes")
}

// ParseUFWDefaultIncoming reads DEFAULT_INPUT_POLICY from /etc/default/ufw.
func ParseUFWDefaultIncoming(data []byte) string {
	v, _ := shellValue(data, "DEFAULT_INPUT_POLICY")
	switch strings.ToUpper(v) {
	case "DROP":
		return "deny"
	case "REJECT":
		return "reject"
	case "ACCEPT":
		return "allow"
	}
	return ""
}

// shellValue finds NAME=value or NAME="value" in a file of shell
// assignments.
func shellValue(data []byte, name string) (string, bool) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != name {
			continue
		}
		return strings.Trim(strings.TrimSpace(v), `"'`), true
	}
	return "", false
}

// ParseUFWRules reads the rules ufw keeps in /etc/ufw/user.rules (v6
// false) or user6.rules (v6 true). Each rule is recorded there as a line
//
//	### tuple ### ACTION PROTO DPORT DST SPORT SRC [DAPP SAPP] DIRECTION [comment=HEX]
//
// Only rules for incoming traffic are kept; routing rules and rules for
// outgoing traffic say nothing about who can reach this machine. A line
// that cannot be read is skipped.
func ParseUFWRules(data []byte, v6 bool) []UFWRule {
	if len(data) > maxUFWRuleBytes {
		data = data[:maxUFWRuleBytes]
	}
	var out []UFWRule
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), 4096)
	for sc.Scan() && len(out) < MaxUFWRules {
		rest, ok := strings.CutPrefix(sc.Text(), "### tuple ### ")
		if !ok {
			continue
		}
		f := strings.Fields(rest)
		comment := ""
		if n := len(f); n > 0 && strings.HasPrefix(f[n-1], "comment=") {
			comment = decodeComment(strings.TrimPrefix(f[n-1], "comment="))
			f = f[:n-1]
		}
		if len(f) != 7 && len(f) != 9 {
			continue
		}
		action := f[0]
		// "allow_log" and "allow_log-all" are rules that also log.
		action, _, _ = strings.Cut(action, "_")
		switch action {
		case "allow", "limit", "deny", "reject":
		default:
			// Includes "route:allow" and the like: forwarding.
			continue
		}
		direction := f[len(f)-1]
		dir, iface, _ := strings.Cut(direction, "_")
		if dir != "in" {
			continue
		}
		if _, err := netip.ParsePrefix(f[3]); err != nil {
			continue
		}
		if _, err := netip.ParsePrefix(f[5]); err != nil {
			continue
		}
		if !validPorts(f[2]) {
			continue
		}
		out = append(out, UFWRule{Action: action, Proto: f[1], Ports: f[2], Dst: f[3], Src: f[5],
			Interface: Clean(iface), V6: v6, Comment: comment})
	}
	return out
}

// decodeComment turns ufw's hex-encoded comment into text fit to show.
func decodeComment(h string) string {
	b, err := hex.DecodeString(h)
	if err != nil {
		return ""
	}
	s := Clean(string(b))
	if len(s) > maxUFWComment {
		s = s[:maxUFWComment]
	}
	return s
}

func validPorts(s string) bool {
	if s == "any" {
		return true
	}
	for _, part := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(part, ":")
		if _, ok := portNumber(lo); !ok {
			return false
		}
		if isRange {
			if _, ok := portNumber(hi); !ok {
				return false
			}
		}
	}
	return true
}

func portNumber(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 1 && n <= 65535
}

func portMatches(ports string, port int) bool {
	if ports == "any" {
		return true
	}
	for _, part := range strings.Split(ports, ",") {
		lo, hi, isRange := strings.Cut(part, ":")
		a, _ := portNumber(lo)
		b := a
		if isRange {
			b, _ = portNumber(hi)
		}
		if port >= a && port <= b {
			return true
		}
	}
	return false
}

// Evaluate says whom the rules let reach p. dualStack is true for an IPv6
// wildcard socket that also takes IPv4 connections, which the caller
// judges by there being no IPv4 socket on the same port. It returns nil
// when the firewall has no say: ufw is off, or the port is loopback, which
// ufw always lets through.
func (f FirewallRules) Evaluate(p Port, dualStack bool) *PortFirewall {
	if !f.Enabled || p.Reach == ReachLocal {
		return nil
	}
	addr, err := netip.ParseAddr(p.Address)
	if err != nil {
		return nil
	}
	pf := &PortFirewall{From: []FirewallSource{}}
	if p.Outgoing {
		pf.BuiltIn = "replies"
		return pf
	}
	for _, pub := range f.Published {
		if pub.Proto == p.Proto && pub.Port == p.Port && (pub.IP == "" || addr.IsUnspecified() || isWildcard(pub.IP) || pub.IP == p.Address) {
			pf.Docker = true
			return pf
		}
	}
	v4 := addr.Is4() || (addr.IsUnspecified() && dualStack)
	v6 := addr.Is6()
	pf.BuiltIn = builtIn(p.Proto, p.Port, v4, v6)

	seen := map[FirewallSource]bool{}
	add := func(s FirewallSource) {
		if !seen[s] {
			seen[s] = true
			pf.From = append(pf.From, s)
		}
	}
	for _, family := range []bool{false, true} {
		if (family && !v6) || (!family && !v4) {
			continue
		}
		stopped := false
		var denied []UFWRule
		for _, r := range f.Rules {
			if r.V6 != family || !f.ruleApplies(r, p, addr) {
				continue
			}
			src := netip.MustParsePrefix(r.Src)
			anywhere := src.Bits() == 0
			if r.Action == "deny" || r.Action == "reject" {
				if anywhere && r.Interface == "" {
					stopped = true
					break
				}
				denied = append(denied, r)
				continue
			}
			if coveredByDeny(denied, src, r.Interface) {
				continue
			}
			s := FirewallSource{Interface: r.Interface, Limited: r.Action == "limit"}
			if !anywhere {
				s.Source = src.String()
			}
			add(s)
			if anywhere && r.Interface == "" {
				stopped = true
				break
			}
		}
		if !stopped && f.DefaultIncoming == "allow" {
			add(FirewallSource{ByDefault: true})
		}
	}
	return pf
}

func isWildcard(ip string) bool { return ip == "0.0.0.0" || ip == "::" }

// ruleApplies reports whether a rule concerns traffic to p, apart from its
// source.
func (f FirewallRules) ruleApplies(r UFWRule, p Port, addr netip.Addr) bool {
	if r.Proto != "any" && r.Proto != p.Proto {
		return false
	}
	if !portMatches(r.Ports, p.Port) {
		return false
	}
	dst := netip.MustParsePrefix(r.Dst)
	if dst.Bits() != 0 && !addr.IsUnspecified() && !dst.Contains(addr) {
		return false
	}
	// A rule for one interface reaches a socket on every interface, or
	// one on that interface's own address.
	if r.Interface != "" && p.Interface != "" && r.Interface != p.Interface {
		return false
	}
	return true
}

// coveredByDeny reports whether an earlier deny already decided all of the
// traffic a later allow would let in: ufw takes the first rule that
// matches.
func coveredByDeny(denied []UFWRule, src netip.Prefix, iface string) bool {
	for _, d := range denied {
		dp := netip.MustParsePrefix(d.Src)
		if (d.Interface == "" || d.Interface == iface) && dp.Bits() <= src.Bits() && dp.Contains(src.Addr()) {
			return true
		}
	}
	return false
}

// builtIn names what ufw's fixed rules, in before.rules and before6.rules,
// accept on a port whatever the owner's rules say.
func builtIn(proto string, port int, v4, v6 bool) string {
	if proto != "udp" {
		return ""
	}
	switch {
	case port == 68 && v4, port == 546 && v6:
		return "dhcp"
	case port == 5353:
		return "mdns"
	case port == 1900 && v4:
		return "ssdp"
	}
	return ""
}
