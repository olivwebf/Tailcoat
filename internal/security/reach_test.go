package security

import (
	"net/netip"
	"testing"
)

// The cases are the sockets of a real media server: Plex and SSH on every
// interface, Tailscale's own listeners, Docker's bridge, a Wi-Fi DHCP
// client, and programs' outgoing UDP sockets.
func TestClassify(t *testing.T) {
	ifaces := map[netip.Addr]string{
		netip.MustParseAddr("10.0.0.20"):                 "wlp3s0",
		netip.MustParseAddr("fe80::1c2d:3eff:fe4f:5a6b"): "wlp3s0",
		netip.MustParseAddr("100.64.0.5"):                "tailscale0",
		netip.MustParseAddr("fd7a:115c:a1e0::5"):         "tailscale0",
		netip.MustParseAddr("172.17.0.1"):                "docker0",
		netip.MustParseAddr("172.18.0.1"):                "br-3f2a9c1d7e01",
		netip.MustParseAddr("192.168.122.1"):             "virbr0",
		netip.MustParseAddr("169.254.10.1"):              "eth1",
		netip.MustParseAddr("2001:db8::5"):               "eth0",
	}
	cases := []struct {
		proto, addr  string
		reach, iface string
		outgoing     bool
	}{
		{"tcp", "0.0.0.0:22", ReachAll, "", false},
		{"tcp", "[::]:22", ReachAll, "", false},
		{"udp", "0.0.0.0:32410", ReachAll, "", false},
		// Tailscale's WireGuard port is in the ephemeral range, but on
		// every interface: a service.
		{"udp", "0.0.0.0:41641", ReachAll, "", false},
		{"tcp", "100.64.0.5:7443", ReachTailnet, "tailscale0", false},
		{"tcp", "[fd7a:115c:a1e0::5]:36467", ReachTailnet, "tailscale0", false},
		// A TCP listener in the ephemeral range is still a listener.
		{"tcp", "100.64.0.5:37982", ReachTailnet, "tailscale0", false},
		{"udp", "172.17.0.1:47623", ReachContainers, "docker0", true},
		{"tcp", "172.18.0.1:8080", ReachContainers, "br-3f2a9c1d7e01", false},
		{"tcp", "192.168.122.1:53", ReachContainers, "virbr0", false},
		{"udp", "10.0.0.20:68", ReachNetwork, "wlp3s0", false},
		{"udp", "10.0.0.20:33602", ReachNetwork, "wlp3s0", true},
		{"udp", "[fe80::1c2d:3eff:fe4f:5a6b]:546", ReachLink, "wlp3s0", false},
		{"tcp", "169.254.10.1:80", ReachLink, "eth1", false},
		{"tcp", "[2001:db8::5]:443", ReachNetwork, "eth0", false},
		// An address no interface holds, as with IP_FREEBIND.
		{"tcp", "203.0.113.9:443", ReachNetwork, "", false},
		{"tcp", "127.0.0.1:32401", ReachLocal, "", false},
		{"udp", "127.0.0.1:51171", ReachLocal, "", false},
		{"udp", "[::1]:323", ReachLocal, "", false},
	}
	for _, c := range cases {
		reach, iface, outgoing := classify(c.proto, netip.MustParseAddrPort(c.addr), ifaces, DefaultEphemeral)
		if reach != c.reach || iface != c.iface || outgoing != c.outgoing {
			t.Errorf("%s %s = %q %q outgoing=%v, want %q %q outgoing=%v", c.proto, c.addr, reach, iface, outgoing, c.reach, c.iface, c.outgoing)
		}
	}
	// With no interfaces known, nothing is called a tailnet or a bridge.
	if reach, _, _ := classify("tcp", netip.MustParseAddrPort("100.64.0.5:7443"), nil, DefaultEphemeral); reach != ReachNetwork {
		t.Errorf("unknown interface: %q", reach)
	}
}

func TestParseEphemeral(t *testing.T) {
	if got, ok := parseEphemeral([]byte("32768\t60999\n")); !ok || got != [2]int{32768, 60999} {
		t.Errorf("default = %v %v", got, ok)
	}
	for _, bad := range []string{"", "32768", "a b", "0 100", "60999 32768", "1 70000", "1 2 3"} {
		if _, ok := parseEphemeral([]byte(bad)); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestSortPortsByReach(t *testing.T) {
	ports := []Port{
		{Proto: "udp", Port: 33602, Reach: ReachNetwork, Outgoing: true},
		{Proto: "tcp", Port: 53, Reach: ReachLocal},
		{Proto: "tcp", Port: 7443, Reach: ReachTailnet},
		{Proto: "udp", Port: 47623, Reach: ReachContainers, Outgoing: true},
		{Proto: "tcp", Port: 32400, Reach: ReachAll},
		{Proto: "udp", Port: 68, Reach: ReachNetwork},
		{Proto: "tcp", Port: 22, Reach: ReachAll},
		{Proto: "udp", Port: 546, Reach: ReachLink},
	}
	sortPorts(ports)
	want := []int{22, 32400, 68, 33602, 546, 7443, 47623, 53}
	for i, p := range ports {
		if p.Port != want[i] {
			t.Fatalf("order = %+v", ports)
		}
	}
}
