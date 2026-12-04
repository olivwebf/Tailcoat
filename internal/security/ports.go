package security

import (
	"bufio"
	"encoding/hex"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// MaxPorts bounds how many listening ports are reported.
const MaxPorts = 200

// Port is one listening socket.
type Port struct {
	// Proto is "tcp" or "udp".
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	// User is who owns the socket, by name if the name can be found and
	// otherwise by number.
	User string `json:"user"`
	// Exposed is true if the socket listens on an address other machines
	// can reach: anything but loopback. Whether a firewall stands in the
	// way is a separate matter.
	Exposed bool `json:"exposed"`
	// Reach says from where the address can be reached; see the Reach
	// constants. Interface is the network interface that holds the
	// address, when it is one interface's.
	Reach     string `json:"reach"`
	Interface string `json:"interface,omitempty"`
	// Outgoing marks a UDP socket that is almost certainly a program's
	// own outgoing traffic, not a service: bound to one address, on a
	// port from the range the kernel hands out to such sockets.
	Outgoing bool `json:"outgoing,omitempty"`
	// Firewall says whom ufw lets reach the port, when its rules can be
	// read and it has a say.
	Firewall *PortFirewall `json:"firewall,omitempty"`
}

// Where a listening socket can be reached from. A firewall may block any
// of them but local.
const (
	// ReachAll: a wildcard address, every interface and network.
	ReachAll = "all"
	// ReachNetwork: an address on one ordinary interface, such as the LAN.
	ReachNetwork = "network"
	// ReachTailnet: an address on Tailscale's interface.
	ReachTailnet = "tailnet"
	// ReachContainers: an address on a bridge for containers or virtual
	// machines on this server.
	ReachContainers = "containers"
	// ReachLink: a link-local address, reachable only on its own segment.
	ReachLink = "link"
	// ReachLocal: loopback, this machine alone.
	ReachLocal = "local"
)

// reachRank orders the kinds of reach, widest first.
var reachRank = map[string]int{ReachAll: 0, ReachNetwork: 1, ReachLink: 2, ReachTailnet: 3, ReachContainers: 4, ReachLocal: 5}

// bridgePrefixes start the names of interfaces that connect containers or
// virtual machines to this server: Docker, Podman and CNI, libvirt, LXD
// and Incus.
var bridgePrefixes = []string{"docker", "br-", "veth", "cni", "podman", "virbr", "lxdbr", "incusbr"}

// classify decides a socket's reach. ifaces maps each address the
// machine holds to its interface's name. ephemeral is the kernel's range
// of ports for outgoing sockets.
func classify(proto string, addr netip.AddrPort, ifaces map[netip.Addr]string, ephemeral [2]int) (reach, iface string, outgoing bool) {
	ip := addr.Addr()
	switch {
	case ip.IsLoopback():
		return ReachLocal, "", false
	case ip.IsUnspecified():
		return ReachAll, "", false
	}
	iface = ifaces[ip]
	switch {
	case strings.HasPrefix(iface, "tailscale"):
		reach = ReachTailnet
	case hasAnyPrefix(iface, bridgePrefixes):
		reach = ReachContainers
	case ip.IsLinkLocalUnicast():
		reach = ReachLink
	default:
		reach = ReachNetwork
	}
	port := int(addr.Port())
	outgoing = proto == "udp" && port >= ephemeral[0] && port <= ephemeral[1]
	return reach, iface, outgoing
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if s != "" && strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// DefaultEphemeral is Linux's default range of ports for outgoing sockets,
// used when the kernel's own setting cannot be read.
var DefaultEphemeral = [2]int{32768, 60999}

// parseEphemeral reads /proc/sys/net/ipv4/ip_local_port_range: two numbers.
func parseEphemeral(data []byte) ([2]int, bool) {
	f := strings.Fields(string(data))
	if len(f) != 2 {
		return [2]int{}, false
	}
	lo, err1 := strconv.Atoi(f[0])
	hi, err2 := strconv.Atoi(f[1])
	if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
		return [2]int{}, false
	}
	return [2]int{lo, hi}, true
}

// socket is one line of the kernel's socket table that is listening.
type socket struct {
	addr netip.AddrPort
	uid  uint32
}

// maxSocketLines bounds how much of one of the kernel's socket tables is
// read. A busy server's table holds every connection, not only listeners.
const maxSocketLines = 200_000

// ParseSockets reads /proc/net/tcp, tcp6, udp or udp6 and returns the
// sockets in the given state: "0A" is a listening TCP socket, "07" a UDP
// socket that is bound and not connected. truncated is true if some were
// left out.
//
// Sockets that can be reached from outside are kept ahead of ones bound to
// the loopback address, each up to its own limit. Any local user can open
// hundreds of loopback listeners; counted together, those could push a
// listener that is exposed to the network off the end of the list, and the
// list exists to show exactly that one.
func ParseSockets(r io.Reader, state string) (out []socket, truncated bool) {
	exposed, local := 0, 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 4096)
	lines := 0
	for sc.Scan() {
		if lines++; lines > maxSocketLines {
			truncated = true
			break
		}
		f := strings.Fields(sc.Text())
		// sl local rem st tx:rx tr:when retrnsmt uid timeout inode ...
		if len(f) < 10 || f[3] != state {
			continue
		}
		addr, ok := parseKernelAddr(f[1])
		if !ok {
			continue
		}
		uid, err := strconv.ParseUint(f[7], 10, 32)
		if err != nil {
			continue
		}
		count := &exposed
		if addr.Addr().IsLoopback() {
			count = &local
		}
		if *count >= 4*MaxPorts {
			truncated = true
			continue
		}
		*count++
		out = append(out, socket{addr: addr, uid: uint32(uid)})
	}
	if sc.Err() != nil {
		// A line too long to be one of the kernel's: the rest is unread.
		truncated = true
	}
	return out, truncated
}

// parseKernelAddr reads an address as the kernel prints it in /proc/net:
// "0100007F:1F90" for IPv4, with the bytes of the address in reverse, and
// 32 hex digits for IPv6, as four words each with its bytes in reverse.
func parseKernelAddr(s string) (netip.AddrPort, bool) {
	host, portHex, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil || port == 0 {
		return netip.AddrPort{}, false
	}
	raw, err := hex.DecodeString(host)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.AddrPort{}, false
	}
	for i := 0; i+4 <= len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	addr, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), true
}

// portsFrom turns sockets into the reported list: one entry per protocol,
// address and port, with the owner's name looked up and the reach decided.
func portsFrom(proto string, sockets []socket, userName func(uid uint32) string, ifaces map[netip.Addr]string, ephemeral [2]int) []Port {
	seen := map[netip.AddrPort]bool{}
	var out []Port
	for _, s := range sockets {
		if seen[s.addr] {
			continue
		}
		seen[s.addr] = true
		reach, iface, outgoing := classify(proto, s.addr, ifaces, ephemeral)
		out = append(out, Port{Proto: proto, Address: s.addr.Addr().String(), Port: int(s.addr.Port()),
			User: userName(s.uid), Exposed: !s.addr.Addr().IsLoopback(), Reach: reach, Interface: iface, Outgoing: outgoing})
	}
	return out
}

func sortPorts(ports []Port) {
	sort.Slice(ports, func(i, j int) bool {
		a, b := ports[i], ports[j]
		// Widest reach first, so loopback comes last; within a reach,
		// services before outgoing sockets.
		switch {
		case reachRank[a.Reach] != reachRank[b.Reach]:
			return reachRank[a.Reach] < reachRank[b.Reach]
		case a.Outgoing != b.Outgoing:
			return !a.Outgoing
		case a.Port != b.Port:
			return a.Port < b.Port
		case a.Proto != b.Proto:
			return a.Proto < b.Proto
		}
		return a.Address < b.Address
	})
}
