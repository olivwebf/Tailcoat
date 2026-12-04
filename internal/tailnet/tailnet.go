// Package tailnet makes the agent reachable from the owner's tailnet and from
// nowhere else, and says who on the tailnet each request came from.
//
// Three things together keep everything else out:
//
//   - The listener is bound to the machine's Tailscale address and tied to
//     Tailscale's interface with SO_BINDTODEVICE, so the kernel hands it
//     only connections that arrived through that interface. A packet sent
//     to the Tailscale address from the LAN is not delivered to it.
//   - Every connection's source must be a Tailscale address, and tailscaled
//     must recognise it as a device on the tailnet. Anything else is closed
//     before TLS completes.
//   - TLS uses the machine's own *.ts.net certificate and answers only that
//     name, and every request must name it in its Host header. A page on
//     some other domain that resolves to this address cannot be served.
//
// Who asked comes from tailscaled itself ("whois"), never from anything the
// client sends.
package tailnet

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

// DefaultSocket is where tailscaled listens for local requests on Linux.
const DefaultSocket = "/var/run/tailscale/tailscaled.sock"

// DefaultInterface is the network interface tailscaled creates on Linux.
const DefaultInterface = "tailscale0"

var (
	tailnetV4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnetV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// IsTailscaleAddr reports whether a is in the ranges Tailscale gives out.
// Being in them proves nothing on its own; tailscaled has the last word.
func IsTailscaleAddr(a netip.Addr) bool {
	a = a.Unmap()
	return tailnetV4.Contains(a) || tailnetV6.Contains(a)
}

// ErrUnknownPeer means tailscaled does not know the address as a device on
// the tailnet.
var ErrUnknownPeer = errors.New("not a device on the tailnet")

// ErrCertDenied means tailscaled will not hand this user the certificate.
var ErrCertDenied = errors.New("tailscaled refused to give this user the certificate: set TS_PERMIT_CERT_UID=tailcoat in /etc/default/tailscaled and restart tailscaled")

// CertTimeout is how long a caller should allow CertPair. A machine's first
// certificate is issued while the request waits, which involves a DNS
// challenge and can take a minute or more. If the request is given up
// early, tailscaled abandons the order, and asking again starts another;
// enough of those and the certificate authority stops answering for a
// while.
const CertTimeout = 5 * time.Minute

// Client asks the local tailscaled questions over its socket.
type Client struct {
	socket string
	// http answers quick questions and gives up after half a minute.
	http *http.Client
	// slow has no time limit of its own: the caller's context sets it.
	// Only the certificate is fetched through it.
	slow *http.Client
}

// NewClient returns a client for the tailscaled socket at path.
func NewClient(path string) *Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
		// Never a proxy: this is a local socket.
		Proxy:        nil,
		MaxIdleConns: 4,
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{
		socket: path,
		http:   &http.Client{Timeout: 30 * time.Second, Transport: transport, CheckRedirect: noRedirect},
		slow:   &http.Client{Transport: transport, CheckRedirect: noRedirect},
	}
}

// get fetches a LocalAPI path and returns its body, read up to limit bytes.
func (c *Client) get(ctx context.Context, path string, limit int64) ([]byte, int, error) {
	return c.getWith(ctx, c.http, path, limit)
}

func (c *Client) getWith(ctx context.Context, client *http.Client, path string, limit int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-tailscaled.sock"+path, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("tailscaled is not reachable at %s: %w", c.socket, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, resp.StatusCode, err
	}
	if int64(len(body)) > limit {
		return nil, resp.StatusCode, errors.New("tailscaled's answer is too large")
	}
	return body, resp.StatusCode, nil
}

// Self is this machine as the tailnet sees it.
type Self struct {
	// Running is true when tailscaled is logged in and connected.
	Running bool
	// DNSName is the machine's name on the tailnet, such as
	// server.tail1234.ts.net, lower case and without the final dot.
	DNSName string
	// IPs are the machine's Tailscale addresses.
	IPs []netip.Addr
	// CertDomains are the names a certificate can be had for. Empty
	// means HTTPS certificates are not enabled for the tailnet.
	CertDomains []string
}

// Self asks tailscaled about this machine.
func (c *Client) Self(ctx context.Context) (Self, error) {
	body, code, err := c.get(ctx, "/localapi/v0/status?peers=false", 4<<20)
	if err != nil {
		return Self{}, err
	}
	if code != http.StatusOK {
		return Self{}, fmt.Errorf("tailscaled answered %d to a status request", code)
	}
	var st struct {
		BackendState string
		TailscaleIPs []netip.Addr
		Self         *struct {
			DNSName      string
			TailscaleIPs []netip.Addr
		}
		CertDomains []string
	}
	if err := json.Unmarshal(body, &st); err != nil {
		return Self{}, fmt.Errorf("tailscaled's status could not be read: %w", err)
	}
	s := Self{Running: st.BackendState == "Running", IPs: st.TailscaleIPs}
	if st.Self != nil {
		s.DNSName = strings.ToLower(strings.TrimSuffix(st.Self.DNSName, "."))
		if len(s.IPs) == 0 {
			s.IPs = st.Self.TailscaleIPs
		}
	}
	for _, d := range st.CertDomains {
		s.CertDomains = append(s.CertDomains, strings.ToLower(strings.TrimSuffix(d, ".")))
	}
	// Keep only addresses that really are Tailscale's.
	ips := s.IPs[:0]
	for _, ip := range s.IPs {
		if IsTailscaleAddr(ip) {
			ips = append(ips, ip.Unmap())
		}
	}
	s.IPs = ips
	return s, nil
}

// Peer is who a connection came from.
type Peer struct {
	// IP is the peer's Tailscale address.
	IP netip.Addr
	// ID is tailscaled's own name for the device, the same whichever of
	// its addresses it connects from. It is for counting, not for show.
	ID string
	// Login is the Tailscale account, such as alice@example.com. A
	// tagged device belongs to no one and has none.
	Login string
	// Name is the account's display name.
	Name string
	// Node is the device's name on the tailnet.
	Node string
	// Tagged is true for a tagged device, such as a server.
	Tagged bool
}

// WhoIs asks tailscaled who has the address. It returns ErrUnknownPeer if
// the address is not a device on the tailnet.
func (c *Client) WhoIs(ctx context.Context, addr netip.AddrPort) (Peer, error) {
	ip := addr.Addr().Unmap()
	if !IsTailscaleAddr(ip) {
		return Peer{}, ErrUnknownPeer
	}
	body, code, err := c.get(ctx, "/localapi/v0/whois?addr="+url.QueryEscape(netip.AddrPortFrom(ip, addr.Port()).String()), 1<<20)
	if err != nil {
		return Peer{}, err
	}
	if code == http.StatusNotFound {
		return Peer{}, ErrUnknownPeer
	}
	if code != http.StatusOK {
		return Peer{}, fmt.Errorf("tailscaled answered %d to a whois request", code)
	}
	var w struct {
		Node *struct {
			StableID     string
			Name         string
			ComputedName string
			Tags         []string
		}
		UserProfile *struct {
			LoginName   string
			DisplayName string
		}
	}
	if err := json.Unmarshal(body, &w); err != nil {
		return Peer{}, fmt.Errorf("tailscaled's whois answer could not be read: %w", err)
	}
	if w.Node == nil {
		return Peer{}, ErrUnknownPeer
	}
	p := Peer{IP: ip, Tagged: len(w.Node.Tags) > 0}
	if id := Clean(w.Node.StableID); len(id) <= 64 {
		p.ID = id
	}
	p.Node = Clean(w.Node.ComputedName)
	if p.Node == "" {
		name := strings.TrimSuffix(w.Node.Name, ".")
		if i := strings.IndexByte(name, '.'); i > 0 {
			name = name[:i]
		}
		p.Node = Clean(name)
	}
	if w.UserProfile != nil && !p.Tagged {
		p.Login, p.Name = Clean(w.UserProfile.LoginName), Clean(w.UserProfile.DisplayName)
	}
	return p, nil
}

// CertPair fetches the certificate and key for domain from tailscaled. It
// needs tailscaled to permit this user, with TS_PERMIT_CERT_UID; without
// that it returns ErrCertDenied. The request has no time limit but ctx's:
// give it CertTimeout.
func (c *Client) CertPair(ctx context.Context, domain string) (tls.Certificate, error) {
	body, code, err := c.getWith(ctx, c.slow, "/localapi/v0/cert/"+url.PathEscape(domain)+"?type=pair", 1<<20)
	if err != nil {
		return tls.Certificate{}, err
	}
	switch {
	case code == http.StatusForbidden:
		return tls.Certificate{}, ErrCertDenied
	case code == http.StatusTooManyRequests:
		return tls.Certificate{}, fmt.Errorf("the certificate authority is limiting how often a certificate for %s may be asked for; it will be tried again later", domain)
	case code != http.StatusOK:
		return tls.Certificate{}, fmt.Errorf("tailscaled could not supply a certificate for %s (answer %d); are HTTPS certificates enabled for the tailnet?", domain, code)
	}
	var certPEM, keyPEM []byte
	for rest := body; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch {
		case block.Type == "CERTIFICATE":
			certPEM = append(certPEM, pem.EncodeToMemory(block)...)
		case strings.HasSuffix(block.Type, "PRIVATE KEY"):
			keyPEM = pem.EncodeToMemory(block)
		}
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, errors.New("tailscaled's certificate could not be used")
	}
	// The leaf is parsed here: under this module's Go version,
	// X509KeyPair leaves it unset.
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, errors.New("tailscaled's certificate could not be used")
	}
	cert.Leaf = leaf
	if err := leaf.VerifyHostname(domain); err != nil {
		return tls.Certificate{}, fmt.Errorf("tailscaled's certificate is not for %s", domain)
	}
	return cert, nil
}

// Listen opens a TCP listener on addr:port that the kernel serves only from
// the interface iface. It accepts only connections whose source is a
// Tailscale address; anything else is closed at once.
func Listen(ctx context.Context, addr netip.Addr, port int, iface string) (net.Listener, error) {
	if !IsTailscaleAddr(addr) {
		return nil, fmt.Errorf("%s is not a Tailscale address", addr)
	}
	if err := interfaceHas(iface, addr); err != nil {
		return nil, err
	}
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			var bindErr error
			if err := c.Control(func(fd uintptr) {
				bindErr = syscall.BindToDevice(int(fd), iface)
			}); err != nil {
				return err
			}
			if bindErr != nil {
				return fmt.Errorf("cannot tie the listener to %s: %w", iface, bindErr)
			}
			return nil
		},
	}
	ln, err := lc.Listen(ctx, "tcp", netip.AddrPortFrom(addr, uint16(port)).String())
	if err != nil {
		return nil, err
	}
	return &tailnetListener{Listener: ln, iface: iface, index: ifc.Index, addr: addr}, nil
}

// StillBound reports whether a listener from Listen can still be reached:
// its interface is the same one it was tied to, and still holds its
// address. When tailscaled restarts, the interface can be made anew, and a
// listener tied to the old one hears nothing.
func StillBound(ln net.Listener) error {
	l, ok := ln.(*tailnetListener)
	if !ok {
		return errors.New("not a tailnet listener")
	}
	ifc, err := net.InterfaceByName(l.iface)
	if err != nil {
		return fmt.Errorf("%s is gone", l.iface)
	}
	if ifc.Index != l.index {
		return fmt.Errorf("%s was made anew", l.iface)
	}
	return interfaceHas(l.iface, l.addr)
}

// interfaceHas checks that iface exists and holds addr. If Tailscale runs in
// userspace mode, or under another interface name, there is nothing to tie
// the listener to, and the agent says so instead of listening anywhere else.
func interfaceHas(iface string, addr netip.Addr) error {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		// Looking up an interface needs a netlink socket. Report a sandbox
		// that forbids one as such, not as a missing interface.
		if errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			return fmt.Errorf("cannot look up the %s interface (%w); if the agent runs under systemd, RestrictAddressFamilies= must include AF_NETLINK", iface, err)
		}
		return fmt.Errorf("there is no %s interface; is Tailscale running, and not in userspace networking mode? (%w)", iface, err)
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return fmt.Errorf("cannot read the addresses of %s: %w", iface, err)
	}
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Unmap() == addr.Unmap() {
			return nil
		}
	}
	return fmt.Errorf("%s does not hold %s", iface, addr)
}

type tailnetListener struct {
	net.Listener
	iface string
	index int
	addr  netip.Addr

	mu      sync.Mutex
	open    int
	perAddr map[netip.Addr]int
}

// How many connections are held open at once, in all and from one address.
// A page keeps a handful; without a bound, one device on the tailnet could
// open them until the agent had no file descriptors left to serve anyone
// else, or to read anything with.
const (
	maxConns        = 512
	maxConnsPerAddr = 48
)

// admit counts a connection from addr in, if there is room for it.
func (l *tailnetListener) admit(addr netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open >= maxConns || l.perAddr[addr] >= maxConnsPerAddr {
		return false
	}
	if l.perAddr == nil {
		l.perAddr = make(map[netip.Addr]int)
	}
	l.open++
	l.perAddr[addr]++
	return true
}

func (l *tailnetListener) left(addr netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open--
	if l.perAddr[addr]--; l.perAddr[addr] <= 0 {
		delete(l.perAddr, addr)
	}
}

// countedConn tells its listener when it is closed, once.
type countedConn struct {
	net.Conn
	once sync.Once
	done func()
}

func (c *countedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.done)
	return err
}

// Accept returns the next connection from another device's Tailscale
// address. One from any other address could only arrive through a
// misrouting, and is closed. So is one over the limits above.
//
// So is one from this machine itself. A local process that connects to the
// machine's own Tailscale address comes from that address, and tailscaled
// would name the machine as the device asking: any user on the server, or
// a web application it hosts, could then press the page's buttons. The page
// is for the owner's other devices.
func (l *tailnetListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
		if err == nil && IsTailscaleAddr(ap.Addr()) && !thisMachine(ap.Addr(), localAddrs()) {
			if addr := ap.Addr().Unmap(); l.admit(addr) {
				return &countedConn{Conn: c, done: func() { l.left(addr) }}, nil
			}
		}
		c.Close()
	}
}

// localAddrs returns every address on this machine's interfaces. If they
// cannot be read, it returns nil and thisMachine refuses everyone.
func localAddrs() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out
}

// thisMachine reports whether ip belongs to this machine, as far as local
// says. A nil list means the machine's addresses are not known, and then
// every connection is taken to be local.
func thisMachine(ip netip.Addr, local []netip.Addr) bool {
	if local == nil {
		return true
	}
	ip = ip.Unmap()
	for _, a := range local {
		if a == ip {
			return true
		}
	}
	return ip.IsLoopback()
}

// Clean makes text from tailscaled fit to show and record: control,
// formatting and line-breaking characters are dropped and it is cut to 128
// bytes. Names come from whoever set up an account or a device.
func Clean(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > 128 {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// hostPort returns the Host header a browser sends for domain and port.
func hostPort(domain string, port int) string {
	if port == 443 {
		return domain
	}
	return domain + ":" + strconv.Itoa(port)
}
