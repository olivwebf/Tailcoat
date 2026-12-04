package tailnet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const domain = "server.tail1234.ts.net"

// fakeTailscaled answers the LocalAPI requests the agent makes.
type fakeTailscaled struct {
	mu        sync.Mutex
	peers     map[string]string // IP → whois JSON
	certCode  int
	certBody  []byte
	certDelay time.Duration
	asked     []string
}

func (f *fakeTailscaled) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, r.URL.RequestURI())
	switch {
	case r.URL.Path == "/localapi/v0/status":
		io.WriteString(w, `{"BackendState":"Running","TailscaleIPs":["100.101.102.103","fd7a:115c:a1e0::1","192.168.1.5"],
			"Self":{"DNSName":"Server.tail1234.ts.net.","TailscaleIPs":["100.101.102.103"]},"CertDomains":["server.tail1234.ts.net"]}`)
	case r.URL.Path == "/localapi/v0/whois":
		ap, err := netip.ParseAddrPort(r.URL.Query().Get("addr"))
		if err != nil {
			http.Error(w, "bad addr", 400)
			return
		}
		body, ok := f.peers[ap.Addr().String()]
		if !ok {
			http.Error(w, "no match for IP:port", http.StatusNotFound)
			return
		}
		io.WriteString(w, body)
	case strings.HasPrefix(r.URL.Path, "/localapi/v0/cert/"):
		time.Sleep(f.certDelay)
		if f.certCode != 0 {
			http.Error(w, "cert access denied", f.certCode)
			return
		}
		w.Write(f.certBody)
	default:
		http.NotFound(w, r)
	}
}

func startTailscaled(t *testing.T, f *fakeTailscaled) *Client {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tailscaled.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return NewClient(path)
}

const alice = `{"Node":{"Name":"laptop.tail1234.ts.net.","ComputedName":"laptop","Tags":null},
	"UserProfile":{"LoginName":"alice@example.com","DisplayName":"Alice"}}`

func TestSelf(t *testing.T) {
	c := startTailscaled(t, &fakeTailscaled{})
	s, err := c.Self(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !s.Running || s.DNSName != domain || len(s.CertDomains) != 1 {
		t.Errorf("self = %+v", s)
	}
	// An address outside Tailscale's ranges is never taken as one of its own.
	if len(s.IPs) != 2 || s.IPs[0].String() != "100.101.102.103" || s.IPs[1].String() != "fd7a:115c:a1e0::1" {
		t.Errorf("addresses = %v", s.IPs)
	}
}

func TestWhoIs(t *testing.T) {
	f := &fakeTailscaled{peers: map[string]string{
		"100.64.0.7": alice,
		"100.64.0.8": `{"Node":{"Name":"ci.tail1234.ts.net.","ComputedName":"ci","Tags":["tag:server"]},
			"UserProfile":{"LoginName":"tagged-devices","DisplayName":"Tagged Devices"}}`,
		"100.64.0.9": `{"Node":{"Name":"evil‮ box.tail1234.ts.net.","ComputedName":""},
			"UserProfile":{"LoginName":"bob\n\u001b[2J@example.com","DisplayName":"Bob"}}`,
	}}
	c := startTailscaled(t, f)
	ctx := context.Background()

	p, err := c.WhoIs(ctx, netip.MustParseAddrPort("100.64.0.7:51000"))
	if err != nil || p.Login != "alice@example.com" || p.Node != "laptop" || p.Name != "Alice" || p.Tagged {
		t.Errorf("alice = %+v, %v", p, err)
	}
	// A tagged device belongs to no one.
	p, err = c.WhoIs(ctx, netip.MustParseAddrPort("100.64.0.8:1"))
	if err != nil || p.Login != "" || !p.Tagged || p.Node != "ci" {
		t.Errorf("tagged = %+v, %v", p, err)
	}
	// Names are shown, so they are cleaned.
	p, err = c.WhoIs(ctx, netip.MustParseAddrPort("100.64.0.9:1"))
	if err != nil || strings.ContainsAny(p.Login+p.Node, "\n\x1b‮ ") {
		t.Errorf("hostile names = %q, %q, %v", p.Login, p.Node, err)
	}
	// An address tailscaled does not know.
	if _, err := c.WhoIs(ctx, netip.MustParseAddrPort("100.64.0.99:1")); !errors.Is(err, ErrUnknownPeer) {
		t.Errorf("unknown = %v", err)
	}
	// An address outside the ranges is refused without asking.
	f.mu.Lock()
	before := len(f.asked)
	f.mu.Unlock()
	for _, a := range []string{"192.168.1.20:1", "127.0.0.1:1", "[::1]:1", "8.8.8.8:1"} {
		if _, err := c.WhoIs(ctx, netip.MustParseAddrPort(a)); !errors.Is(err, ErrUnknownPeer) {
			t.Errorf("%s = %v", a, err)
		}
	}
	f.mu.Lock()
	if len(f.asked) != before {
		t.Error("tailscaled was asked about an address outside Tailscale's ranges")
	}
	f.mu.Unlock()
	// A mapped IPv4 address is the same address.
	if p, err := c.WhoIs(ctx, netip.MustParseAddrPort("[::ffff:100.64.0.7]:1")); err != nil || p.Login != "alice@example.com" {
		t.Errorf("mapped = %+v, %v", p, err)
	}
}

func TestWhoIsWithTailscaledDown(t *testing.T) {
	c := NewClient(filepath.Join(t.TempDir(), "absent.sock"))
	if _, err := c.WhoIs(context.Background(), netip.MustParseAddrPort("100.64.0.7:1")); err == nil || errors.Is(err, ErrUnknownPeer) {
		t.Errorf("err = %v", err)
	}
}

func selfSigned(t *testing.T, name string) (certPEM, keyPEM []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder})
}

func TestCertPair(t *testing.T) {
	certPEM, keyPEM := selfSigned(t, domain)
	// tailscaled sends the key first, then the chain.
	f := &fakeTailscaled{certBody: append(append([]byte{}, keyPEM...), certPEM...)}
	c := startTailscaled(t, f)
	cert, err := c.CertPair(context.Background(), domain)
	if err != nil || cert.Leaf == nil || cert.Leaf.Subject.CommonName != domain {
		t.Fatalf("cert = %v", err)
	}
	// A certificate for another name is not used.
	if _, err := c.CertPair(context.Background(), "other.tail1234.ts.net"); err == nil {
		t.Error("a certificate for another name was accepted")
	}
	// Not permitted: the message says what to change.
	f.certCode = http.StatusForbidden
	if _, err := c.CertPair(context.Background(), domain); !errors.Is(err, ErrCertDenied) || !strings.Contains(err.Error(), "TS_PERMIT_CERT_UID") {
		t.Errorf("forbidden = %v", err)
	}
	f.certCode = http.StatusTooManyRequests
	if _, err := c.CertPair(context.Background(), domain); err == nil || errors.Is(err, ErrCertDenied) || !strings.Contains(err.Error(), "limiting") {
		t.Errorf("rate limited = %v", err)
	}
	f.certCode = 500
	if _, err := c.CertPair(context.Background(), domain); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Errorf("failure = %v", err)
	}
	f.certCode, f.certBody = 0, []byte("garbage")
	if _, err := c.CertPair(context.Background(), domain); err == nil {
		t.Error("garbage was taken as a certificate")
	}
}

// A first certificate takes tailscaled a while to issue. The limit on quick
// questions must not cut that short, or the order is abandoned and started
// again on every try.
func TestCertPairOutlastsTheQuickLimit(t *testing.T) {
	certPEM, keyPEM := selfSigned(t, domain)
	f := &fakeTailscaled{certBody: append(append([]byte{}, keyPEM...), certPEM...), certDelay: 300 * time.Millisecond}
	c := startTailscaled(t, f)
	c.http.Timeout = 50 * time.Millisecond
	if _, err := c.CertPair(context.Background(), domain); err != nil {
		t.Fatalf("a slow certificate: %v", err)
	}
	// The caller's own limit still holds.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := c.CertPair(ctx, domain); err == nil {
		t.Error("the caller's limit was ignored")
	}
	// And quick questions are still quick to give up.
	if c.http.Timeout == 0 || c.slow.Timeout != 0 {
		t.Error("the two clients' limits are not as intended")
	}
}

func TestListenRefusesWhatIsNotTailscale(t *testing.T) {
	ctx := context.Background()
	for _, a := range []string{"127.0.0.1", "0.0.0.0", "192.168.1.5", "::"} {
		if ln, err := Listen(ctx, netip.MustParseAddr(a), 7443, "lo"); err == nil {
			ln.Close()
			t.Errorf("listened on %s", a)
		}
	}
	if _, err := Listen(ctx, netip.MustParseAddr("100.64.0.1"), 7443, "no-such-interface0"); err == nil || !strings.Contains(err.Error(), "no-such-interface0") {
		t.Errorf("missing interface: %v", err)
	}
	// An interface that exists but does not hold the address.
	if _, err := Listen(ctx, netip.MustParseAddr("100.64.0.1"), 7443, "lo"); err == nil || !strings.Contains(err.Error(), "does not hold") {
		t.Errorf("wrong interface: %v", err)
	}
}

type fakeWho struct {
	mu    sync.Mutex
	peers map[netip.Addr]Peer
	err   error
	calls int
}

func (f *fakeWho) WhoIs(_ context.Context, ap netip.AddrPort) (Peer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return Peer{}, f.err
	}
	p, ok := f.peers[ap.Addr()]
	if !ok {
		return Peer{}, ErrUnknownPeer
	}
	return p, nil
}

func newGate(t *testing.T) (*Gate, *fakeWho) {
	who := &fakeWho{peers: map[netip.Addr]Peer{
		netip.MustParseAddr("100.64.0.7"): {IP: netip.MustParseAddr("100.64.0.7"), Login: "alice@example.com", Node: "laptop"},
	}}
	return &Gate{Domain: domain, Port: 7443, Who: who, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, who
}

func request(method, host, remote string) *http.Request {
	r := httptest.NewRequest(method, "https://"+host+"/v1/system", nil)
	r.Host = host
	r.RemoteAddr = remote
	r.TLS = &tls.ConnectionState{ServerName: strings.Split(host, ":")[0]}
	return r
}

func TestRequire(t *testing.T) {
	g, who := newGate(t)
	var seen Peer
	h := g.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = PeerFrom(r.Context())
		w.WriteHeader(204)
	}))
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	good := domain + ":7443"

	if w := serve(request("GET", good, "100.64.0.7:50000")); w.Code != 204 || seen.Login != "alice@example.com" {
		t.Fatalf("a device on the tailnet: %d, %+v", w.Code, seen)
	}

	// Each of these is refused and ends the connection.
	plain := request("GET", good, "100.64.0.7:50000")
	plain.TLS = nil
	other := request("GET", good, "100.64.0.7:50000")
	other.TLS.ServerName = "evil.example"
	for name, r := range map[string]*http.Request{
		"not over TLS":                plain,
		"another host name":           request("GET", "evil.example:7443", "100.64.0.7:50000"),
		"this name without the port":  request("GET", domain, "100.64.0.7:50000"),
		"the address instead of name": request("GET", "100.101.102.103:7443", "100.64.0.7:50000"),
		"TLS for another name":        other,
		"not on the tailnet":          request("GET", good, "100.64.0.99:50000"),
		"from the LAN":                request("GET", good, "192.168.1.20:50000"),
		"from the machine itself":     request("GET", good, "127.0.0.1:50000"),
	} {
		if w := serve(r); w.Code < 400 || w.Header().Get("Connection") != "close" {
			t.Errorf("%s: %d", name, w.Code)
		}
	}

	// A change must come from Tailcoat's own page.
	post := func(mod func(r *http.Request)) int {
		r := request("POST", good, "100.64.0.7:50000")
		r.Header.Set("Origin", "https://"+good)
		r.Header.Set(RequestHeader, "1")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		mod(r)
		return serve(r).Code
	}
	if c := post(func(*http.Request) {}); c != 204 {
		t.Errorf("a change from the page: %d", c)
	}
	for name, mod := range map[string]func(r *http.Request){
		"no Origin":           func(r *http.Request) { r.Header.Del("Origin") },
		"another Origin":      func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") },
		"http Origin":         func(r *http.Request) { r.Header.Set("Origin", "http://"+good) },
		"Origin without port": func(r *http.Request) { r.Header.Set("Origin", "https://"+domain) },
		"null Origin":         func(r *http.Request) { r.Header.Set("Origin", "null") },
		"no header":           func(r *http.Request) { r.Header.Del(RequestHeader) },
		"cross-site fetch":    func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"same-site fetch":     func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
	} {
		if c := post(mod); c != http.StatusForbidden {
			t.Errorf("%s: %d", name, c)
		}
	}
	// An older browser that sends no Sec-Fetch-Site still needs the rest.
	if c := post(func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") }); c != 204 {
		t.Errorf("no Sec-Fetch-Site: %d", c)
	}

	// Another site may link to the page but not load from it.
	get := func(site, mode string) int {
		r := request("GET", good, "100.64.0.7:50000")
		r.Header.Set("Sec-Fetch-Site", site)
		r.Header.Set("Sec-Fetch-Mode", mode)
		return serve(r).Code
	}
	for _, tc := range []struct {
		site, mode string
		want       int
	}{
		{"same-origin", "cors", 204},
		{"none", "navigate", 204},
		{"cross-site", "navigate", 204},
		{"cross-site", "no-cors", http.StatusForbidden},
		{"cross-site", "cors", http.StatusForbidden},
		{"same-site", "no-cors", http.StatusForbidden},
		{"cross-site", "", http.StatusForbidden},
	} {
		if c := get(tc.site, tc.mode); c != tc.want {
			t.Errorf("GET from %s (%s): %d, want %d", tc.site, tc.mode, c, tc.want)
		}
	}
	nav := func(r *http.Request) {
		r.Header.Set("Sec-Fetch-Site", "cross-site")
		r.Header.Set("Sec-Fetch-Mode", "navigate")
	}
	if c := post(nav); c != http.StatusForbidden {
		t.Errorf("a form posted from another site: %d", c)
	}

	// tailscaled is asked once and the answer reused for a while.
	who.mu.Lock()
	calls := who.calls
	who.mu.Unlock()
	serve(request("GET", good, "100.64.0.7:50001"))
	who.mu.Lock()
	if who.calls != calls {
		t.Error("tailscaled was asked again at once")
	}
	who.mu.Unlock()

	// When tailscaled cannot answer, nobody is let in.
	g2, who2 := newGate(t)
	who2.err = errors.New("tailscaled is not reachable")
	h2 := g2.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	w := httptest.NewRecorder()
	h2.ServeHTTP(w, request("GET", good, "100.64.0.7:50000"))
	if w.Code != http.StatusForbidden {
		t.Errorf("with tailscaled down: %d", w.Code)
	}
}

func TestStillAllowed(t *testing.T) {
	g, who := newGate(t)
	var check func() bool
	h := g.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		check = func() bool { return StillAllowed(r.Context()) }
	}))
	h.ServeHTTP(httptest.NewRecorder(), request("GET", domain+":7443", "100.64.0.7:50000"))
	if !check() {
		t.Fatal("a device still on the tailnet was refused")
	}
	// The device leaves the tailnet, or another takes its address.
	who.mu.Lock()
	who.peers[netip.MustParseAddr("100.64.0.7")] = Peer{Login: "mallory@example.com", Node: "laptop"}
	who.mu.Unlock()
	if check() {
		t.Error("a stream kept going after its address passed to someone else")
	}
	who.mu.Lock()
	delete(who.peers, netip.MustParseAddr("100.64.0.7"))
	who.mu.Unlock()
	if check() {
		t.Error("a stream kept going after its device left the tailnet")
	}
}

type fakeConn struct {
	net.Conn
	remote net.Addr
}

func (c fakeConn) RemoteAddr() net.Addr { return c.remote }

func TestTLSHandshakeChecks(t *testing.T) {
	g, _ := newGate(t)
	certPEM, keyPEM := selfSigned(t, domain)
	cert, _ := tls.X509KeyPair(certPEM, keyPEM)
	g.SetCertificate(cert)
	cfg := g.TLSConfig()
	hello := func(name, remote string) error {
		_, err := cfg.GetConfigForClient(&tls.ClientHelloInfo{ServerName: name,
			Conn: fakeConn{remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(remote))}})
		return err
	}
	if err := hello(domain, "100.64.0.7:1"); err != nil {
		t.Errorf("a device on the tailnet: %v", err)
	}
	if err := hello("SERVER.tail1234.ts.net", "100.64.0.7:1"); err != nil {
		t.Errorf("the name in capitals: %v", err)
	}
	for name, c := range map[string][2]string{
		"no name":            {"", "100.64.0.7:1"},
		"another name":       {"evil.example", "100.64.0.7:1"},
		"not on the tailnet": {domain, "100.64.0.99:1"},
		"from the LAN":       {domain, "192.168.1.20:1"},
	} {
		if err := hello(c[0], c[1]); err == nil {
			t.Errorf("%s: the handshake went ahead", name)
		}
	}
	if cfg.MinVersion != tls.VersionTLS13 {
		t.Error("older TLS is allowed")
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"alice@example.com":      "alice@example.com",
		"a\nb\x1b[2Jc":           "ab[2Jc",
		"left‮right ":            "leftright",
		strings.Repeat("é", 200): strings.Repeat("é", 64),
		"  padded  ":             "padded",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestThisMachine(t *testing.T) {
	own := netip.MustParseAddr("100.101.102.103")
	local := []netip.Addr{netip.MustParseAddr("127.0.0.1"), own, netip.MustParseAddr("fd7a:115c:a1e0::1")}
	for ip, want := range map[string]bool{
		"100.101.102.103":        true,
		"::ffff:100.101.102.103": true,
		"fd7a:115c:a1e0::1":      true,
		"127.0.0.1":              true,
		"100.64.0.7":             false,
		"fd7a:115c:a1e0::7":      false,
	} {
		if got := thisMachine(netip.MustParseAddr(ip), local); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
	if !thisMachine(netip.MustParseAddr("100.64.0.7"), nil) {
		t.Error("with the machine's addresses unknown, a peer was let in")
	}
}

func TestInterfaceHasReportsMissingInterface(t *testing.T) {
	err := interfaceHas("tcnoiface0", netip.MustParseAddr("100.64.0.1"))
	if err == nil {
		t.Fatal("interfaceHas accepted an interface that does not exist")
	}
	if !strings.Contains(err.Error(), "there is no tcnoiface0 interface") {
		t.Fatalf("unexpected error: %v", err)
	}
}
