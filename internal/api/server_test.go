package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/tailnet"
)

// fixtureWriteTimeout, if set, is the test server's write timeout.
var fixtureWriteTimeout time.Duration

// testPeer is who the test server takes every request to come from, as the
// tailnet gate would after asking tailscaled.
var testPeer = tailnet.Peer{IP: netip.MustParseAddr("100.64.0.7"), Login: "alice@example.com", Name: "Alice", Node: "laptop"}

// testServer is the API behind real TLS, with the peer set the way the gate
// sets it. The gate itself is tested in package tailnet.
type testServer struct {
	addr    string
	certs   *x509.CertPool
	reached atomic.Int64 // requests that got as far as the API handler
	// peer, if set, replaces testPeer; nil means no peer at all.
	peer atomic.Pointer[tailnet.Peer]
	// left, once set, makes every device seem to have left the tailnet:
	// a stream's next check fails.
	left atomic.Bool
}

func newServer(t *testing.T, src Sources) *testServer {
	t.Helper()
	f := &testServer{}
	p := testPeer
	f.peer.Store(&p)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "server.example.ts.net"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	f.certs = x509.NewCertPool()
	f.certs.AddCert(leaf)

	inner := NewHandler(src, quietLogger())
	// inFlight counts handlers that have not returned. The fixture waits
	// for them when it is torn down, so that no handler from one test is
	// still running when the next changes a package-level setting.
	var inFlight sync.WaitGroup
	counted := Limit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inFlight.Add(1)
		defer inFlight.Done()
		f.reached.Add(1)
		inner.ServeHTTP(w, r)
	}))
	// What the gate would do: say who it is and attach the check.
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := f.peer.Load(); p != nil {
			r = r.WithContext(tailnet.WithPeer(r.Context(), *p))
		}
		r = r.WithContext(tailnet.WithCheck(r.Context(), func() bool { return !f.left.Load() }))
		counted.ServeHTTP(w, r)
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:      h,
		TLSConfig:    &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h2", "http/1.1"}, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}},
		ErrorLog:     quietStdLogger(),
		WriteTimeout: fixtureWriteTimeout,
	}
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() {
		srv.Close()
		inFlight.Wait()
	})
	f.addr = ln.Addr().String()
	return f
}

// as makes later requests appear to come from p.
func (f *testServer) as(p tailnet.Peer) { f.peer.Store(&p) }

func (f *testServer) client(http2 bool) *http.Client {
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: f.certs}, ForceAttemptHTTP2: http2},
	}
}

func (f *testServer) get(c *http.Client, path string) (*http.Response, []byte, error) {
	resp, err := c.Get("https://" + f.addr + path)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp, body, err
}

func (f *testServer) post(c *http.Client, path string, body []byte) (*http.Response, []byte, error) {
	resp, err := c.Post("https://"+f.addr+path, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	return resp, out, err
}

func TestServedOverBothHTTPVersions(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		f := newServer(t, Sources{System: goodSystem()})
		resp, body, err := f.get(f.client(http2), "/v1/info")
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("http2=%v: %v %v", http2, resp, err)
		}
		if http2 && resp.ProtoMajor != 2 {
			t.Errorf("asked for HTTP/2, got %s", resp.Proto)
		}
		// The page is told who the agent takes it to be.
		if !bytes.Contains(body, []byte(`"you":{"login":"alice@example.com","name":"Alice","node":"laptop"}`)) {
			t.Errorf("info = %s", body)
		}
	}
}
