package checks

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func one(t *testing.T, r *Runner, ch config.Check) Status {
	t.Helper()
	r.checks = []config.Check{ch}
	r.RunOne(context.Background(), ch)
	return r.Current()[0]
}

func TestHTTPCheck(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/ok":
			w.Write([]byte(strings.Repeat("body that is never read ", 1000)))
		case "/down":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/login":
			w.WriteHeader(http.StatusUnauthorized)
		case "/moved":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/slow":
			select {
			case <-time.After(5 * time.Second):
			case <-r.Context().Done():
			}
		}
	}))
	defer srv.Close()
	r := NewRunner(nil, quiet())

	st := one(t, r, config.Check{ID: "c", Label: "Blog", Kind: config.CheckHTTP, URL: srv.URL + "/ok"})
	if st.OK == nil || !*st.OK || st.Detail != "status 200" || st.CheckedAt == nil || st.Since == nil || st.ConsecutiveFailures != 0 || st.Label != "Blog" {
		t.Errorf("healthy: %+v", st)
	}
	st = one(t, r, config.Check{ID: "c", Kind: config.CheckHTTP, URL: srv.URL + "/down"})
	if *st.OK || st.Detail != "status 503" || st.ConsecutiveFailures != 1 {
		t.Errorf("503: %+v", st)
	}
	st = one(t, r, config.Check{ID: "c", Kind: config.CheckHTTP, URL: srv.URL + "/down"})
	if st.ConsecutiveFailures != 2 {
		t.Errorf("second failure: %+v", st)
	}
	// The owner can say that another status is the healthy one.
	if st := one(t, r, config.Check{ID: "c", Kind: config.CheckHTTP, URL: srv.URL + "/login", ExpectStatus: 401}); !*st.OK || st.ConsecutiveFailures != 0 {
		t.Errorf("expected 401: %+v", st)
	}
	// A redirect is an answer, not something to follow.
	before := hits.Load()
	if st := one(t, r, config.Check{ID: "c", Kind: config.CheckHTTP, URL: srv.URL + "/moved"}); *st.OK || st.Detail != "status 302" || hits.Load() != before+1 {
		t.Errorf("redirect: %+v after %d requests", st, hits.Load()-before)
	}
	// Too slow.
	started := time.Now()
	st = one(t, r, config.Check{ID: "c", Kind: config.CheckHTTP, URL: srv.URL + "/slow", TimeoutSeconds: 1})
	if *st.OK || st.Detail != "timed out" || time.Since(started) > 3*time.Second {
		t.Errorf("slow: %+v after %v", st, time.Since(started))
	}
	// Nothing listening. The detail does not repeat the address.
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	st = one(t, r, config.Check{ID: "c", Kind: config.CheckHTTP, URL: deadURL + "/secret-path"})
	if *st.OK || st.Detail != "could not connect" {
		t.Errorf("nothing listening: %+v", st)
	}
	// An address that validation would have refused is not requested even
	// if it reaches the runner.
	before = hits.Load()
	for _, bad := range []string{"http://example.com/", "https://127.0.0.1/", "http://169.254.169.254/latest/", "file:///etc/passwd"} {
		if st := one(t, r, config.Check{ID: "c", Kind: config.CheckHTTP, URL: bad}); *st.OK || st.Detail != "not a valid address" {
			t.Errorf("%s: %+v", bad, st)
		}
	}
}

func TestTCPCheck(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	r := NewRunner(nil, quiet())
	if st := one(t, r, config.Check{ID: "db", Kind: config.CheckTCP, Address: addr}); !*st.OK || st.Detail != "accepting connections" {
		t.Errorf("listening: %+v", st)
	}
	ln.Close()
	st := one(t, r, config.Check{ID: "db", Kind: config.CheckTCP, Address: addr})
	if *st.OK || st.Detail != "could not connect" {
		t.Errorf("closed: %+v", st)
	}
	if st := one(t, r, config.Check{ID: "db", Kind: config.CheckTCP, Address: "8.8.8.8:53"}); *st.OK || st.Detail != "not a valid address" {
		t.Errorf("a public address: %+v", st)
	}
}

func TestTLSCheck(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	cert := srv.Certificate()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	r := NewRunner(nil, quiet())
	r.roots = roots
	// Long before it expires.
	r.now = func() time.Time { return cert.NotAfter.Add(-100 * 24 * time.Hour) }
	st := one(t, r, config.Check{ID: "cert", Kind: config.CheckTLS, Address: "127.0.0.1:" + port})
	if !*st.OK || st.DaysLeft == nil || *st.DaysLeft != 100 || st.Detail != "the certificate expires in 100 days" {
		t.Errorf("healthy: %+v", st)
	}
	// Ten days left: failing under the default of fourteen, fine if the
	// owner asked to be told at seven.
	r.now = func() time.Time { return cert.NotAfter.Add(-10*24*time.Hour - time.Hour) }
	if st := one(t, r, config.Check{ID: "cert", Kind: config.CheckTLS, Address: "127.0.0.1:" + port}); *st.OK || *st.DaysLeft != 10 {
		t.Errorf("ten days left: %+v", st)
	}
	if st := one(t, r, config.Check{ID: "cert", Kind: config.CheckTLS, Address: "127.0.0.1:" + port, WarnDays: 7}); !*st.OK {
		t.Errorf("ten days left, warning at seven: %+v", st)
	}
	// The certificate is for another name.
	if st := one(t, r, config.Check{ID: "cert", Kind: config.CheckTLS, Address: "localhost:" + port}); *st.OK || st.Detail != "the certificate is for a different name" || st.DaysLeft != nil {
		t.Errorf("wrong name: %+v", st)
	}
	// Not from an authority this machine trusts.
	r.roots = x509.NewCertPool()
	if st := one(t, r, config.Check{ID: "cert", Kind: config.CheckTLS, Address: "127.0.0.1:" + port}); *st.OK || st.Detail != "the certificate is not from a trusted authority" {
		t.Errorf("untrusted: %+v", st)
	}
	// Not a TLS server at all.
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	if st := one(t, r, config.Check{ID: "cert", Kind: config.CheckTLS, Address: plain.Listener.Addr().String(), TimeoutSeconds: 2}); *st.OK {
		t.Errorf("a plain server: %+v", st)
	}
}

func TestRunAndStates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	checks := []config.Check{
		{ID: "a", Label: "A", Kind: config.CheckHTTP, URL: srv.URL + "/"},
		{ID: "b", Label: "B", Kind: config.CheckTCP, Address: "127.0.0.1:1"},
	}
	r := NewRunner(checks, quiet())
	// Before anything has run, nothing is claimed.
	cur := r.Current()
	if len(cur) != 2 || cur[0].OK != nil || cur[0].ID != "a" || r.States()["a"].HasRun {
		t.Fatalf("before running: %+v", cur)
	}
	if data, _ := json.Marshal(cur[0]); string(data) != `{"id":"a","label":"A","kind":"http","consecutive_failures":0}` {
		t.Errorf("unrun check as JSON: %s", data)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := r.States(); s["a"].HasRun && s["b"].HasRun {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop")
	}
	s := r.States()
	if !s["a"].HasRun || !s["a"].OK || !s["b"].HasRun || s["b"].OK {
		t.Errorf("states = %+v", s)
	}
	// No response mentions where a check connects.
	data, _ := json.Marshal(r.Current())
	if strings.Contains(string(data), "127.0.0.1") || strings.Contains(string(data), "http://") {
		t.Errorf("the status names an address: %s", data)
	}
}
