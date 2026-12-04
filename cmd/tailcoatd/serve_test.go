package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/tailnet"
)

type fakeTS struct {
	self    tailnet.Self
	selfErr error
	certErr error
	asked   int
}

func (f *fakeTS) Self(context.Context) (tailnet.Self, error) { return f.self, f.selfErr }
func (f *fakeTS) CertPair(context.Context, string) (tls.Certificate, error) {
	f.asked++
	return tls.Certificate{Certificate: [][]byte{{1}}}, f.certErr
}
func (f *fakeTS) WhoIs(context.Context, netip.AddrPort) (tailnet.Peer, error) {
	return tailnet.Peer{}, tailnet.ErrUnknownPeer
}

// Until everything is in place, the page is served nowhere, and the reason
// is given.
func TestPrepareWaits(t *testing.T) {
	ip := netip.MustParseAddr("100.101.102.103")
	cases := []struct {
		name string
		ts   *fakeTS
		want string
	}{
		{"no tailscaled", &fakeTS{selfErr: errors.New("dial unix: no such file")}, "waiting for tailscaled"},
		{"logged out", &fakeTS{self: tailnet.Self{}}, "waiting for Tailscale to connect"},
		{"no MagicDNS", &fakeTS{self: tailnet.Self{Running: true, IPs: []netip.Addr{ip}}}, "turn on MagicDNS"},
		{"no address", &fakeTS{self: tailnet.Self{Running: true, DNSName: "a.b.ts.net"}}, "no Tailscale address"},
		{"no certificate", &fakeTS{self: tailnet.Self{Running: true, DNSName: "a.b.ts.net", IPs: []netip.Addr{ip}}, certErr: errors.New("denied")}, "certificate"},
		// The address is not on any interface here, so nothing listens.
		{"no interface", &fakeTS{self: tailnet.Self{Running: true, DNSName: "a.b.ts.net", IPs: []netip.Addr{ip}}}, "cannot listen on any Tailscale address"},
	}
	log := slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil))
	for _, tc := range cases {
		_, _, lns, err := prepare(context.Background(), tc.ts, "tailcoat-none0", 7443, log)
		if err == nil || !strings.Contains(err.Error(), tc.want) || lns != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
	}

	// A certificate that could not be issued is told apart from one this
	// user may not have: the first is not asked for again in a hurry.
	self := tailnet.Self{Running: true, DNSName: "a.b.ts.net", IPs: []netip.Addr{ip}}
	var ce certError
	_, _, _, err := prepare(context.Background(), &fakeTS{self: self, certErr: errors.New("order failed")}, "tailcoat-none0", 7443, log)
	if !errors.As(err, &ce) || errors.Is(err, tailnet.ErrCertDenied) {
		t.Errorf("a failed order: %v", err)
	}
	_, _, _, err = prepare(context.Background(), &fakeTS{self: self, certErr: tailnet.ErrCertDenied}, "tailcoat-none0", 7443, log)
	if !errors.As(err, &ce) || !errors.Is(err, tailnet.ErrCertDenied) {
		t.Errorf("a refused certificate: %v", err)
	}
}

func TestServeTailnetStopsWhileWaiting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- serveTailnet(ctx, &fakeTS{selfErr: errors.New("no tailscaled")}, "tailcoat-none0", 7443, nil, slog.New(slog.NewTextHandler(&out, nil)))
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not stop")
	}
	if !strings.Contains(out.String(), "page is not being served") {
		t.Errorf("log = %s", out.String())
	}
}

func TestWaiterSaysEachReasonOnce(t *testing.T) {
	var out bytes.Buffer
	w := &waiter{log: slog.New(slog.NewTextHandler(&out, nil))}
	for i := 0; i < 5; i++ {
		w.say(errors.New("waiting for Tailscale to connect"))
	}
	w.say(errors.New("another reason"))
	if n := strings.Count(out.String(), "\n"); n != 2 {
		t.Errorf("%d lines:\n%s", n, out.String())
	}
}
