package tailnet

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// WhoIser answers who has an address. *Client implements it.
type WhoIser interface {
	WhoIs(ctx context.Context, addr netip.AddrPort) (Peer, error)
}

// Gate decides which connections and requests are let in, and remembers who
// each came from.
type Gate struct {
	// Domain is the machine's ts.net name, the only one answered.
	Domain string
	// Port is the port the page is served on, for the Host check.
	Port int
	Who  WhoIser
	Log  *slog.Logger

	cert atomic.Pointer[tls.Certificate]

	mu    sync.Mutex
	peers map[netip.Addr]cachedPeer
	// warnedUnknown and warnedDown are when an unknown peer, and
	// tailscaled not answering, were last logged, so that a stream of
	// either cannot fill the journal, nor one hide the other.
	warnedUnknown, warnedDown time.Time
}

type cachedPeer struct {
	peer Peer
	at   time.Time
}

// peerFor is how long tailscaled's answer about an address is reused. A
// device removed from the tailnet loses its connection to this machine at
// once anyway; this bounds how long a stream already open outlives it.
const peerFor = 30 * time.Second

// maxCachedPeers bounds the cache. A tailnet larger than this still works;
// it is only asked again more often.
const maxCachedPeers = 512

// SetCertificate replaces the certificate served.
func (g *Gate) SetCertificate(c tls.Certificate) { g.cert.Store(&c) }

// HasCertificate reports whether a certificate has been set.
func (g *Gate) HasCertificate() bool { return g.cert.Load() != nil }

// TLSConfig is the listener's TLS setup. A handshake completes only for the
// machine's own name, from a device tailscaled knows.
func (g *Gate) TLSConfig() *tls.Config {
	base := &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c := g.cert.Load()
			if c == nil {
				return nil, errors.New("no certificate yet")
			}
			return c, nil
		},
		SessionTicketsDisabled: true,
	}
	cfg := base.Clone()
	cfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if !strings.EqualFold(hello.ServerName, g.Domain) {
			return nil, errors.New("not this server's name")
		}
		ap, err := netip.ParseAddrPort(hello.Conn.RemoteAddr().String())
		if err != nil {
			return nil, err
		}
		ctx := hello.Context()
		if ctx == nil {
			ctx = context.Background()
		}
		if _, err := g.peer(ctx, ap, false); err != nil {
			return nil, err
		}
		return base, nil
	}
	return cfg
}

// peer returns who has the address, from the cache unless it is stale or
// fresh is set.
func (g *Gate) peer(ctx context.Context, ap netip.AddrPort, fresh bool) (Peer, error) {
	ip := ap.Addr().Unmap()
	if !IsTailscaleAddr(ip) {
		return Peer{}, ErrUnknownPeer
	}
	now := time.Now()
	g.mu.Lock()
	c, ok := g.peers[ip]
	g.mu.Unlock()
	if ok && !fresh && now.Sub(c.at) < peerFor {
		return c.peer, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	p, err := g.Who.WhoIs(ctx, netip.AddrPortFrom(ip, ap.Port()))
	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil {
		delete(g.peers, ip)
		if errors.Is(err, ErrUnknownPeer) {
			if now.Sub(g.warnedUnknown) > time.Minute {
				g.warnedUnknown = now
				g.Log.Warn("refused a connection from an address that is not a device on the tailnet")
			}
		} else if now.Sub(g.warnedDown) > time.Minute {
			g.warnedDown = now
			g.Log.Error("cannot ask tailscaled who is connecting; refusing everyone until it answers", "err", err)
		}
		return Peer{}, err
	}
	if g.peers == nil || len(g.peers) >= maxCachedPeers {
		g.peers = map[netip.Addr]cachedPeer{}
	}
	g.peers[ip] = cachedPeer{peer: p, at: now}
	return p, nil
}

type peerKey struct{}
type recheckKey struct{}

// PeerFrom returns who the request came from. It is set by Require.
func PeerFrom(ctx context.Context) (Peer, bool) {
	p, ok := ctx.Value(peerKey{}).(Peer)
	return p, ok
}

// WithPeer returns ctx carrying p. Tests use it to build requests.
func WithPeer(ctx context.Context, p Peer) context.Context {
	return context.WithValue(ctx, peerKey{}, p)
}

// WithCheck returns ctx carrying fn as the check StillAllowed makes. Tests
// use it to build requests.
func WithCheck(ctx context.Context, fn func() bool) context.Context {
	return context.WithValue(ctx, recheckKey{}, fn)
}

// StillAllowed reports whether the device a long-lived request came from
// is still on the tailnet. A request that did not pass through Require has
// no check attached and is taken as allowed; only tests build those.
func StillAllowed(ctx context.Context) bool {
	fn, ok := ctx.Value(recheckKey{}).(func() bool)
	return !ok || fn()
}

// RequestHeader is the header every request that changes something must
// carry. A browser will not send a custom header across origins without
// asking first, and the agent never says yes, so another site cannot make
// a visitor's browser press Tailcoat's buttons.
const RequestHeader = "X-Tailcoat"

// Require lets a request through only if it came over TLS, names the
// machine's own host, and comes from a device on the tailnet; and, for
// anything but GET and HEAD, only if it came from Tailcoat's own page.
func (g *Gate) Require(next http.Handler) http.Handler {
	host := hostPort(g.Domain, g.Port)
	origin := "https://" + host
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deny := func(status int, msg string) {
			w.Header().Set("Connection", "close")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(msg + "\n"))
		}
		if r.TLS == nil {
			deny(http.StatusForbidden, "forbidden")
			return
		}
		// The Host header must be this machine's own name. A domain that
		// someone points at this address could otherwise be served.
		if !strings.EqualFold(r.Host, host) || !strings.EqualFold(r.TLS.ServerName, g.Domain) {
			deny(http.StatusMisdirectedRequest, "wrong host")
			return
		}
		ap, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			deny(http.StatusForbidden, "forbidden")
			return
		}
		p, err := g.peer(r.Context(), ap, false)
		if err != nil {
			deny(http.StatusForbidden, "not a device on this tailnet")
			return
		}
		// Another site may link to the page, but not load anything from
		// it: a browser says where a request came from, and only a
		// top-level visit is let in from elsewhere.
		if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" && s != "none" {
			if r.Header.Get("Sec-Fetch-Mode") != "navigate" || r.Method != http.MethodGet {
				deny(http.StatusForbidden, "this request did not come from Tailcoat's own page")
				return
			}
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if r.Header.Get("Origin") != origin || r.Header.Get(RequestHeader) != "1" {
				deny(http.StatusForbidden, "this request did not come from Tailcoat's own page")
				return
			}
		}
		ctx := WithPeer(r.Context(), p)
		ctx = WithCheck(ctx, func() bool {
			q, err := g.peer(context.Background(), ap, true)
			return err == nil && q.Login == p.Login && q.Node == p.Node
		})
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Server returns an HTTP server for the gate. A stream extends its own write
// deadline before each heartbeat; everything else must be written within
// the server's.
//
// Every request's context ends when the server's Shutdown begins. Shutdown
// waits for requests to finish, and a log stream would otherwise never
// finish: the agent would wait out its whole shutdown deadline whenever a
// page had a live tail open.
func (g *Gate) Server(h http.Handler, log *slog.Logger) *http.Server {
	base, closing := context.WithCancel(context.Background())
	srv := &http.Server{
		Handler:           g.Require(h),
		TLSConfig:         g.TLSConfig(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		// Refused handshakes are reported here; keep them out of the
		// normal log.
		ErrorLog:    slog.NewLogLogger(log.Handler(), slog.LevelDebug),
		BaseContext: func(net.Listener) context.Context { return base },
	}
	srv.RegisterOnShutdown(closing)
	return srv
}
