package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/olivwebf/tailcoat/internal/tailnet"
)

const (
	// waitInterval is how often the agent asks again while Tailscale is
	// not ready to serve the page.
	waitInterval = 15 * time.Second
	// certRetryInterval is how long the agent waits after a certificate
	// could not be issued. Each try can start an order with the
	// certificate authority, which limits how many it accepts.
	certRetryInterval = 5 * time.Minute
	// watchInterval is how often the agent checks that its listeners are
	// still tied to the Tailscale interface and the machine's name has not
	// changed.
	watchInterval = 20 * time.Second
	// certInterval is how often the certificate is fetched again.
	// tailscaled renews it well before it expires and hands out the
	// renewed one.
	certInterval = 6 * time.Hour
)

// tailscale is what the agent needs from tailscaled.
type tailscale interface {
	tailnet.WhoIser
	Self(ctx context.Context) (tailnet.Self, error)
	CertPair(ctx context.Context, domain string) (tls.Certificate, error)
}

// serveTailnet serves h on this machine's Tailscale addresses, and nowhere
// else, until ctx ends. While Tailscale is not ready it waits and says
// why; the rest of the agent (history, alerts, jobs) carries on meanwhile.
// If the interface is made anew or the machine is renamed, it closes its
// listeners and starts again.
func serveTailnet(ctx context.Context, ts tailscale, iface string, port int, h http.Handler, log *slog.Logger) error {
	w := &waiter{log: log}
	for ctx.Err() == nil {
		self, cert, listeners, err := prepare(ctx, ts, iface, port, log)
		if err != nil {
			w.say(err)
			wait := waitInterval
			var ce certError
			if errors.As(err, &ce) && !errors.Is(err, tailnet.ErrCertDenied) {
				wait = certRetryInterval
			}
			select {
			case <-ctx.Done():
			case <-time.After(wait):
			}
			continue
		}
		w.reset()
		gate := &tailnet.Gate{Domain: self.DNSName, Port: port, Who: ts, Log: log}
		gate.SetCertificate(cert)
		srv := gate.Server(h, log)
		url := "https://" + self.DNSName
		if port != 443 {
			url += fmt.Sprintf(":%d", port)
		}
		for _, ln := range listeners {
			log.Info("serving Tailcoat's page", "addr", ln.Addr().String(), "url", url)
		}
		if err := serve(ctx, ts, srv, gate, self, cert, listeners, log); err != nil {
			return err
		}
	}
	return nil
}

// prepare finds out whether the page can be served, and if so fetches the
// certificate and opens the listeners.
func prepare(ctx context.Context, ts tailscale, iface string, port int, log *slog.Logger) (tailnet.Self, tls.Certificate, []net.Listener, error) {
	askCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	self, err := ts.Self(askCtx)
	switch {
	case err != nil:
		return self, tls.Certificate{}, nil, fmt.Errorf("waiting for tailscaled: %w", err)
	case !self.Running:
		return self, tls.Certificate{}, nil, errors.New("waiting for Tailscale to connect")
	case self.DNSName == "":
		return self, tls.Certificate{}, nil, errors.New("this machine has no name on the tailnet; turn on MagicDNS in the Tailscale admin console")
	case len(self.IPs) == 0:
		return self, tls.Certificate{}, nil, errors.New("tailscaled reports no Tailscale address")
	}
	// A first certificate is issued while this waits; see
	// tailnet.CertTimeout.
	certCtx, cancelCert := context.WithTimeout(ctx, tailnet.CertTimeout)
	defer cancelCert()
	cert, err := ts.CertPair(certCtx, self.DNSName)
	if err != nil {
		return self, tls.Certificate{}, nil, certError{err}
	}
	var listeners []net.Listener
	var failed []error
	for _, ip := range self.IPs {
		ln, err := tailnet.Listen(ctx, ip, port, iface)
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", ip, err))
			continue
		}
		listeners = append(listeners, ln)
	}
	if len(listeners) == 0 {
		return self, tls.Certificate{}, nil, fmt.Errorf("cannot listen on any Tailscale address: %w", errors.Join(failed...))
	}
	for _, err := range failed {
		// Usually IPv6 turned off on this machine. The page is still
		// served on the other address.
		log.Warn("not listening on one Tailscale address", "err", err)
	}
	return self, cert, listeners, nil
}

// serve runs srv on the listeners until ctx ends, returning nil, or until
// they must be opened again, also returning nil. It returns an error only
// if serving failed for some other reason.
func serve(ctx context.Context, ts tailscale, srv *http.Server, gate *tailnet.Gate, self tailnet.Self, cert tls.Certificate, listeners []net.Listener, log *slog.Logger) error {
	served := make(chan error, len(listeners))
	for _, ln := range listeners {
		go func() { served <- srv.ServeTLS(ln, "", "") }()
	}
	stop := func() error {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err := srv.Shutdown(shutdownCtx)
		for range listeners {
			if e := <-served; e != nil && !errors.Is(e, http.ErrServerClosed) && err == nil {
				err = e
			}
		}
		return err
	}

	watch := time.NewTicker(watchInterval)
	defer watch.Stop()
	refresh := time.NewTicker(certInterval)
	defer refresh.Stop()
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	for {
		select {
		case <-ctx.Done():
			log.Info("shutting down")
			return stop()
		case err := <-served:
			// One listener stopped on its own. Close the rest and say why.
			served <- err
			_ = stop()
			return fmt.Errorf("serving the page: %w", err)
		case <-watch.C:
			if reason := moved(ctx, ts, self, listeners); reason != "" {
				log.Warn("opening the page's listeners again", "reason", reason)
				if err := stop(); err != nil {
					log.Warn("closing the old listeners", "err", err)
				}
				return nil
			}
		case <-refresh.C:
			askCtx, cancel := context.WithTimeout(ctx, tailnet.CertTimeout)
			c, err := ts.CertPair(askCtx, self.DNSName)
			cancel()
			if err != nil {
				level := slog.LevelWarn
				if leaf != nil && time.Until(leaf.NotAfter) < 7*24*time.Hour {
					level = slog.LevelError
				}
				log.Log(ctx, level, "cannot fetch the page's certificate again; still serving the one held", "err", err,
					"expires", leafExpiry(leaf))
				continue
			}
			gate.SetCertificate(c)
			if l, err := x509.ParseCertificate(c.Certificate[0]); err == nil {
				leaf = l
			}
		}
	}
}

// certError is a failure to get the page's certificate.
type certError struct{ err error }

func (e certError) Error() string { return "cannot get the page's certificate: " + e.err.Error() }
func (e certError) Unwrap() error { return e.err }

// moved says why the listeners must be opened again, or "" if they need
// not be.
func moved(ctx context.Context, ts tailscale, was tailnet.Self, listeners []net.Listener) string {
	for _, ln := range listeners {
		if err := tailnet.StillBound(ln); err != nil {
			return err.Error()
		}
	}
	askCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	now, err := ts.Self(askCtx)
	if err != nil || !now.Running {
		// tailscaled is away. Connections are refused meanwhile, since no
		// one can be identified; nothing needs reopening yet.
		return ""
	}
	if now.DNSName != "" && now.DNSName != was.DNSName {
		return "the machine's name on the tailnet changed to " + now.DNSName
	}
	return ""
}

func leafExpiry(leaf *x509.Certificate) string {
	if leaf == nil {
		return "unknown"
	}
	return leaf.NotAfter.UTC().Format(time.RFC3339)
}

// waiter logs why the page is not being served, once for each new reason
// and again every ten minutes, so a machine left without Tailscale does not
// fill its journal.
type waiter struct {
	log  *slog.Logger
	last string
	at   time.Time
}

func (w *waiter) say(err error) {
	msg := err.Error()
	if msg == w.last && time.Since(w.at) < 10*time.Minute {
		return
	}
	w.last, w.at = msg, time.Now()
	w.log.Warn("Tailcoat's page is not being served", "reason", msg)
}

func (w *waiter) reset() { w.last = "" }
