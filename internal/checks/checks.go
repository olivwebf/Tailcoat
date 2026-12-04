// Package checks runs the health checks the owner defines: a local address
// answers a request with the expected status, a local port accepts a
// connection, a server's TLS certificate verifies and is not about to
// expire.
//
// Checks make the agent connect out by itself, so they are narrow. The
// first two reach only loopback and private addresses, given as numbers, so
// that nothing is looked up. The third completes a TLS handshake and sends
// nothing more. No check reads a response body, follows a redirect or sends
// anything of the server's.
package checks

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
)

// maxAtOnce is how many checks may be in progress together.
const maxAtOnce = 4

// Status is one check and how it last went, as served to a client.
type Status struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
	// OK is absent until the check has run once.
	OK *bool `json:"ok,omitempty"`
	// Detail says in a few fixed words what was found, such as
	// "status 503" or "could not connect". It never repeats the address.
	Detail     string     `json:"detail,omitempty"`
	CheckedAt  *time.Time `json:"checked_at,omitempty"`
	DurationMS int64      `json:"duration_ms,omitempty"`
	// Since is when the check last changed between passing and failing.
	Since *time.Time `json:"since,omitempty"`
	// ConsecutiveFailures counts the failures since the last pass.
	ConsecutiveFailures int `json:"consecutive_failures"`
	// DaysLeft is how long a TLS check's certificate has left.
	DaysLeft *int `json:"days_left,omitempty"`
}

// State is what an alert rule needs to know about a check.
type State struct {
	HasRun bool
	OK     bool
}

type outcome struct {
	ok       bool
	detail   string
	daysLeft *int
}

// Runner runs the checks.
type Runner struct {
	checks []config.Check
	log    *slog.Logger
	now    func() time.Time
	client *http.Client
	// roots are the certificate authorities a TLS check trusts. Nil
	// means the system's.
	roots *x509.CertPool

	mu     sync.Mutex
	status map[string]*Status
}

// NewRunner returns a Runner for the config's checks, which must already
// have passed validation.
func NewRunner(cfg []config.Check, log *slog.Logger) *Runner {
	r := &Runner{checks: cfg, log: log, now: time.Now, status: map[string]*Status{}}
	r.client = &http.Client{
		// The status of the first response is the answer, whatever it
		// is. A redirect is not followed.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:              nil,
			DisableKeepAlives:  true,
			DisableCompression: true,
		},
	}
	return r
}

// Run runs every check at its interval until ctx is cancelled.
func (r *Runner) Run(ctx context.Context) {
	slots := make(chan struct{}, maxAtOnce)
	var wg sync.WaitGroup
	for i, ch := range r.checks {
		wg.Add(1)
		go func(i int, ch config.Check) {
			defer wg.Done()
			// Spread the first runs out a little, so that a long list
			// does not all fire in the same instant.
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(i) * 200 * time.Millisecond):
			}
			tick := time.NewTicker(time.Duration(ch.Interval()) * time.Second)
			defer tick.Stop()
			for {
				select {
				case slots <- struct{}{}:
					r.RunOne(ctx, ch)
					<-slots
				case <-ctx.Done():
					return
				}
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
			}
		}(i, ch)
	}
	wg.Wait()
}

// RunOne runs one check now and records the result.
func (r *Runner) RunOne(ctx context.Context, ch config.Check) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(ch.Timeout())*time.Second)
	defer cancel()
	started := time.Now()
	var out outcome
	switch ch.Kind {
	case config.CheckHTTP:
		out = r.http(ctx, ch)
	case config.CheckTCP:
		out = r.tcp(ctx, ch)
	case config.CheckTLS:
		out = r.tls(ctx, ch)
	default:
		return
	}
	if ctx.Err() != nil && !out.ok && errors.Is(context.Cause(ctx), context.Canceled) {
		// The agent is stopping. A check cut off by that did not fail.
		return
	}
	took := time.Since(started).Milliseconds()

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now().UTC().Truncate(time.Second)
	st := r.status[ch.ID]
	changed := st == nil || st.OK == nil || *st.OK != out.ok
	if st == nil {
		st = &Status{}
		r.status[ch.ID] = st
	}
	ok := out.ok
	st.OK, st.Detail, st.CheckedAt, st.DurationMS, st.DaysLeft = &ok, out.detail, &now, took, out.daysLeft
	if changed {
		st.Since = &now
	}
	if out.ok {
		st.ConsecutiveFailures = 0
	} else {
		st.ConsecutiveFailures++
	}
}

func (r *Runner) http(ctx context.Context, ch config.Check) outcome {
	target, err := config.ParseCheckURL(ch.URL)
	if err != nil {
		return outcome{detail: "not a valid address"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return outcome{detail: "not a valid address"}
	}
	req.Header.Set("User-Agent", "tailcoat")
	resp, err := r.client.Do(req)
	if err != nil {
		return outcome{detail: describe(ctx, err)}
	}
	// The body is not read. Only the status matters, and a body could be
	// of any size.
	resp.Body.Close()
	want := ch.ExpectStatus
	if want == 0 {
		want = http.StatusOK
	}
	return outcome{ok: resp.StatusCode == want, detail: fmt.Sprintf("status %d", resp.StatusCode)}
}

func (r *Runner) tcp(ctx context.Context, ch config.Check) outcome {
	addr, err := config.ParseLocalAddress(ch.Address)
	if err != nil {
		return outcome{detail: "not a valid address"}
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
	if err != nil {
		return outcome{detail: describe(ctx, err)}
	}
	conn.Close()
	return outcome{ok: true, detail: "accepting connections"}
}

func (r *Runner) tls(ctx context.Context, ch config.Check) outcome {
	host, port, err := config.ParseTLSAddress(ch.Address)
	if err != nil {
		return outcome{detail: "not a valid address"}
	}
	dialer := &tls.Dialer{Config: &tls.Config{ServerName: host, RootCAs: r.roots, MinVersion: tls.VersionTLS12}}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, fmt.Sprint(port)))
	if err != nil {
		var certErr *tls.CertificateVerificationError
		var hostErr x509.HostnameError
		var unknown x509.UnknownAuthorityError
		var invalid x509.CertificateInvalidError
		switch {
		case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
			return outcome{detail: "the certificate has expired"}
		case errors.As(err, &hostErr):
			return outcome{detail: "the certificate is for a different name"}
		case errors.As(err, &unknown):
			return outcome{detail: "the certificate is not from a trusted authority"}
		case errors.As(err, &certErr), errors.As(err, &invalid):
			return outcome{detail: "the certificate is not valid"}
		}
		return outcome{detail: describe(ctx, err)}
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return outcome{detail: "no certificate was presented"}
	}
	left := int(certs[0].NotAfter.Sub(r.now()).Hours() / 24)
	if left < 0 {
		left = 0
	}
	out := outcome{daysLeft: &left, ok: left >= ch.Warn()}
	if left == 1 {
		out.detail = "the certificate expires in 1 day"
	} else {
		out.detail = fmt.Sprintf("the certificate expires in %d days", left)
	}
	return out
}

// describe turns a network error into a few plain words. Go's own message
// includes the address, which is not repeated to a client.
func describe(ctx context.Context, err error) string {
	var dns *net.DNSError
	var netErr net.Error
	switch {
	case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.As(err, &dns):
		return "the name could not be looked up"
	case errors.As(err, &netErr) && netErr.Timeout():
		return "timed out"
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return "could not connect"
	}
	return "the connection failed"
}

// Current returns every check with its latest result, in config order.
func (r *Runner) Current() []Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Status, 0, len(r.checks))
	for _, ch := range r.checks {
		st := Status{ID: ch.ID, Label: ch.Label, Kind: ch.Kind}
		if got := r.status[ch.ID]; got != nil {
			st = *got
			st.ID, st.Label, st.Kind = ch.ID, ch.Label, ch.Kind
		}
		out = append(out, st)
	}
	return out
}

// States returns what alert rules need, by check ID.
func (r *Runner) States() map[string]State {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]State, len(r.checks))
	for _, ch := range r.checks {
		if st := r.status[ch.ID]; st != nil && st.OK != nil {
			out[ch.ID] = State{HasRun: true, OK: *st.OK}
		} else {
			out[ch.ID] = State{}
		}
	}
	return out
}
