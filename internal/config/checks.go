package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Check kinds.
const (
	// CheckHTTP asks a local address for a page and compares the status.
	CheckHTTP = "http"
	// CheckTCP connects to a local port.
	CheckTCP = "tcp"
	// CheckTLS completes a TLS handshake with a server, verifies its
	// certificate, and looks at how long the certificate has left.
	CheckTLS = "tls"
)

// Limits and defaults for checks.
const (
	MaxChecks            = 32
	DefaultCheckInterval = 60   // seconds
	MinCheckInterval     = 15   // seconds
	MaxCheckInterval     = 3600 // seconds
	DefaultCheckTimeout  = 5    // seconds
	MaxCheckTimeout      = 30   // seconds
	DefaultWarnDays      = 14
	MaxWarnDays          = 365
)

// Check is one thing the agent tests at an interval.
type Check struct {
	ID    string `toml:"id"`
	Label string `toml:"label"`
	Kind  string `toml:"kind"`
	// URL is for CheckHTTP: http://<IP>:<port>/path, where the IP is a
	// loopback or private address.
	URL string `toml:"url"`
	// ExpectStatus is the status that counts as healthy. Zero means 200.
	ExpectStatus int `toml:"expect_status"`
	// Address is IP:port for CheckTCP, and host:port for CheckTLS.
	Address string `toml:"address"`
	// WarnDays is for CheckTLS: the check fails once the certificate has
	// fewer days left than this. Zero means DefaultWarnDays.
	WarnDays        int `toml:"warn_days"`
	IntervalSeconds int `toml:"interval_seconds"`
	TimeoutSeconds  int `toml:"timeout_seconds"`
}

// Interval returns the check's interval in seconds, with the default.
func (c Check) Interval() int {
	if c.IntervalSeconds == 0 {
		return DefaultCheckInterval
	}
	return c.IntervalSeconds
}

// Timeout returns the check's timeout in seconds, with the default.
func (c Check) Timeout() int {
	if c.TimeoutSeconds == 0 {
		return DefaultCheckTimeout
	}
	return c.TimeoutSeconds
}

// Warn returns the days of certificate life below which a TLS check fails.
func (c Check) Warn() int {
	if c.WarnDays == 0 {
		return DefaultWarnDays
	}
	return c.WarnDays
}

// hostnamePattern is a DNS name: labels of letters, digits and hyphens.
var hostnamePattern = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func (c Config) validateChecks(add func(format string, args ...any)) {
	if len(c.Checks) > MaxChecks {
		add("checks: at most %d entries", MaxChecks)
	}
	seen := map[string]bool{}
	for i, ch := range c.Checks {
		field := fmt.Sprintf("checks[%d]", i)
		if err := checkID(ch.ID); err != nil {
			add("%s.id: %v", field, err)
		} else if seen[ch.ID] {
			add("%s.id: duplicate id %q", field, ch.ID)
		}
		seen[ch.ID] = true
		if err := checkLabel(ch.Label); err != nil {
			add("%s.label: %v", field, err)
		}
		if ch.IntervalSeconds != 0 && (ch.IntervalSeconds < MinCheckInterval || ch.IntervalSeconds > MaxCheckInterval) {
			add("%s.interval_seconds: must be between %d and %d", field, MinCheckInterval, MaxCheckInterval)
		}
		if ch.TimeoutSeconds < 0 || ch.TimeoutSeconds > MaxCheckTimeout {
			add("%s.timeout_seconds: must be between 1 and %d", field, MaxCheckTimeout)
		}
		switch ch.Kind {
		case CheckHTTP:
			if _, err := ParseCheckURL(ch.URL); err != nil {
				add("%s.url: %v", field, err)
			}
			if ch.ExpectStatus != 0 && (ch.ExpectStatus < 100 || ch.ExpectStatus > 599) {
				add("%s.expect_status: must be between 100 and 599", field)
			}
			if ch.Address != "" || ch.WarnDays != 0 {
				add("%s: an http check takes url and expect_status only", field)
			}
		case CheckTCP:
			if _, err := ParseLocalAddress(ch.Address); err != nil {
				add("%s.address: %v", field, err)
			}
			if ch.URL != "" || ch.ExpectStatus != 0 || ch.WarnDays != 0 {
				add("%s: a tcp check takes address only", field)
			}
		case CheckTLS:
			if _, _, err := ParseTLSAddress(ch.Address); err != nil {
				add("%s.address: %v", field, err)
			}
			if ch.WarnDays < 0 || ch.WarnDays > MaxWarnDays {
				add("%s.warn_days: must be between 1 and %d", field, MaxWarnDays)
			}
			if ch.URL != "" || ch.ExpectStatus != 0 {
				add("%s: a tls check takes address and warn_days only", field)
			}
		default:
			add("%s.kind: must be %s, %s or %s", field, CheckHTTP, CheckTCP, CheckTLS)
		}
	}
}

// ParseLocalAddress validates IP:port where the IP is a loopback or private
// address.
//
// A check makes the agent connect somewhere by itself, again and again. For
// "is my service up" that somewhere is this machine or its own network, and
// keeping it there means a check cannot be turned into a way of probing or
// pestering anyone else. It also needs no name lookup, so what is checked
// cannot change under the agent's feet.
func ParseLocalAddress(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("must be an IP address and port, such as 127.0.0.1:5432")
	}
	ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	// Loopback, a private range, or the range mesh VPNs use. Link-local
	// addresses are left out although they are not public: nothing an
	// owner runs lives there, and a cloud provider's metadata service
	// does.
	a := ap.Addr()
	if !(a.IsLoopback() || a.IsPrivate() || cgnat.Contains(a)) {
		return netip.AddrPort{}, fmt.Errorf("must be a loopback or private address; to watch a public server's certificate use kind = %q", CheckTLS)
	}
	return ap, nil
}

// ParseCheckURL validates the URL of an http check and returns it in the
// form it will be requested in. Only plain http to a local address is
// accepted: a check of a public site is a tls check, which verifies the
// certificate and sends no request.
func ParseCheckURL(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("is required")
	}
	if len(raw) > MaxURLLen {
		return "", fmt.Errorf("is longer than %d bytes", MaxURLLen)
	}
	for _, r := range raw {
		if r <= 0x20 || r == 0x7f || r > 0x7e {
			return "", fmt.Errorf("must be plain ASCII with no spaces")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.Host == "" {
		return "", fmt.Errorf("must be a full address such as http://127.0.0.1:8080/health")
	}
	if u.Scheme != "http" {
		return "", fmt.Errorf("must start with http://; for https, use kind = %q", CheckTLS)
	}
	if u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return "", fmt.Errorf("must not contain a user name, a password or a # fragment")
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	if _, err := ParseLocalAddress(net.JoinHostPort(u.Hostname(), port)); err != nil {
		return "", fmt.Errorf("must name a loopback or private IP address, not a host name")
	}
	return u.String(), nil
}

// ParseTLSAddress validates host:port for a tls check. The host may be a
// name: the point is often a public site's certificate.
func ParseTLSAddress(s string) (host string, port int, err error) {
	bad := fmt.Errorf("must be a host and port, such as example.com:443")
	if len(s) > 300 {
		return "", 0, bad
	}
	h, p, splitErr := net.SplitHostPort(s)
	if splitErr != nil {
		return "", 0, bad
	}
	n, convErr := strconv.Atoi(p)
	if convErr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
		return "", 0, bad
	}
	if _, ipErr := netip.ParseAddr(h); ipErr != nil && (len(h) > 253 || !hostnamePattern.MatchString(h)) {
		return "", 0, bad
	}
	return h, n, nil
}
