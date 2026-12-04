package config

import (
	"errors"
	"regexp"
	"strconv"
)

// Limits on the list of other servers.
const (
	MaxServers      = 32
	MaxServerURLLen = 255
)

// Server is another machine on the tailnet that runs Tailcoat. The page
// links to it, and that is all: this server never contacts it, and nothing
// is trusted between the two. Each serves only itself.
type Server struct {
	Label string `toml:"label"`
	// URL is the other page's address: https, the machine's ts.net name,
	// and the port if it is not 443.
	URL string `toml:"url"`
}

// serverURL is the only form a server's address takes: a ts.net name in
// lower case, an optional port, and nothing after it. The page makes a link
// of it, so it is held to this and not to "any URL": no other scheme, no
// user name, no path or query, and no host outside Tailscale's own domain.
var serverURL = regexp.MustCompile(`^https://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+ts\.net(?::([0-9]{1,5}))?$`)

func checkServerURL(u string) error {
	bad := errors.New(`must be the other page's address, such as "https://nas.example-name.ts.net:7443"`)
	if len(u) > MaxServerURLLen {
		return bad
	}
	m := serverURL.FindStringSubmatch(u)
	if m == nil {
		return bad
	}
	if m[1] != "" {
		if port, err := strconv.Atoi(m[1]); err != nil || port < 1 || port > 65535 || m[1][0] == '0' {
			return bad
		}
	}
	return nil
}

// validateServers checks [[servers]].
func (c Config) validateServers(add func(format string, args ...any)) {
	if len(c.Servers) > MaxServers {
		add("servers: at most %d entries", MaxServers)
	}
	seen := map[string]bool{}
	for i, s := range c.Servers {
		if err := checkLabel(s.Label); err != nil {
			add("servers[%d].label: %v", i, err)
		}
		if err := checkServerURL(s.URL); err != nil {
			add("servers[%d].url: %v", i, err)
		} else if seen[s.URL] {
			add("servers[%d].url: listed twice", i)
		}
		seen[s.URL] = true
	}
}
