package push

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

// MaxEndpointLen bounds a subscription's address.
const MaxEndpointLen = 2048

// The push services a subscription may name. A subscription comes from
// whatever device is asking, and the agent later posts to the address in
// it, so the address is held to the services browsers actually use:
// otherwise any device on the tailnet could make the agent send requests
// wherever it liked.
var (
	pushHosts = map[string]bool{
		"fcm.googleapis.com":                true, // Chrome, Edge on Android, and browsers built on them
		"android.googleapis.com":            true, // older Chrome
		"updates.push.services.mozilla.com": true, // Firefox
		"web.push.apple.com":                true, // Safari, and every browser on iPhone and iPad
	}
	pushSuffixes = []string{
		".push.apple.com",
		".push.services.mozilla.com",
		".notify.windows.com", // Edge
	}
)

// knownHost reports whether host is one of the push services.
func knownHost(host string) bool {
	if pushHosts[host] {
		return true
	}
	for _, suffix := range pushSuffixes {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	return false
}

// CheckEndpoint reports whether endpoint is an address at a known push
// service, and returns the service's origin.
func CheckEndpoint(endpoint string) (origin string, err error) {
	return checkEndpoint(endpoint, knownHost)
}

func checkEndpoint(endpoint string, known func(host string) bool) (string, error) {
	bad := errors.New("that is not an address at a push service this server sends to")
	if endpoint == "" || len(endpoint) > MaxEndpointLen {
		return "", bad
	}
	for i := 0; i < len(endpoint); i++ {
		// Printable ASCII only: nothing a header or a log line could
		// be split with, and no character that looks like another.
		if c := endpoint[i]; c <= 0x20 || c >= 0x7f {
			return "", bad
		}
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.Host == "" {
		return "", bad
	}
	if port := u.Port(); port != "" && port != "443" {
		return "", bad
	}
	host := u.Hostname()
	if host != strings.ToLower(host) || strings.HasSuffix(host, ".") || !known(host) {
		return "", bad
	}
	return "https://" + host, nil
}

// publicAddr reports whether addr is on the public internet. A push
// service is; whatever a name is made to resolve to, the agent connects
// nowhere else for this: not to this machine, the local network or the
// tailnet.
func publicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() ||
		addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if nat64.Contains(addr) {
		// An IPv4 address reached through a NAT64 gateway: judge the
		// address inside.
		raw := addr.As16()
		return publicAddr(netip.AddrFrom4([4]byte(raw[12:])))
	}
	for _, p := range notPublic {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

var notPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),   // shared address space, which Tailscale uses
	netip.MustParsePrefix("0.0.0.0/8"),       // "this network"
	netip.MustParsePrefix("192.0.0.0/24"),    // protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // documentation
	netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // documentation
	netip.MustParsePrefix("203.0.113.0/24"),  // documentation
	netip.MustParsePrefix("240.0.0.0/4"),     // reserved
	netip.MustParsePrefix("64:ff9b:1::/48"),  // NAT64 for local use
	netip.MustParsePrefix("2001:db8::/32"),   // documentation
	netip.MustParsePrefix("2002::/16"),       // 6to4, which wraps an IPv4 address
}
