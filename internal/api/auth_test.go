package api

import (
	"context"
	"net/netip"
	"testing"

	"github.com/olivwebf/tailcoat/internal/tailnet"
)

// A device is counted as one whichever of its addresses it comes from.
func TestDeviceKeyIsTheDeviceNotTheAddress(t *testing.T) {
	key := func(p tailnet.Peer) string { return deviceKey(tailnet.WithPeer(context.Background(), p)) }
	four := key(tailnet.Peer{IP: netip.MustParseAddr("100.64.0.7"), ID: "nABC"})
	six := key(tailnet.Peer{IP: netip.MustParseAddr("fd7a:115c:a1e0::7"), ID: "nABC"})
	other := key(tailnet.Peer{IP: netip.MustParseAddr("100.64.0.8"), ID: "nXYZ"})
	if four != six || four == other {
		t.Errorf("keys = %q, %q, %q", four, six, other)
	}
	// With no identity, the address; and an identity cannot be made to
	// look like an address.
	bare := key(tailnet.Peer{IP: netip.MustParseAddr("100.64.0.9")})
	if bare != "100.64.0.9" || key(tailnet.Peer{IP: netip.MustParseAddr("100.64.0.7"), ID: "100.64.0.9"}) == bare {
		t.Errorf("bare = %q", bare)
	}
}
