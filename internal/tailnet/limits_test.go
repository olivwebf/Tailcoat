package tailnet

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// One device cannot hold every connection the agent will take, and what it
// held is given back when its connections close, however often Close is
// called.
func TestListenerBoundsConnections(t *testing.T) {
	l := &tailnetListener{}
	greedy, other := netip.MustParseAddr("100.64.0.7"), netip.MustParseAddr("100.64.0.8")

	var held []*countedConn
	for i := 0; i < maxConnsPerAddr; i++ {
		if !l.admit(greedy) {
			t.Fatalf("connection %d was turned away", i)
		}
		a, b := net.Pipe()
		t.Cleanup(func() { b.Close() })
		held = append(held, &countedConn{Conn: a, done: func() { l.left(greedy) }})
	}
	if l.admit(greedy) {
		t.Fatal("one address went over its share")
	}
	if !l.admit(other) {
		t.Fatal("another device was turned away because one was greedy")
	}
	l.left(other)

	held[0].Close()
	held[0].Close()
	if l.open != maxConnsPerAddr-1 || l.perAddr[greedy] != maxConnsPerAddr-1 {
		t.Fatalf("after one close, twice: %d open, %d from the address", l.open, l.perAddr[greedy])
	}
	for _, c := range held {
		c.Close()
	}
	if l.open != 0 || len(l.perAddr) != 0 {
		t.Fatalf("after all closed: %d open, %v", l.open, l.perAddr)
	}

	// Many devices together stop at the total.
	n := 0
	for i := 0; n < maxConns+10; i++ {
		addr := netip.AddrFrom4([4]byte{100, 64, byte(i >> 8), byte(i)})
		if !l.admit(addr) {
			break
		}
		n++
	}
	if n != maxConns {
		t.Errorf("%d connections admitted in all, want %d", n, maxConns)
	}
}

// The device's identity is the same over either of its addresses, and is
// taken only if it is short and plain.
func TestWhoIsNamesTheDevice(t *testing.T) {
	f := &fakeTailscaled{peers: map[string]string{
		"100.64.0.7":        `{"Node":{"StableID":"nABC123CNTRL","ComputedName":"laptop"}}`,
		"fd7a:115c:a1e0::7": `{"Node":{"StableID":"nABC123CNTRL","ComputedName":"laptop"}}`,
		"100.64.0.8":        `{"Node":{"StableID":"` + strings.Repeat("x", 500) + `","ComputedName":"long"}}`,
		"100.64.0.9":        `{"Node":{"ComputedName":"old"}}`,
	}}
	c := startTailscaled(t, f)
	ctx := context.Background()
	four, err4 := c.WhoIs(ctx, netip.MustParseAddrPort("100.64.0.7:1"))
	six, err6 := c.WhoIs(ctx, netip.MustParseAddrPort("[fd7a:115c:a1e0::7]:1"))
	if err4 != nil || err6 != nil || four.ID != "nABC123CNTRL" || six.ID != four.ID {
		t.Errorf("ids = %q, %q (%v, %v)", four.ID, six.ID, err4, err6)
	}
	for _, addr := range []string{"100.64.0.8:1", "100.64.0.9:1"} {
		if p, err := c.WhoIs(ctx, netip.MustParseAddrPort(addr)); err != nil || p.ID != "" {
			t.Errorf("%s: id = %q, %v", addr, p.ID, err)
		}
	}
}
