package sysinfo

import (
	"bufio"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
)

// NetIface is one network interface's traffic rate over the last sampling
// interval.
type NetIface struct {
	Iface         string `json:"iface"`
	RxBytesPerSec uint64 `json:"rx_bytes_per_sec"`
	TxBytesPerSec uint64 `json:"tx_bytes_per_sec"`
}

// netCounters are cumulative byte counts since the interface came up.
type netCounters struct {
	rx uint64
	tx uint64
}

// parseNetDev reads /proc/net/dev. Loopback and per-container veth
// interfaces are left out: the first carries no outside traffic and the
// second can number in the dozens on a container host.
func parseNetDev(r io.Reader) (map[string]netCounters, error) {
	out := map[string]netCounters{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue // the two header lines have no colon
		}
		name = strings.TrimSpace(name)
		if name == "" || name == "lo" || strings.HasPrefix(name, "veth") {
			continue
		}
		fields := strings.Fields(rest)
		// Receive has eight columns; transmit bytes is the ninth.
		if len(fields) < 9 {
			return nil, errors.New("net/dev: interface line has too few columns")
		}
		rx, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return nil, errors.New("net/dev: receive bytes is not a number")
		}
		tx, err := strconv.ParseUint(fields[8], 10, 64)
		if err != nil {
			return nil, errors.New("net/dev: transmit bytes is not a number")
		}
		out[name] = netCounters{rx: rx, tx: tx}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// netRates turns two readings into per-second rates, sorted by interface
// name. An interface missing from prev, or whose counter went backwards
// because it was recreated, reports zero for this interval.
func netRates(prev, cur map[string]netCounters, elapsed time.Duration) []NetIface {
	out := make([]NetIface, 0, len(cur))
	secs := elapsed.Seconds()
	for name, c := range cur {
		iface := NetIface{Iface: name}
		if p, ok := prev[name]; ok && secs > 0 {
			if c.rx >= p.rx {
				iface.RxBytesPerSec = uint64(float64(c.rx-p.rx) / secs)
			}
			if c.tx >= p.tx {
				iface.TxBytesPerSec = uint64(float64(c.tx-p.tx) / secs)
			}
		}
		out = append(out, iface)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Iface < out[j].Iface })
	return out
}
