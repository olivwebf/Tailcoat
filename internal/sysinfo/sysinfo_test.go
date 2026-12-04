package sysinfo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseUptime(t *testing.T) {
	got, err := parseUptime("123456.78 987654.32\n")
	if err != nil {
		t.Fatal(err)
	}
	if got != 123456 {
		t.Errorf("got %d, want 123456", got)
	}
	for _, bad := range []string{"", "abc 1", "-5 1"} {
		if _, err := parseUptime(bad); err == nil {
			t.Errorf("parseUptime(%q): want error", bad)
		}
	}
}

func TestParseLoadavg(t *testing.T) {
	got, err := parseLoadavg("0.12 0.20 0.18 1/345 6789\n")
	if err != nil {
		t.Fatal(err)
	}
	want := [3]float64{0.12, 0.20, 0.18}
	if got != want {
		t.Errorf("got %v, want %v", got, want)
	}
	for _, bad := range []string{"", "0.1 0.2", "x y z"} {
		if _, err := parseLoadavg(bad); err == nil {
			t.Errorf("parseLoadavg(%q): want error", bad)
		}
	}
}

const meminfoFixture = `MemTotal:        8049168 kB
MemFree:          512340 kB
MemAvailable:    5000000 kB
Buffers:          204800 kB
SwapTotal:       2097148 kB
SwapFree:        2097148 kB
HugePages_Total:       0
`

func TestParseMeminfo(t *testing.T) {
	got, err := parseMeminfo(strings.NewReader(meminfoFixture))
	if err != nil {
		t.Fatal(err)
	}
	want := Memory{
		TotalBytes:     8049168 * 1024,
		AvailableBytes: 5000000 * 1024,
		SwapTotalBytes: 2097148 * 1024,
		SwapFreeBytes:  2097148 * 1024,
	}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestParseMeminfoErrors(t *testing.T) {
	cases := map[string]string{
		"missing available": "MemTotal: 100 kB\n",
		"not a number":      "MemTotal: lots kB\nMemAvailable: 1 kB\n",
		"no value":          "MemTotal:\nMemAvailable: 1 kB\n",
	}
	for name, in := range cases {
		if _, err := parseMeminfo(strings.NewReader(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestParseMeminfoWithoutSwap(t *testing.T) {
	got, err := parseMeminfo(strings.NewReader("MemTotal: 100 kB\nMemAvailable: 40 kB\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got.SwapTotalBytes != 0 || got.SwapFreeBytes != 0 {
		t.Errorf("swap should be zero, got %+v", got)
	}
}

func TestParseOSRelease(t *testing.T) {
	cases := map[string]string{
		"NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n": "Ubuntu 24.04 LTS",
		"PRETTY_NAME='Debian GNU/Linux 12'\n":                 "Debian GNU/Linux 12",
		"PRETTY_NAME=Arch\n":                                  "Arch",
		"NAME=Something\n":                                    "",
		"":                                                    "",
	}
	for in, want := range cases {
		if got := parseOSRelease(strings.NewReader(in)); got != want {
			t.Errorf("parseOSRelease(%q) = %q, want %q", in, got, want)
		}
	}
}

// writeTree creates files under root from a map of relative path to content.
func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSnapshotFromFixtureTree(t *testing.T) {
	proc, etc := t.TempDir(), t.TempDir()
	writeTree(t, proc, map[string]string{
		"uptime":               "3600.50 7000.00\n",
		"loadavg":              "1.00 0.50 0.25 2/100 4242\n",
		"meminfo":              meminfoFixture,
		"sys/kernel/hostname":  "example-host\n",
		"sys/kernel/osrelease": "6.8.0-generic\n",
	})
	writeTree(t, etc, map[string]string{
		"os-release": "PRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
	})
	fixed := time.Date(2026, 11, 24, 12, 30, 0, 500, time.UTC)
	r := &Reader{procDir: proc, etcDir: etc, now: func() time.Time { return fixed }}

	snap, err := r.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snap.Host.Hostname != "example-host" || snap.Host.Kernel != "6.8.0-generic" || snap.Host.OS != "Ubuntu 24.04 LTS" {
		t.Errorf("host = %+v", snap.Host)
	}
	if snap.UptimeSeconds != 3600 {
		t.Errorf("uptime = %d", snap.UptimeSeconds)
	}
	if snap.Load != [3]float64{1.00, 0.50, 0.25} {
		t.Errorf("load = %v", snap.Load)
	}
	if snap.Memory.TotalBytes != 8049168*1024 {
		t.Errorf("memory = %+v", snap.Memory)
	}
	if !snap.Time.Equal(time.Date(2026, 11, 24, 12, 30, 0, 0, time.UTC)) {
		t.Errorf("time = %v", snap.Time)
	}
}

func TestSnapshotMissingFile(t *testing.T) {
	r := &Reader{procDir: t.TempDir(), etcDir: t.TempDir(), now: time.Now}
	if _, err := r.Snapshot(); err == nil {
		t.Error("want error when proc files are missing")
	}
}

func TestHostWithoutOSRelease(t *testing.T) {
	proc := t.TempDir()
	writeTree(t, proc, map[string]string{
		"sys/kernel/hostname":  "h\n",
		"sys/kernel/osrelease": "k\n",
	})
	r := &Reader{procDir: proc, etcDir: t.TempDir(), now: time.Now}
	host, err := r.Host()
	if err != nil {
		t.Fatal(err)
	}
	if host.OS != "Linux" {
		t.Errorf("OS = %q, want fallback Linux", host.OS)
	}
}
