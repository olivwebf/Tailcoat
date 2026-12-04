package updates

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The sample follows the form of apt-get's simulation output. It has not
// been checked against a machine with updates waiting.
const sample = `NOTE: This is only a simulation!
      apt-get needs root privileges for real execution.
Reading package lists...
Building dependency tree...
Reading state information...
Calculating upgrade...
The following NEW packages will be installed:
  linux-image-6.8.0-50-generic
The following packages will be upgraded:
  base-files libssl3 openssl zlib1g
4 upgraded, 1 newly installed, 0 to remove and 0 not upgraded.
Inst base-files [13ubuntu10.1] (13ubuntu10.2 Ubuntu:24.04/noble-updates [amd64])
Conf base-files (13ubuntu10.2 Ubuntu:24.04/noble-updates [amd64])
Inst libssl3 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security, Ubuntu:24.04/noble-updates [amd64]) [openssl:amd64 ]
Inst openssl [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst linux-image-6.8.0-50-generic (6.8.0-50.51 Ubuntu:24.04/noble-security [amd64])
Inst zlib1g [1:1.3.dfsg-3.1ubuntu2] (1:1.3.dfsg-3.1ubuntu2.1 Debian-Security:12/stable-security [amd64])
Inst libssl3 [3.0.13-0ubuntu3.4] (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])
Inst --evil [1] (2 Ubuntu:24.04/noble-security [amd64])
Inst Bad/Name [1] (2 Ubuntu:24.04/noble-updates [amd64])
Inst no-parenthesis [1]
Remv old-thing [1.0]
Conf libssl3 (3.0.13-0ubuntu3.5 Ubuntu:24.04/noble-security [amd64])
`

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func fixture(t *testing.T, output string) *Reader {
	t.Helper()
	root := t.TempDir()
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	return &Reader{
		root: root, log: quiet(),
		now:      func() time.Time { return now },
		simulate: func(context.Context) ([]byte, error) { return []byte(output), nil },
	}
}

func TestParseSimulation(t *testing.T) {
	st := parseSimulation(sample)
	if st.Pending != 5 || st.Security != 4 || st.Truncated {
		t.Fatalf("pending %d, security %d: %+v", st.Pending, st.Security, st.Packages)
	}
	var got []string
	for _, p := range st.Packages {
		got = append(got, fmt.Sprintf("%s:%v", p.Name, p.Security))
	}
	// Security updates first, then by name. A package is counted once.
	want := "libssl3:true linux-image-6.8.0-50-generic:true openssl:true zlib1g:true base-files:false"
	if strings.Join(got, " ") != want {
		t.Errorf("packages = %s", strings.Join(got, " "))
	}
	// Nothing waiting.
	st = parseSimulation("Reading package lists...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
	if st.Pending != 0 || st.Security != 0 || st.Packages == nil || len(st.Packages) != 0 {
		t.Errorf("nothing pending: %+v", st)
	}
	// More than are named.
	var many strings.Builder
	for i := 0; i < MaxPackages+40; i++ {
		fmt.Fprintf(&many, "Inst pkg%03d [1] (2 Ubuntu:24.04/noble-updates [amd64])\n", i)
	}
	st = parseSimulation(many.String())
	if st.Pending != MaxPackages+40 || len(st.Packages) != MaxPackages || !st.Truncated {
		t.Errorf("many: pending %d, named %d, truncated %v", st.Pending, len(st.Packages), st.Truncated)
	}
	// Junk is not packages.
	if st := parseSimulation("Inst \x1b[2J [1] (2 x)\nInst\nInst a\n(((\n" + strings.Repeat("Inst x", 10000)); st.Pending != 0 {
		t.Errorf("junk: %+v", st)
	}
}

func TestCheckAndReboot(t *testing.T) {
	r := fixture(t, sample)
	if _, ok := r.Current(); ok {
		t.Fatal("a status before the first check")
	}
	if st := r.AlertState(); st.Known {
		t.Errorf("alert state before the first check: %+v", st)
	}
	r.Check(context.Background())
	st, ok := r.Current()
	if !ok || st.Manager != "apt" || st.Pending != 5 || st.RebootRequired || st.ListsUpdatedAt != nil || !st.CheckedAt.Equal(r.now()) {
		t.Fatalf("status = %+v", st)
	}
	if a := r.AlertState(); !a.Known || !a.SecurityPending || a.RebootRequired {
		t.Errorf("alert state = %+v", a)
	}

	// The system installs a kernel and asks for a reboot. That shows
	// without waiting for the next check.
	os.MkdirAll(filepath.Join(r.root, "var/run"), 0o755)
	os.WriteFile(filepath.Join(r.root, "var/run/reboot-required"), []byte("*** System restart required ***\n"), 0o644)
	os.WriteFile(filepath.Join(r.root, "var/run/reboot-required.pkgs"), []byte("linux-image-6.8.0-50-generic\nlinux-base\nlinux-base\n\n../../etc/passwd\n\x1b[2J\n"), 0o644)
	st, _ = r.Current()
	if !st.RebootRequired || strings.Join(st.RebootPackages, ",") != "linux-image-6.8.0-50-generic,linux-base" {
		t.Errorf("after the marker appeared: %v %q", st.RebootRequired, st.RebootPackages)
	}
	if !r.AlertState().RebootRequired {
		t.Error("alert state does not show the reboot")
	}
	// A directory of that name is not the marker.
	os.Remove(filepath.Join(r.root, "var/run/reboot-required"))
	os.Mkdir(filepath.Join(r.root, "var/run/reboot-required"), 0o755)
	if st, _ := r.Current(); st.RebootRequired {
		t.Error("a directory was taken for the reboot marker")
	}

	// When the lists were last refreshed.
	stamp := filepath.Join(r.root, "var/lib/apt/periodic/update-success-stamp")
	os.MkdirAll(filepath.Dir(stamp), 0o755)
	os.WriteFile(stamp, nil, 0o644)
	when := time.Date(2026, 11, 23, 6, 0, 0, 0, time.UTC)
	os.Chtimes(stamp, when, when)
	r.Check(context.Background())
	if st, _ := r.Current(); st.ListsUpdatedAt == nil || !st.ListsUpdatedAt.Equal(when) {
		t.Errorf("lists updated at %v", st.ListsUpdatedAt)
	}

	// apt-get failing keeps the last answer rather than claiming there is
	// nothing to install.
	r.simulate = func(context.Context) ([]byte, error) { return nil, errors.New("apt-get failed") }
	r.Check(context.Background())
	if st, ok := r.Current(); !ok || st.Pending != 5 {
		t.Errorf("after a failed check: %+v %v", st, ok)
	}
}
