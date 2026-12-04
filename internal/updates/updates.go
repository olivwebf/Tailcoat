// Package updates reports the package updates waiting to be installed, how
// many of them are security updates, and whether the machine needs a
// reboot.
//
// It supports apt, as found on Debian and Ubuntu. It asks apt-get to
// simulate an upgrade, which any user may do and which changes nothing, and
// reads the list of packages apt-get says it would install. It does not
// refresh the package lists: that needs root, and the system's own timer
// does it. How old the lists are is reported alongside.
package updates

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	// MaxPackages bounds how many pending packages are named.
	MaxPackages = 100

	// CheckEvery is how often the pending updates are worked out. The
	// answer changes only when the system refreshes its package lists or
	// installs something, a few times a day at most.
	CheckEvery = 30 * time.Minute

	runTimeout  = 60 * time.Second
	maxOutput   = 4 << 20
	maxRebootBy = 20
)

// Package is one package with an update waiting.
type Package struct {
	Name string `json:"name"`
	// Security is true if the update comes from a security archive.
	Security bool `json:"security"`
}

// Status is what is known about pending updates.
type Status struct {
	// Manager is the package manager asked: "apt".
	Manager string `json:"manager"`
	// Pending is how many packages have an update waiting, and Security
	// how many of those are security updates.
	Pending  int `json:"pending"`
	Security int `json:"security"`
	// Packages names them, security updates first, up to MaxPackages.
	Packages  []Package `json:"packages"`
	Truncated bool      `json:"truncated"`
	// RebootRequired is true if an installed update needs a reboot to
	// take effect. RebootPackages names what asked for it.
	RebootRequired bool     `json:"reboot_required"`
	RebootPackages []string `json:"reboot_packages,omitempty"`
	// CheckedAt is when this was worked out.
	CheckedAt time.Time `json:"checked_at"`
	// ListsUpdatedAt is when the system last refreshed its package
	// lists, if that can be told. Updates released since then are not
	// counted.
	ListsUpdatedAt *time.Time `json:"lists_updated_at,omitempty"`
}

// State is what an alert rule needs to know.
type State struct {
	Known           bool
	SecurityPending bool
	RebootRequired  bool
}

// Reader works out the pending updates.
type Reader struct {
	// simulate returns the output of a simulated upgrade.
	simulate func(ctx context.Context) ([]byte, error)
	// root is the directory the marker files are looked for under: "/"
	// outside tests.
	root string
	now  func() time.Time
	log  *slog.Logger

	mu      sync.Mutex
	status  *Status
	failing bool
}

var aptPaths = []string{"/usr/bin/apt-get", "/bin/apt-get"}

// NewReader returns a Reader. It fails if this is not an apt system.
func NewReader(log *slog.Logger) (*Reader, error) {
	path := ""
	for _, p := range aptPaths {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			path = p
			break
		}
	}
	if path == "" {
		return nil, errors.New("apt-get not found; only Debian and Ubuntu are supported so far")
	}
	return &Reader{
		root: "/",
		now:  time.Now,
		log:  log,
		simulate: func(ctx context.Context) ([]byte, error) {
			// -s: simulate, change nothing. NoLocking: do not take
			// apt's lock, which this user could not take anyway and
			// which would get in the way of a real upgrade.
			cmd := exec.CommandContext(ctx, path, "-s", "-o", "Debug::NoLocking=true", "dist-upgrade")
			cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
			cmd.Dir = "/"
			cmd.WaitDelay = time.Second
			var out limitedBuffer
			cmd.Stdout = &out
			if err := cmd.Run(); err != nil {
				return nil, errors.New("apt-get failed")
			}
			return out.buf.Bytes(), nil
		},
	}, nil
}

// limitedBuffer keeps at most maxOutput bytes of what is written to it.
type limitedBuffer struct{ buf bytes.Buffer }

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := maxOutput - l.buf.Len(); room > 0 {
		if len(p) > room {
			l.buf.Write(p[:room])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

// Run works out the pending updates now and then every CheckEvery, until
// ctx is cancelled.
func (r *Reader) Run(ctx context.Context) {
	tick := time.NewTicker(CheckEvery)
	defer tick.Stop()
	for {
		r.Check(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// Check works out the pending updates once.
func (r *Reader) Check(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	out, err := r.simulate(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil {
		if ctx.Err() == nil && !r.failing {
			r.log.Warn("cannot work out pending updates", "err", err)
		}
		r.failing = true
		return
	}
	r.failing = false
	st := parseSimulation(string(out))
	st.Manager = "apt"
	st.CheckedAt = r.now().UTC().Truncate(time.Second)
	st.RebootRequired, st.RebootPackages = r.rebootRequired()
	st.ListsUpdatedAt = r.listsUpdatedAt()
	r.status = &st
}

// Current returns the last result. The second value is false if there is
// none yet.
func (r *Reader) Current() (Status, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.status == nil {
		return Status{}, false
	}
	st := *r.status
	// The reboot marker is a file; look again so that a reboot shows at
	// once and not half an hour later.
	st.RebootRequired, st.RebootPackages = r.rebootRequired()
	return st, true
}

// AlertState returns what alert rules need.
func (r *Reader) AlertState() State {
	st, ok := r.Current()
	return State{Known: ok, SecurityPending: st.Security > 0, RebootRequired: st.RebootRequired}
}

var (
	packagePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9+.:-]{0,127}$`)
	// instLine is a line of apt-get's simulation that says a package
	// would be installed or upgraded:
	//   Inst libssl3 [3.0.2-0ubuntu1.15] (3.0.2-0ubuntu1.16 Ubuntu:22.04/jammy-security, Ubuntu:22.04/jammy-updates [amd64])
	// The first parenthesis holds the new version and where it comes
	// from.
	instLine = regexp.MustCompile(`^Inst (\S+) (?:\[[^\]]*\] )?\(([^)]*)\)`)
)

// parseSimulation reads the output of "apt-get -s dist-upgrade".
func parseSimulation(out string) Status {
	st := Status{Packages: []Package{}}
	seen := map[string]bool{}
	var all []Package
	for _, line := range strings.Split(out, "\n") {
		m := instLine.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil || !packagePattern.MatchString(m[1]) || seen[m[1]] {
			continue
		}
		seen[m[1]] = true
		// An update is a security update if any archive it comes from
		// is a security archive: "jammy-security", "Debian-Security".
		security := strings.Contains(strings.ToLower(m[2]), "security")
		all = append(all, Package{Name: m[1], Security: security})
		st.Pending++
		if security {
			st.Security++
		}
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].Security != all[j].Security {
			return all[i].Security
		}
		return all[i].Name < all[j].Name
	})
	if len(all) > MaxPackages {
		all, st.Truncated = all[:MaxPackages], true
	}
	st.Packages = append(st.Packages, all...)
	return st
}

// rebootRequired looks for the marker Debian and Ubuntu leave when an
// installed update needs a reboot, and the list of packages that asked.
func (r *Reader) rebootRequired() (bool, []string) {
	if info, err := os.Lstat(r.root + "/var/run/reboot-required"); err != nil || !info.Mode().IsRegular() {
		return false, nil
	}
	var names []string
	if data, err := os.ReadFile(r.root + "/var/run/reboot-required.pkgs"); err == nil && len(data) < 64<<10 {
		seen := map[string]bool{}
		for _, line := range strings.Split(string(data), "\n") {
			name := strings.TrimSpace(line)
			if packagePattern.MatchString(name) && !seen[name] && len(names) < maxRebootBy {
				seen[name] = true
				names = append(names, name)
			}
		}
	}
	return true, names
}

// listsUpdatedAt reports when the package lists were last refreshed: the
// stamp apt's own timer leaves, or failing that when the lists' directory
// last changed.
func (r *Reader) listsUpdatedAt() *time.Time {
	for _, path := range []string{"/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/lists"} {
		if info, err := os.Stat(r.root + path); err == nil {
			t := info.ModTime().UTC().Truncate(time.Second)
			return &t
		}
	}
	return nil
}
