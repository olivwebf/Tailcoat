package security

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// MaxLogins bounds each list of logins.
	MaxLogins = 20

	cacheFor = 10 * time.Second

	// overviewTimeout bounds one gathering of the overview, most of
	// which is waiting for systemd to answer.
	overviewTimeout = 6 * time.Second
)

// Login is one login session.
type Login struct {
	User string `json:"user"`
	// Line is the terminal, such as "pts/0".
	Line string `json:"line,omitempty"`
	// Host is where it came from, for a remote login.
	Host string    `json:"host,omitempty"`
	Time time.Time `json:"time"`
}

// Firewall is what can be told about the firewall without root.
type Firewall struct {
	// Kind is "ufw", "firewalld" or "unknown". Unknown does not mean
	// there is no firewall: rules set directly with nftables or iptables
	// cannot be seen without root.
	Kind string `json:"kind"`
	// Enabled is whether that firewall is switched on. Absent when Kind
	// is "unknown".
	Enabled *bool `json:"enabled,omitempty"`
}

// Overview is what the agent can gather by itself. Failed logins are not
// here: the file that records them is readable only by root, so they come
// from the helper.
type Overview struct {
	// LoggedIn is who has a session now. LoggedInKnown is false if the
	// system keeps no record of sessions where it is looked for, in
	// which case an empty list does not mean nobody is logged in.
	LoggedIn      []Login `json:"logged_in"`
	LoggedInKnown bool    `json:"logged_in_known"`
	// RecentLogins is the latest logins, newest first, and
	// RecentLoginsKnown whether the history of logins could be read.
	RecentLogins      []Login  `json:"recent_logins"`
	RecentLoginsKnown bool     `json:"recent_logins_known"`
	Firewall          Firewall `json:"firewall"`
	// Listening is every listening TCP port and bound UDP port, those
	// reachable from other machines first.
	Listening      []Port `json:"listening"`
	ListeningKnown bool   `json:"listening_known"`
	// ListeningTruncated is true if there were more listening sockets
	// than are listed. Exposed ones are kept ahead of local ones.
	ListeningTruncated bool `json:"listening_truncated"`
}

// Reader gathers the overview.
type Reader struct {
	// root is "/" outside tests.
	root string
	// sessions asks the login manager who is logged in.
	sessions func(ctx context.Context) (logins []Login, known bool)
	// firewalld reports whether the firewalld service is active.
	firewalld func(ctx context.Context) (active, known bool)
	userName  func(uid uint32) string
	// ifaces maps each address the machine holds to its interface. It
	// may be nil, and then no address is known to be any interface's.
	ifaces func() map[netip.Addr]string

	mu       sync.Mutex
	cached   *Overview
	cachedAt time.Time
}

// NewReader returns a Reader for this machine.
func NewReader() *Reader {
	return &Reader{root: "/", sessions: logindSessions, firewalld: firewalldActive, userName: lookupName, ifaces: interfaceAddrs}
}

// interfaceAddrs lists the machine's addresses by interface.
func interfaceAddrs() map[netip.Addr]string {
	out := map[netip.Addr]string{}
	list, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, ifc := range list {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out[p.Addr().Unmap()] = ifc.Name
			}
		}
	}
	return out
}

func lookupName(uid uint32) string {
	id := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(id); err == nil {
		return Clean(u.Username)
	}
	return id
}

// firewalldActive asks systemd whether firewalld is running.
func firewalldActive(ctx context.Context) (active, known bool) {
	for _, path := range []string{"/usr/bin/systemctl", "/bin/systemctl"} {
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			continue
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, "is-active", "--quiet", "firewalld.service")
		cmd.Env = []string{"LC_ALL=C"}
		err := cmd.Run()
		if err == nil {
			return true, true
		}
		// Exit status 3 is "not active", which is an answer. Anything
		// else, such as systemd not running, is not.
		var exit *exec.ExitError
		if asExit(err, &exit) && exit.ExitCode() == 3 {
			return false, true
		}
		return false, false
	}
	return false, false
}

func asExit(err error, target **exec.ExitError) bool {
	e, ok := err.(*exec.ExitError)
	if ok {
		*target = e
	}
	return ok
}

// Overview gathers everything. A result is reused for a few seconds.
func (r *Reader) Overview(ctx context.Context) Overview {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cached != nil && time.Since(r.cachedAt) < cacheFor {
		return *r.cached
	}
	// The answer is kept for everyone who asks next, so it is not cut
	// short because the one who asked first hung up; and it is bounded,
	// so a login manager that does not answer cannot hold up a request
	// for longer than the server allows one to take.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), overviewTimeout)
	defer cancel()
	o := Overview{LoggedIn: []Login{}, RecentLogins: []Login{}, Listening: []Port{}}

	// Who is logged in now: the login manager if it answers, and
	// otherwise the file older systems keep.
	if logins, known := r.sessions(ctx); known {
		o.LoggedInKnown = true
		if logins != nil {
			o.LoggedIn = logins
		}
	} else if f, err := os.Open(filepath.Join(r.root, "var/run/utmp")); err == nil {
		o.LoggedInKnown = true
		for _, rec := range ParseRecords(io.LimitReader(f, maxTail)) {
			if rec.Type == typeUserProcess && rec.User != "" && len(o.LoggedIn) < MaxLogins {
				o.LoggedIn = append(o.LoggedIn, Login{User: rec.User, Line: rec.Line, Host: rec.Host, Time: rec.Time})
			}
		}
		f.Close()
	}
	// The latest logins, from the history. A system that has moved its
	// history into a database can still have the old file lying about,
	// no longer written; reading that would pass off old news as the
	// latest.
	if _, err := os.Lstat(filepath.Join(r.root, "var/log/wtmp.db")); err != nil {
		if records, _, err := ReadRecordTail(filepath.Join(r.root, "var/log/wtmp")); err == nil {
			o.RecentLoginsKnown = true
			for i := len(records) - 1; i >= 0 && len(o.RecentLogins) < MaxLogins; i-- {
				rec := records[i]
				if rec.Type == typeUserProcess && rec.User != "" {
					o.RecentLogins = append(o.RecentLogins, Login{User: rec.User, Line: rec.Line, Host: rec.Host, Time: rec.Time})
				}
			}
		}
	}

	o.Firewall = r.firewall(ctx)

	// Listening ports.
	var ifaces map[netip.Addr]string
	if r.ifaces != nil {
		ifaces = r.ifaces()
	}
	ephemeral := DefaultEphemeral
	if data, err := os.ReadFile(filepath.Join(r.root, "proc/sys/net/ipv4/ip_local_port_range")); err == nil {
		if e, ok := parseEphemeral(data); ok {
			ephemeral = e
		}
	}
	var ports []Port
	for _, t := range []struct{ file, proto, state string }{
		{"proc/net/tcp", "tcp", "0A"}, {"proc/net/tcp6", "tcp", "0A"},
		{"proc/net/udp", "udp", "07"}, {"proc/net/udp6", "udp", "07"},
	} {
		f, err := os.Open(filepath.Join(r.root, t.file))
		if err != nil {
			continue
		}
		o.ListeningKnown = true
		sockets, cut := ParseSockets(f, t.state)
		o.ListeningTruncated = o.ListeningTruncated || cut
		ports = append(ports, portsFrom(t.proto, sockets, r.userName, ifaces, ephemeral)...)
		f.Close()
	}
	// The same port on IPv4 and IPv6 is two entries, which is the truth.
	seen := map[string]bool{}
	for _, p := range ports {
		key := p.Proto + "|" + p.Address + "|" + strconv.Itoa(p.Port)
		if !seen[key] {
			seen[key] = true
			o.Listening = append(o.Listening, p)
		}
	}
	if len(o.Listening) > MaxPorts {
		// Too many to list. Say so, and keep the exposed ones: a
		// list that had room for a local port and not for an open
		// one would hide the thing it is for.
		o.ListeningTruncated = true
		sort.SliceStable(o.Listening, func(i, j int) bool { return o.Listening[i].Exposed && !o.Listening[j].Exposed })
		o.Listening = o.Listening[:MaxPorts]
	}
	sortPorts(o.Listening)

	r.cached, r.cachedAt = &o, time.Now()
	return o
}

// firewall reports what can be seen without root: ufw's own setting, which
// is in a file anyone can read, or whether firewalld is running.
func (r *Reader) firewall(ctx context.Context) Firewall {
	if data, err := os.ReadFile(filepath.Join(r.root, "etc/ufw/ufw.conf")); err == nil && len(data) < 64<<10 {
		for _, line := range strings.Split(string(data), "\n") {
			key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
			if ok && strings.TrimSpace(key) == "ENABLED" {
				on := strings.EqualFold(strings.Trim(strings.TrimSpace(value), `"'`), "yes")
				return Firewall{Kind: "ufw", Enabled: &on}
			}
		}
	}
	if active, known := r.firewalld(ctx); known && active {
		return Firewall{Kind: "firewalld", Enabled: &active}
	}
	return Firewall{Kind: "unknown"}
}

// FailedLogin is one failed login attempt.
type FailedLogin struct {
	Time time.Time `json:"time"`
	// User is the account the attempt was for, if it is an account that
	// exists on this server. It is empty otherwise: what was typed where
	// a user name belongs is sometimes a password.
	User string `json:"user,omitempty"`
	// KnownUser is whether the attempt named an existing account.
	KnownUser bool   `json:"known_user"`
	Host      string `json:"host,omitempty"`
}

// FailedLogins summarizes the record of failed login attempts.
type FailedLogins struct {
	// Last24h is how many attempts failed in the last 24 hours. If More
	// is true the record was too long to read whole and the real figure
	// may be higher.
	Last24h int  `json:"last_24h"`
	More    bool `json:"more"`
	// Recent is the latest attempts, newest first.
	Recent []FailedLogin `json:"recent"`
	// TopHosts is where most of the last day's attempts came from.
	TopHosts []HostCount `json:"top_hosts"`
}

// HostCount is how many failed attempts came from one address.
type HostCount struct {
	Host  string `json:"host"`
	Count int    `json:"count"`
}

// ReadFailedLogins reads the record of failed logins under root, which is
// "/" outside tests. It needs root's permissions, so the helper calls it.
// userExists reports whether a name is an account on this server.
func ReadFailedLogins(root string, now time.Time, userExists func(string) bool) (FailedLogins, error) {
	records, more, err := ReadRecordTail(filepath.Join(root, "var/log/btmp"))
	if err != nil {
		return FailedLogins{}, err
	}
	out := FailedLogins{Recent: []FailedLogin{}, TopHosts: []HostCount{}}
	hosts := map[string]int{}
	exists := map[string]bool{}
	dayAgo := now.Add(-24 * time.Hour)
	// oldestInWindow stays true while nothing read is older than a day.
	oldestInWindow := true
	for i := len(records) - 1; i >= 0; i-- {
		rec := records[i]
		if rec.Type != typeLoginProcess && rec.Type != typeUserProcess {
			continue
		}
		switch {
		case rec.Time.After(now.Add(time.Hour)):
			// Stamped in the future: a clock that was wrong when it
			// was written. Listed, not counted.
		case rec.Time.After(dayAgo):
			out.Last24h++
			if rec.Host != "" {
				hosts[rec.Host]++
			}
		default:
			oldestInWindow = false
		}
		if len(out.Recent) < MaxLogins {
			known, checked := exists[rec.User]
			if !checked {
				known = rec.User != "" && userExists(rec.User)
				exists[rec.User] = known
			}
			f := FailedLogin{Time: rec.Time, KnownUser: known, Host: rec.Host}
			if known {
				f.User = rec.User
			}
			out.Recent = append(out.Recent, f)
		}
	}
	// If the file was cut and everything read falls inside the day, there
	// were more attempts than were counted.
	out.More = more && oldestInWindow
	for host, n := range hosts {
		out.TopHosts = append(out.TopHosts, HostCount{Host: host, Count: n})
	}
	sort.Slice(out.TopHosts, func(i, j int) bool {
		if out.TopHosts[i].Count != out.TopHosts[j].Count {
			return out.TopHosts[i].Count > out.TopHosts[j].Count
		}
		return out.TopHosts[i].Host < out.TopHosts[j].Host
	})
	if len(out.TopHosts) > 5 {
		out.TopHosts = out.TopHosts[:5]
	}
	return out, nil
}
