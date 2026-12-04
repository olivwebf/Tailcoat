package security

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Newer systems no longer keep the file that used to say who is logged in:
// it cannot hold a date past 2038. systemd's login manager knows instead,
// so it is asked first, and the old file is the fallback.

const (
	maxSessions = 64

	// How systemd prints a time when asked in English and in UTC.
	sessionTimeLayout = "Mon 2006-01-02 15:04:05 MST"
)

var sessionIDPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$`)

// logindSessions asks systemd's login manager who is logged in. known is
// false if it cannot be asked, which is different from nobody being
// logged in.
func logindSessions(ctx context.Context) (logins []Login, known bool) {
	var loginctl string
	for _, path := range []string{"/usr/bin/loginctl", "/bin/loginctl"} {
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			loginctl = path
			break
		}
	}
	if loginctl == "" {
		return nil, false
	}
	run := func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, loginctl, args...)
		cmd.Env = []string{"TZ=UTC", "LC_ALL=C"}
		var out bytes.Buffer
		cmd.Stdout = &limitedWriter{w: &out, left: 256 << 10}
		err := cmd.Run()
		return out.Bytes(), err
	}
	list, err := run("list-sessions", "--no-legend", "--no-pager")
	if err != nil {
		return nil, false
	}
	ids := parseSessionIDs(list)
	if len(ids) == 0 {
		return []Login{}, true
	}
	// A session can end between the two questions, which makes the
	// second fail for that one session. What it did print is still good.
	args := []string{"show-session", "--no-pager", "-p", "Id", "-p", "Name", "-p", "TTY", "-p", "RemoteHost",
		"-p", "Class", "-p", "State", "-p", "Timestamp", "-p", "Service", "--"}
	shown, err := run(append(args, ids...)...)
	if err != nil && len(shown) == 0 {
		return nil, false
	}
	return parseSessions(shown), true
}

// limitedWriter passes on at most left bytes and quietly drops the rest.
type limitedWriter struct {
	w    *bytes.Buffer
	left int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if n := len(p); n > l.left {
		l.w.Write(p[:l.left])
		l.left = 0
		return n, nil
	}
	l.left -= len(p)
	return l.w.Write(p)
}

// parseSessionIDs reads the output of "loginctl list-sessions --no-legend":
// one session a line, its ID first. The other columns differ between
// versions of systemd and are not used.
func parseSessionIDs(out []byte) []string {
	var ids []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 4096), 4096)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// The second column is the user's number. A line without one
		// is not a session: a heading, or the count at the end.
		if len(f) < 2 || !sessionIDPattern.MatchString(f[0]) || seen[f[0]] {
			continue
		}
		if _, err := strconv.ParseUint(f[1], 10, 32); err != nil {
			continue
		}
		seen[f[0]] = true
		ids = append(ids, f[0])
		if len(ids) >= maxSessions {
			break
		}
	}
	return ids
}

// parseSessions reads the output of "loginctl show-session": for each
// session a block of Key=Value lines, the blocks separated by a blank
// line. Only a person's own sessions are kept: not the greeter's, not the
// per-user service manager's, and not one that is closing.
func parseSessions(out []byte) []Login {
	logins := []Login{}
	block := map[string]string{}
	flush := func() {
		defer func() { block = map[string]string{} }()
		user := Clean(block["Name"])
		if user == "" || block["Class"] != "user" || block["State"] == "closing" {
			return
		}
		at, err := time.Parse(sessionTimeLayout, block["Timestamp"])
		if err != nil {
			return
		}
		line := Clean(block["TTY"])
		if line == "" {
			// A session with no terminal, such as a file transfer
			// or a remote command: say what started it instead.
			line = Clean(block["Service"])
		}
		logins = append(logins, Login{User: user, Line: line, Host: Clean(block["RemoteHost"]), Time: at.UTC()})
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 4096), 4096)
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if key, value, ok := strings.Cut(line, "="); ok {
			block[key] = value
		}
	}
	flush()
	sort.SliceStable(logins, func(i, j int) bool { return logins[i].Time.Before(logins[j].Time) })
	if len(logins) > MaxLogins {
		logins = logins[len(logins)-MaxLogins:]
	}
	return logins
}
