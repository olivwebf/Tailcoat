// Package timers reports systemd's timers: when each last ran, when it will
// next run, and how the unit it starts last ended.
//
// It asks systemctl, which any user may do. The requests are fixed; nothing
// from the network reaches a command line.
package timers

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxTimers bounds how many timers are reported.
	MaxTimers = 100

	cacheFor   = 10 * time.Second
	runTimeout = 8 * time.Second

	// timestampLayout is how systemctl prints a time with TZ=UTC and
	// LC_ALL=C.
	timestampLayout = "Mon 2006-01-02 15:04:05 MST"

	maxText = 128
)

// Timer is one systemd timer.
type Timer struct {
	Unit        string `json:"unit"`
	Description string `json:"description,omitempty"`
	// Activates is the unit the timer starts.
	Activates string `json:"activates,omitempty"`
	// Active is false for a timer that is installed but not running, so
	// will never fire.
	Active bool `json:"active"`
	// LastRun is when the timer last fired, and NextRun when it will
	// next. Either is absent if systemd does not say.
	LastRun *time.Time `json:"last_run,omitempty"`
	NextRun *time.Time `json:"next_run,omitempty"`
	// LastResult is how the activated unit last ended: "success", or
	// systemd's word for the failure, such as "exit-code" or "timeout".
	LastResult   string `json:"last_result,omitempty"`
	LastExitCode *int   `json:"last_exit_code,omitempty"`
	// Running is true while the activated unit is running.
	Running bool `json:"running"`
}

// runner runs systemctl with the given arguments and returns its output.
type runner func(ctx context.Context, args ...string) ([]byte, error)

// Reader lists the machine's timers.
type Reader struct {
	run runner
	now func() time.Time
	// uptime returns how long the machine has been up.
	uptime func() (time.Duration, bool)

	mu       sync.Mutex
	cached   []Timer
	cachedAt time.Time
}

var systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}

// NewReader returns a Reader. It fails if systemctl is not installed.
func NewReader() (*Reader, error) {
	path := ""
	for _, p := range systemctlPaths {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			path = p
			break
		}
	}
	if path == "" {
		return nil, errors.New("systemctl not found")
	}
	return &Reader{
		now:    time.Now,
		uptime: procUptime,
		run: func(ctx context.Context, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, path, args...)
			cmd.Env = []string{"TZ=UTC", "LC_ALL=C"}
			cmd.WaitDelay = time.Second
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil {
				return nil, errors.New("systemctl failed")
			}
			return out, nil
		},
	}, nil
}

func procUptime() (time.Duration, bool) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, false
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, false
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || secs < 0 || secs > 20*365*24*3600 {
		return 0, false
	}
	return time.Duration(secs * float64(time.Second)), true
}

var (
	timerPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:\\-]*\.timer$`)
	unitPattern  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:\\-]*\.[a-z]+$`)
)

// List returns every timer, sorted by name. A result is reused for a few
// seconds.
func (r *Reader) List(ctx context.Context) ([]Timer, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cached != nil && r.now().Sub(r.cachedAt) < cacheFor {
		return append([]Timer{}, r.cached...), nil
	}
	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()

	out, err := r.run(ctx, "list-units", "--type=timer", "--all", "--plain", "--no-legend", "--no-pager")
	if err != nil {
		return nil, err
	}
	names := parseUnitList(out)
	timers := make([]Timer, 0, len(names))
	if len(names) > 0 {
		args := append([]string{"show", "--no-pager", "--property=Description,ActiveState,Unit,LastTriggerUSec,NextElapseUSecRealtime,NextElapseUSecMonotonic", "--"}, names...)
		out, err := r.run(ctx, args...)
		if err != nil {
			return nil, err
		}
		blocks := parseBlocks(out)
		if len(blocks) != len(names) {
			return nil, errors.New("systemctl described a different number of timers than it listed")
		}
		up, haveUp := r.uptime()
		now := r.now()
		for i, name := range names {
			b := blocks[i]
			t := Timer{Unit: name, Description: clean(b["Description"]), Active: b["ActiveState"] == "active"}
			if unitPattern.MatchString(b["Unit"]) {
				t.Activates = b["Unit"]
			}
			t.LastRun = parseTimestamp(b["LastTriggerUSec"])
			t.NextRun = parseTimestamp(b["NextElapseUSecRealtime"])
			if t.NextRun == nil && haveUp {
				// A timer set relative to boot or to its last run says
				// when it is due as a time since boot.
				if d, ok := parseTimespan(b["NextElapseUSecMonotonic"]); ok {
					next := now.Add(-up).Add(d).UTC().Truncate(time.Second)
					t.NextRun = &next
				}
			}
			timers = append(timers, t)
		}

		// How the unit each timer starts last ended.
		var activated []string
		index := map[string][]int{}
		for i, t := range timers {
			if t.Activates == "" {
				continue
			}
			if _, seen := index[t.Activates]; !seen {
				activated = append(activated, t.Activates)
			}
			index[t.Activates] = append(index[t.Activates], i)
		}
		if len(activated) > 0 {
			args := append([]string{"show", "--no-pager", "--property=Result,ExecMainStatus,ActiveState", "--"}, activated...)
			if out, err := r.run(ctx, args...); err == nil {
				if blocks := parseBlocks(out); len(blocks) == len(activated) {
					for j, unit := range activated {
						b := blocks[j]
						for _, i := range index[unit] {
							running := b["ActiveState"] == "active" || b["ActiveState"] == "activating"
							timers[i].Running = running
							// A unit that has never run reports
							// "success" too, so the result means
							// something only once the timer has fired.
							if timers[i].LastRun == nil {
								continue
							}
							timers[i].LastResult = clean(b["Result"])
							if code, err := strconv.Atoi(b["ExecMainStatus"]); err == nil && code >= 0 && code <= 255 && !running {
								timers[i].LastExitCode = &code
							}
						}
					}
				}
			}
		}
	}
	r.cached, r.cachedAt = timers, r.now()
	return append([]Timer{}, timers...), nil
}

// parseUnitList picks the timer names out of "systemctl list-units". The
// name is the first word of a line that looks like one; anything else on the
// line, and any line that is not about a timer, is ignored.
func parseUnitList(out []byte) []string {
	var names []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		for _, word := range strings.Fields(line) {
			if timerPattern.MatchString(word) && len(word) <= 255 {
				if !seen[word] && len(names) < MaxTimers {
					seen[word] = true
					names = append(names, word)
				}
				break
			}
			// The name comes first, after at most a status mark.
			if len(word) > 3 {
				break
			}
		}
	}
	return names
}

// parseBlocks reads the output of "systemctl show" for several units: one
// block of Key=Value lines per unit, separated by blank lines.
func parseBlocks(out []byte) []map[string]string {
	var blocks []map[string]string
	current := map[string]string{}
	flush := func() {
		if len(current) > 0 {
			blocks = append(blocks, current)
			current = map[string]string{}
		}
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			flush()
			continue
		}
		if key, value, ok := strings.Cut(line, "="); ok {
			current[key] = value
		}
	}
	flush()
	return blocks
}

func parseTimestamp(s string) *time.Time {
	if s == "" || s == "n/a" {
		return nil
	}
	t, err := time.Parse(timestampLayout, s)
	if err != nil || t.Year() < 1971 {
		return nil
	}
	t = t.UTC()
	return &t
}

var timespanUnits = map[string]time.Duration{
	"us": time.Microsecond, "ms": time.Millisecond, "s": time.Second, "min": time.Minute, "h": time.Hour,
	"d": 24 * time.Hour, "w": 7 * 24 * time.Hour, "month": 2629800 * time.Second, "y": 31557600 * time.Second,
}

var timespanPart = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)(us|ms|s|min|h|d|w|month|y)$`)

// parseTimespan reads a span of time as systemd prints one, such as
// "1h 30min 5.123s".
func parseTimespan(s string) (time.Duration, bool) {
	fields := strings.Fields(s)
	if len(fields) == 0 || len(fields) > 9 {
		return 0, false
	}
	var total time.Duration
	for _, f := range fields {
		m := timespanPart.FindStringSubmatch(f)
		if m == nil {
			return 0, false
		}
		n, err := strconv.ParseFloat(m[1], 64)
		if err != nil || n > 1e6 {
			return 0, false
		}
		total += time.Duration(n * float64(timespanUnits[m[2]]))
	}
	if total <= 0 || total > 20*365*24*time.Hour {
		return 0, false
	}
	return total, true
}

// clean bounds a piece of text from systemd and removes anything that is not
// printable.
func clean(s string) string {
	out := make([]rune, 0, len(s))
	size := 0
	for _, r := range s {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			r = '�'
		}
		n := utf8.RuneLen(r)
		if size+n > maxText {
			break
		}
		out = append(out, r)
		size += n
	}
	return string(out)
}
