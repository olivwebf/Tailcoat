// Package services reports the state of the systemd units named in the
// config.
//
// It runs `systemctl show` with a fixed argument list. Unit names come only
// from the validated config, are passed as separate arguments after "--",
// and no shell is involved.
package services

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

const (
	// cacheFor bounds how often systemctl runs, however often the API is
	// called.
	cacheFor = 2 * time.Second

	// runTimeout bounds one systemctl call.
	runTimeout = 5 * time.Second

	maxDescriptionLen = 200

	properties = "Id,Description,LoadState,ActiveState,SubState,StateChangeTimestamp"

	// With TZ=UTC and LC_ALL=C, systemd prints timestamps in this form.
	timestampLayout = "Mon 2006-01-02 15:04:05 MST"
)

// Status is the state of one unit.
type Status struct {
	// Unit is the name as written in the config. systemd may know the
	// unit under another name if the configured one is an alias.
	Unit        string `json:"unit"`
	Description string `json:"description,omitempty"`
	// LoadState is "loaded", "not-found", "masked" and so on.
	LoadState string `json:"load_state"`
	// ActiveState is "active", "inactive", "failed", "activating" and so on.
	ActiveState string `json:"active_state"`
	// SubState is specific to the unit type, such as "running" or "dead".
	SubState string `json:"sub_state"`
	// Since is when the unit last changed state. It is absent for a unit
	// that has not changed state since boot.
	Since *time.Time `json:"since,omitempty"`
}

// runner returns the output of `systemctl show` for units.
type runner func(ctx context.Context, units []string) ([]byte, error)

// Reader reports the state of a fixed list of units.
type Reader struct {
	units []string
	run   runner
	now   func() time.Time

	mu       sync.Mutex
	cached   []Status
	cachedAt time.Time
}

// systemctlPaths are the only places the binary is looked for. PATH is not
// consulted.
var systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}

// NewReader returns a Reader for units. It fails if systemctl is not
// installed.
func NewReader(units []string) (*Reader, error) {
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
		units: append([]string(nil), units...),
		run:   systemctlRunner(path),
		now:   time.Now,
	}, nil
}

func systemctlRunner(path string) runner {
	return func(ctx context.Context, units []string) ([]byte, error) {
		args := append([]string{"show", "--no-pager", "--property=" + properties, "--"}, units...)
		cmd := exec.CommandContext(ctx, path, args...)
		// A fixed environment: timestamps in UTC and untranslated, and
		// nothing inherited from the agent.
		cmd.Env = []string{"TZ=UTC", "LC_ALL=C"}
		cmd.WaitDelay = time.Second
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("systemctl show: %w: %s", err, strings.TrimSpace(firstLine(stderr.String())))
		}
		return out, nil
	}
}

// Statuses returns the state of every configured unit, in config order. A
// result is reused for a short time, so frequent API calls do not each start
// a process.
func (r *Reader) Statuses(ctx context.Context) ([]Status, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.units) == 0 {
		return []Status{}, nil
	}
	if r.cached != nil && r.now().Sub(r.cachedAt) < cacheFor {
		return copyStatuses(r.cached), nil
	}

	ctx, cancel := context.WithTimeout(ctx, runTimeout)
	defer cancel()
	out, err := r.run(ctx, r.units)
	if err != nil {
		return nil, err
	}
	statuses, err := parseShow(out, r.units)
	if err != nil {
		return nil, err
	}
	r.cached = statuses
	r.cachedAt = r.now()
	return copyStatuses(statuses), nil
}

// parseShow reads the output of `systemctl show` for several units: one
// block of Key=Value lines per unit, in the order the units were given,
// separated by blank lines.
//
// Blocks are matched to units by position, not by the Id property, because
// systemd reports an alias under its real name.
func parseShow(out []byte, units []string) ([]Status, error) {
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
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("systemctl output has a line without '='")
		}
		current[key] = value
	}
	flush()

	if len(blocks) != len(units) {
		return nil, fmt.Errorf("systemctl described %d units, expected %d", len(blocks), len(units))
	}

	statuses := make([]Status, len(units))
	for i, unit := range units {
		b := blocks[i]
		st := Status{
			Unit:        unit,
			Description: truncate(b["Description"], maxDescriptionLen),
			LoadState:   b["LoadState"],
			ActiveState: b["ActiveState"],
			SubState:    b["SubState"],
		}
		if st.LoadState == "" || st.ActiveState == "" {
			return nil, fmt.Errorf("systemctl output for unit %d lacks LoadState or ActiveState", i)
		}
		if ts := b["StateChangeTimestamp"]; ts != "" && ts != "n/a" {
			if t, err := time.Parse(timestampLayout, ts); err == nil {
				t = t.UTC()
				st.Since = &t
			}
		}
		statuses[i] = st
	}
	return statuses, nil
}

func copyStatuses(in []Status) []Status {
	out := make([]Status, len(in))
	for i, s := range in {
		out[i] = s
		if s.Since != nil {
			t := *s.Since
			out[i].Since = &t
		}
	}
	return out
}

// truncate shortens s to at most max bytes without splitting a character.
func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8Start(s[cut]) {
		cut--
	}
	return s[:cut]
}

// utf8Start reports whether b begins a UTF-8 character.
func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}
