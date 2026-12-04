package timers

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// The fixtures follow the form of systemctl's output with TZ=UTC and
// LC_ALL=C. They have not been checked against a running systemd.
const listOutput = `apt-daily.timer             loaded active   waiting Daily apt download activities
backup@nightly.timer        loaded active   waiting Nightly backup
logrotate.timer             loaded active   waiting Daily rotation of log files
  old.timer                 loaded inactive dead    An old timer
* failing.timer             loaded failed   failed  A timer that failed
not-a-timer.service         loaded active   running Something else
--now.timer                 loaded active   waiting An option in disguise
`

const showTimers = `Description=Daily apt download activities
ActiveState=active
Unit=apt-daily.service
NextElapseUSecRealtime=Wed 2026-11-25 06:12:33 UTC
NextElapseUSecMonotonic=0
LastTriggerUSec=Tue 2026-11-24 06:40:01 UTC

Description=Nightly backup
ActiveState=active
Unit=backup@nightly.service
NextElapseUSecRealtime=Wed 2026-11-25 03:00:00 UTC
LastTriggerUSec=Tue 2026-11-24 03:00:00 UTC

Description=Daily rotation of log files
ActiveState=active
Unit=logrotate.service
NextElapseUSecRealtime=
NextElapseUSecMonotonic=1d 2h 30min
LastTriggerUSec=n/a

Description=An old timer
ActiveState=inactive
Unit=old.service
LastTriggerUSec=n/a

Description=A timer` + "\x1b[2J" + ` that failed
ActiveState=failed
Unit=../../etc/passwd
LastTriggerUSec=Mon 2026-11-23 00:00:00 UTC
`

const showServices = `Result=success
ExecMainStatus=0
ActiveState=inactive

Result=exit-code
ExecMainStatus=3
ActiveState=failed

Result=success
ExecMainStatus=0
ActiveState=activating

Result=success
ExecMainStatus=0
ActiveState=inactive
`

func fixtureReader(t *testing.T) (*Reader, *[][]string) {
	t.Helper()
	var calls [][]string
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	r := &Reader{
		now:    func() time.Time { return now },
		uptime: func() (time.Duration, bool) { return 10 * time.Hour, true },
		run: func(_ context.Context, args ...string) ([]byte, error) {
			calls = append(calls, args)
			switch {
			case args[0] == "list-units":
				return []byte(listOutput), nil
			case strings.Contains(args[2], "LastTriggerUSec"):
				return []byte(showTimers), nil
			default:
				return []byte(showServices), nil
			}
		},
	}
	return r, &calls
}

func TestList(t *testing.T) {
	r, calls := fixtureReader(t)
	list, err := r.List(context.Background())
	if err != nil || len(list) != 5 {
		t.Fatalf("%d timers, %v: %+v", len(list), err, list)
	}
	apt, backup, rotate, old, failing := list[0], list[1], list[2], list[3], list[4]

	if apt.Unit != "apt-daily.timer" || apt.Activates != "apt-daily.service" || !apt.Active || apt.Description != "Daily apt download activities" ||
		!apt.LastRun.Equal(time.Date(2026, 11, 24, 6, 40, 1, 0, time.UTC)) || !apt.NextRun.Equal(time.Date(2026, 11, 25, 6, 12, 33, 0, time.UTC)) ||
		apt.LastResult != "success" || apt.LastExitCode == nil || *apt.LastExitCode != 0 || apt.Running {
		t.Errorf("apt = %+v", apt)
	}
	if backup.LastResult != "exit-code" || backup.LastExitCode == nil || *backup.LastExitCode != 3 {
		t.Errorf("backup = %+v", backup)
	}
	// Due as a time since boot: the machine has been up ten hours, and it
	// is due 26.5 hours after boot.
	if rotate.NextRun == nil || !rotate.NextRun.Equal(time.Date(2026, 11, 25, 4, 30, 0, 0, time.UTC)) {
		t.Errorf("logrotate next run = %v", rotate.NextRun)
	}
	// Never fired: nothing is claimed about how it went. Its unit is
	// starting right now.
	if rotate.LastRun != nil || rotate.LastResult != "" || rotate.LastExitCode != nil || !rotate.Running {
		t.Errorf("logrotate = %+v", rotate)
	}
	if old.Active || old.NextRun != nil || old.LastRun != nil {
		t.Errorf("old = %+v", old)
	}
	// Text from systemd is cleaned, and a unit name that is not one is
	// not passed on or asked about.
	if strings.ContainsRune(failing.Description, 0x1b) || failing.Activates != "" || failing.Active {
		t.Errorf("failing = %+v", failing)
	}

	// The commands are fixed, the names come after "--", and only names
	// that look like timers are asked about.
	c := *calls
	if len(c) != 3 || strings.Join(c[0], " ") != "list-units --type=timer --all --plain --no-legend --no-pager" {
		t.Fatalf("calls = %q", c)
	}
	if got := strings.Join(c[1][3:], " "); got != "-- apt-daily.timer backup@nightly.timer logrotate.timer old.timer failing.timer" {
		t.Errorf("timers asked about: %q", got)
	}
	if got := strings.Join(c[2][3:], " "); got != "-- apt-daily.service backup@nightly.service logrotate.service old.service" {
		t.Errorf("services asked about: %q", got)
	}

	// A second call within a few seconds does not run systemctl again.
	r.List(context.Background())
	if len(*calls) != 3 {
		t.Errorf("%d systemctl runs for two calls", len(*calls))
	}
}

func TestListFailures(t *testing.T) {
	r, _ := fixtureReader(t)
	r.run = func(context.Context, ...string) ([]byte, error) { return nil, errors.New("systemctl failed") }
	if _, err := r.List(context.Background()); err == nil {
		t.Error("no error when systemctl fails")
	}
	// No timers at all is an empty list.
	r.run = func(context.Context, ...string) ([]byte, error) { return []byte("\n"), nil }
	if list, err := r.List(context.Background()); err != nil || list == nil || len(list) != 0 {
		t.Errorf("no timers: %v %v", list, err)
	}
	// systemctl describing fewer units than it listed is not guessed at.
	r, _ = fixtureReader(t)
	inner := r.run
	r.run = func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "show" {
			return []byte("Description=only one\nActiveState=active\n"), nil
		}
		return inner(ctx, args...)
	}
	if _, err := r.List(context.Background()); err == nil {
		t.Error("accepted a description of the wrong number of timers")
	}
	// The services' results being unreadable costs only those fields.
	r, _ = fixtureReader(t)
	inner = r.run
	r.run = func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "show" && strings.Contains(args[2], "Result") {
			return nil, errors.New("failed")
		}
		return inner(ctx, args...)
	}
	if list, err := r.List(context.Background()); err != nil || len(list) != 5 || list[0].LastResult != "" || list[0].LastRun == nil {
		t.Errorf("with results unreadable: %v %+v", err, list)
	}
}

func TestParsers(t *testing.T) {
	spans := map[string]time.Duration{
		"1h 30min":         90 * time.Minute,
		"1d 2h 30min":      26*time.Hour + 30*time.Minute,
		"5.5s":             5500 * time.Millisecond,
		"2w":               14 * 24 * time.Hour,
		"1min 30s 250ms":   90*time.Second + 250*time.Millisecond,
		"3h 12min 1.0005s": 3*time.Hour + 12*time.Minute + 1000500*time.Microsecond,
	}
	for in, want := range spans {
		if got, ok := parseTimespan(in); !ok || got != want {
			t.Errorf("parseTimespan(%q) = %v %v, want %v", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "0", "infinity", "n/a", "1x", "h", "-5s", "1h; rm", "1e9y", "9999999y", strings.Repeat("1s ", 20)} {
		if got, ok := parseTimespan(bad); ok {
			t.Errorf("parseTimespan(%q) = %v", bad, got)
		}
	}
	for _, bad := range []string{"", "n/a", "yesterday", "Tue 2026-13-45 99:00:00 UTC", "Thu 1970-01-01 00:00:00 UTC"} {
		if got := parseTimestamp(bad); got != nil {
			t.Errorf("parseTimestamp(%q) = %v", bad, got)
		}
	}
	if n := len(parseUnitList([]byte(strings.Repeat("a.timer loaded active waiting x\n", 5) + strings.Repeat("b"+strings.Repeat("x", 300)+".timer loaded\n", 2)))); n != 1 {
		t.Errorf("%d names from repeated and overlong lines", n)
	}
	var many strings.Builder
	for i := 0; i < MaxTimers+50; i++ {
		many.WriteString("t" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".timer loaded active waiting x\n")
	}
	if n := len(parseUnitList([]byte(many.String()))); n > MaxTimers {
		t.Errorf("%d names, more than the limit", n)
	}
}
