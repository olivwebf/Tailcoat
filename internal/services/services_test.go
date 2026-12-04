package services

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// showFixture is what `systemctl show` prints for three units: one running,
// one that does not exist, and one that failed. Property order within a
// block is systemd's, not the order requested.
const showFixture = `Id=apache2.service
Description=The Apache HTTP Server
LoadState=loaded
ActiveState=active
SubState=running
StateChangeTimestamp=Tue 2026-11-24 12:19:21 UTC

Id=nope.service
Description=nope.service
LoadState=not-found
ActiveState=inactive
SubState=dead
StateChangeTimestamp=

LoadState=loaded
ActiveState=failed
SubState=failed
StateChangeTimestamp=Mon 2026-11-23 03:00:07 UTC
Description=Nightly backup with an = sign
Id=backup.service
`

func TestParseShow(t *testing.T) {
	units := []string{"apache2.service", "nope.service", "backup.service"}
	got, err := parseShow([]byte(showFixture), units)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("got %d statuses", len(got))
	}

	a := got[0]
	if a.Unit != "apache2.service" || a.Description != "The Apache HTTP Server" ||
		a.LoadState != "loaded" || a.ActiveState != "active" || a.SubState != "running" {
		t.Errorf("apache = %+v", a)
	}
	wantSince := time.Date(2026, 11, 24, 12, 19, 21, 0, time.UTC)
	if a.Since == nil || !a.Since.Equal(wantSince) {
		t.Errorf("apache since = %v, want %v", a.Since, wantSince)
	}

	n := got[1]
	if n.LoadState != "not-found" || n.ActiveState != "inactive" || n.Since != nil {
		t.Errorf("missing unit = %+v", n)
	}

	b := got[2]
	if b.ActiveState != "failed" || b.Description != "Nightly backup with an = sign" || b.Since == nil {
		t.Errorf("backup = %+v", b)
	}
}

func TestParseShowKeepsConfiguredNameForAlias(t *testing.T) {
	// On Debian and Ubuntu, sshd.service is an alias of ssh.service.
	out := "Id=ssh.service\nLoadState=loaded\nActiveState=active\nSubState=running\n"
	got, err := parseShow([]byte(out), []string{"sshd.service"})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Unit != "sshd.service" {
		t.Errorf("unit = %q, want the configured name", got[0].Unit)
	}
}

func TestParseShowErrors(t *testing.T) {
	cases := map[string]struct {
		out   string
		units []string
	}{
		"too few blocks":  {"LoadState=loaded\nActiveState=active\n", []string{"a.service", "b.service"}},
		"too many blocks": {"LoadState=loaded\nActiveState=active\n\nLoadState=loaded\nActiveState=active\n", []string{"a.service"}},
		"empty output":    {"", []string{"a.service"}},
		"no equals sign":  {"garbage line\n", []string{"a.service"}},
		"missing states":  {"Id=a.service\nDescription=A\n", []string{"a.service"}},
		"missing active":  {"LoadState=loaded\n", []string{"a.service"}},
	}
	for name, c := range cases {
		if _, err := parseShow([]byte(c.out), c.units); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestParseShowToleratesOddTimestampsAndLongDescriptions(t *testing.T) {
	long := strings.Repeat("é", 300) // 600 bytes
	out := "LoadState=loaded\nActiveState=active\nSubState=running\nStateChangeTimestamp=not a date\nDescription=" + long + "\n"
	got, err := parseShow([]byte(out), []string{"a.service"})
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Since != nil {
		t.Errorf("unparseable timestamp should give no since, got %v", got[0].Since)
	}
	d := got[0].Description
	if len(d) > maxDescriptionLen || !strings.HasPrefix(long, d) || len(d)%2 != 0 {
		t.Errorf("description not cut cleanly: %d bytes", len(d))
	}
}

type fakeRun struct {
	calls int
	units []string
	out   string
	err   error
}

func (f *fakeRun) run(_ context.Context, units []string) ([]byte, error) {
	f.calls++
	f.units = units
	return []byte(f.out), f.err
}

func newTestReader(units []string, f *fakeRun, clock *time.Time) *Reader {
	return &Reader{units: units, run: f.run, now: func() time.Time { return *clock }}
}

func TestStatusesCachesBriefly(t *testing.T) {
	clock := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	f := &fakeRun{out: "LoadState=loaded\nActiveState=active\nSubState=running\n"}
	r := newTestReader([]string{"a.service"}, f, &clock)

	for i := 0; i < 5; i++ {
		got, err := r.Statuses(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		got[0].ActiveState = "tampered" // must not reach the cache
	}
	if f.calls != 1 {
		t.Errorf("systemctl ran %d times within the cache window, want 1", f.calls)
	}

	clock = clock.Add(cacheFor + time.Millisecond)
	got, err := r.Statuses(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if f.calls != 2 {
		t.Errorf("systemctl ran %d times after the cache expired, want 2", f.calls)
	}
	if got[0].ActiveState != "active" {
		t.Errorf("a caller's change leaked into the cache: %+v", got[0])
	}
	if len(f.units) != 1 || f.units[0] != "a.service" {
		t.Errorf("runner got units %v", f.units)
	}
}

func TestStatusesErrorIsNotCached(t *testing.T) {
	clock := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	f := &fakeRun{err: errors.New("bus unavailable")}
	r := newTestReader([]string{"a.service"}, f, &clock)

	if _, err := r.Statuses(context.Background()); err == nil {
		t.Fatal("want error")
	}
	f.err = nil
	f.out = "LoadState=loaded\nActiveState=active\nSubState=running\n"
	if _, err := r.Statuses(context.Background()); err != nil {
		t.Errorf("after recovery: %v", err)
	}
	if f.calls != 2 {
		t.Errorf("calls = %d, want 2", f.calls)
	}
}

func TestStatusesWithNoUnitsRunsNothing(t *testing.T) {
	clock := time.Now()
	f := &fakeRun{}
	r := newTestReader(nil, f, &clock)
	got, err := r.Statuses(context.Background())
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("got %v, %v; want an empty non-nil list", got, err)
	}
	if f.calls != 0 {
		t.Error("systemctl ran with no units to ask about")
	}
}
