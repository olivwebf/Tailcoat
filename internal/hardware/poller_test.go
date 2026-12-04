package hardware

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestDiskPoller(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	var fail atomic.Bool
	var asked atomic.Int32
	reading := DiskReading{HealthKnown: true, CheckedAt: now, Disks: []Disk{
		{Name: "sda", Health: HealthPassed}, {Name: "sdb", Health: HealthFailing}, {Name: "sdc", Health: HealthFailing}, {Name: "vda", Health: HealthUnknown}}}
	p := &DiskPoller{Now: func() time.Time { return now }, Ask: func(context.Context) (DiskReading, error) {
		asked.Add(1)
		if fail.Load() {
			return DiskReading{}, errors.New("helper is down")
		}
		return reading, nil
	}}

	// Before the first reading nothing is known, and nothing is failing
	// is not the same as nothing is known.
	if _, ok := p.Current(); ok {
		t.Error("a reading before any was made")
	}
	if names, known := p.Failing(); known || names != nil {
		t.Errorf("failing before any reading: %v, %v", names, known)
	}
	if !p.Poll(context.Background()) {
		t.Fatal("poll failed")
	}
	got, ok := p.Current()
	if !ok || len(got.Disks) != 4 {
		t.Fatalf("current = %+v, %v", got, ok)
	}
	if names, known := p.Failing(); !known || len(names) != 2 || names[0] != "sdb" || names[1] != "sdc" {
		t.Errorf("failing = %v, %v", names, known)
	}

	// The helper going away does not erase what was read, for a while.
	fail.Store(true)
	if p.Poll(context.Background()) {
		t.Error("a failed poll reported success")
	}
	if _, ok := p.Current(); !ok {
		t.Error("one failed poll erased the reading")
	}
	// But an old reading is not shown as the present state of things.
	now = now.Add(staleAfter + time.Minute)
	if _, ok := p.Current(); ok {
		t.Error("a stale reading was shown")
	}
	if _, known := p.Failing(); known {
		t.Error("a stale reading decided an alert")
	}

	// Disks listed with no means of asking them: nothing is known to be
	// failing, and nothing is known not to be.
	fail.Store(false)
	reading = DiskReading{HealthKnown: false, CheckedAt: now, Disks: []Disk{{Name: "sda", Health: HealthUnknown}}}
	p.Poll(context.Background())
	if _, known := p.Failing(); known {
		t.Error("health was taken as known")
	}
	// Health can be asked for, and no disk has any to give: every disk
	// is virtual. That is not a clean bill of health.
	reading = DiskReading{HealthKnown: true, CheckedAt: now, Disks: []Disk{{Name: "vda", Kind: KindVirtual, Health: HealthUnknown}}}
	p.Poll(context.Background())
	if names, known := p.Failing(); known || names != nil {
		t.Errorf("only virtual disks: %v, %v", names, known)
	}
	// One verdict among them is enough to know by.
	reading.Disks = append(reading.Disks, Disk{Name: "sda", Health: HealthPassed})
	p.Poll(context.Background())
	if names, known := p.Failing(); !known || len(names) != 0 {
		t.Errorf("one healthy disk: %v, %v", names, known)
	}
	// More disks than are ever shown.
	reading = DiskReading{HealthKnown: true, CheckedAt: now, Disks: make([]Disk, 500)}
	p.Poll(context.Background())
	if got, _ := p.Current(); len(got.Disks) != MaxDisks {
		t.Errorf("%d disks kept", len(got.Disks))
	}
}

// Asking for a reading when there is none hurries the next one along.
func TestDiskPollerRunAndNudge(t *testing.T) {
	asked := make(chan struct{}, 10)
	p := &DiskPoller{Ask: func(context.Context) (DiskReading, error) {
		asked <- struct{}{}
		return DiskReading{}, errors.New("not yet")
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { p.Run(ctx); close(done) }()
	p.Current() // nothing known: nudges
	select {
	case <-asked:
	case <-time.After(2 * time.Second):
		t.Error("a nudge did not bring a reading forward")
	}
	// A second nudge straight away does not: the disks are not to be
	// questioned as fast as a phone can reload.
	p.Current()
	select {
	case <-asked:
		t.Error("a second reading followed at once")
	case <-time.After(300 * time.Millisecond):
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("the poller did not stop")
	}
}
