package hardware

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

const (
	// pollEvery is how often the disks are asked for their health, and
	// retryEvery how soon after a reading that could not be made.
	pollEvery  = 10 * time.Minute
	retryEvery = time.Minute
	// staleAfter is how old a reading may be and still be shown.
	staleAfter = time.Hour
	// nudgeGap is the least time between two readings.
	nudgeGap = 20 * time.Second
)

// DiskReading is one answer about the disks.
type DiskReading struct {
	Disks []Disk
	// HealthKnown is false if the disks could be listed but not asked
	// for their health.
	HealthKnown bool
	CheckedAt   time.Time
}

// DiskPoller keeps a recent reading of the disks' health. Asking a disk
// takes seconds, and the helper does it, so it is done in the background
// and a request reads the last answer.
type DiskPoller struct {
	// Ask gets a reading. It may take tens of seconds.
	Ask func(ctx context.Context) (DiskReading, error)
	Log *slog.Logger
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	mu    sync.Mutex
	last  DiskReading
	have  bool
	nudge chan struct{}
	once  sync.Once
}

func (p *DiskPoller) init() {
	p.once.Do(func() {
		p.nudge = make(chan struct{}, 1)
		if p.Now == nil {
			p.Now = time.Now
		}
	})
}

// Run polls until ctx is done.
func (p *DiskPoller) Run(ctx context.Context) {
	p.init()
	wait := 3 * time.Second
	var lastTry time.Time
	for {
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		case <-p.nudge:
			timer.Stop()
			if gap := time.Since(lastTry); gap < nudgeGap {
				wait = nudgeGap - gap
				continue
			}
		}
		lastTry = time.Now()
		if p.Poll(ctx) {
			wait = pollEvery
		} else {
			wait = retryEvery
		}
	}
}

// Poll asks once and reports whether an answer came.
func (p *DiskPoller) Poll(ctx context.Context) bool {
	p.init()
	reading, err := p.Ask(ctx)
	if err != nil {
		if p.Log != nil {
			p.Log.Debug("disk health could not be read", "err", err)
		}
		return false
	}
	if reading.Disks == nil {
		reading.Disks = []Disk{}
	}
	if len(reading.Disks) > MaxDisks {
		reading.Disks = reading.Disks[:MaxDisks]
	}
	p.mu.Lock()
	p.last, p.have = reading, true
	p.mu.Unlock()
	return true
}

// Current returns the last reading. ok is false if there is none recent
// enough to show, in which case a new one is asked for without waiting for
// the next turn.
func (p *DiskPoller) Current() (reading DiskReading, ok bool) {
	p.init()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.have && p.Now().Sub(p.last.CheckedAt) <= staleAfter {
		return p.last, true
	}
	select {
	case p.nudge <- struct{}{}:
	default:
	}
	return DiskReading{}, false
}

// Failing returns the names of the disks that report themselves failing.
// known is false if there is no recent reading in which some disk gave a
// verdict on itself. A machine whose disks are all virtual, or all silent,
// has not been found healthy; it has not been examined.
func (p *DiskPoller) Failing() (names []string, known bool) {
	reading, ok := p.Current()
	if !ok || !reading.HealthKnown {
		return nil, false
	}
	for _, d := range reading.Disks {
		switch d.Health {
		case HealthFailing:
			names = append(names, d.Name)
			known = true
		case HealthPassed:
			known = true
		}
	}
	return names, known
}
