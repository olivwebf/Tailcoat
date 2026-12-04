package history

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/olivwebf/tailcoat/internal/sysinfo"
)

const (
	// DefaultInterval is how often a reading is taken. It is a third of
	// the shortest step, so even the hour range averages several readings
	// per point.
	DefaultInterval = 5 * time.Second

	// DefaultSaveEvery is how often the store is written to disk. It is
	// also the most history a crash or power cut can lose.
	DefaultSaveEvery = 5 * time.Minute

	// maxDisks bounds how many mounts are recorded, leaving room in
	// MaxSeries for everything else.
	maxDisks = 24
)

// Source supplies readings. *sysinfo.Sampler implements it.
type Source interface {
	Snapshot() (sysinfo.Snapshot, error)
}

// Recorder takes readings from a Source into a Store and saves the store.
type Recorder struct {
	Store  *Store
	Source Source
	// Path is the file to save to. Empty means the history is kept in
	// memory only.
	Path      string
	Interval  time.Duration
	SaveEvery time.Duration
	Log       *slog.Logger
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	// What was last logged, so a condition that persists is reported
	// when it starts and when it ends, not on every reading.
	saveFailing bool
	setAside    bool
}

// Open returns the store saved at path, or an empty one if there is none or
// it cannot be used.
func Open(path string, log *slog.Logger) *Store {
	s, err := Load(path)
	switch {
	case err == nil:
		return s
	case errors.Is(err, ErrNoFile):
		log.Info("no saved history; starting a new record")
	default:
		log.Warn("saved history cannot be used; starting a new record", "err", err)
	}
	return NewStore()
}

// Run records until ctx is cancelled, then saves once more and returns.
func (r *Recorder) Run(ctx context.Context) {
	if r.Now == nil {
		r.Now = time.Now
	}
	interval, saveEvery := r.Interval, r.SaveEvery
	if interval <= 0 {
		interval = DefaultInterval
	}
	if saveEvery <= 0 {
		saveEvery = DefaultSaveEvery
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	save := time.NewTicker(saveEvery)
	defer save.Stop()

	r.record()
	for {
		select {
		case <-ctx.Done():
			r.save()
			return
		case <-tick.C:
			r.record()
		case <-save.C:
			r.save()
		}
	}
}

func (r *Recorder) record() {
	snap, err := r.Source.Snapshot()
	if err != nil {
		// The sampler reports its own failures. A reading that could
		// not be taken is a gap in the chart.
		return
	}
	switch r.Store.Record(r.Now(), SamplesFrom(snap)) {
	case SetAside:
		if !r.setAside {
			r.setAside = true
			r.Log.Warn("the clock reads earlier than the saved history; readings are set aside until it catches up")
		}
	case ClockAccepted:
		r.setAside = false
		r.Log.Warn("the clock stayed earlier than the saved history, so the history ahead of it was discarded")
	default:
		if r.setAside {
			r.setAside = false
			r.Log.Info("the clock has caught up; recording history again")
		}
	}
	if r.Store.Full() {
		r.Log.Warn("history holds as many series as it allows; further ones are not recorded", "limit", MaxSeries)
	}
}

func (r *Recorder) save() {
	if r.Path == "" {
		return
	}
	err := r.Store.Save(r.Path, r.Now())
	switch {
	case err != nil && !r.saveFailing:
		r.Log.Warn("cannot save history; it will be lost if the agent stops", "err", err)
	case err == nil && r.saveFailing:
		r.Log.Info("history is being saved again")
	}
	r.saveFailing = err != nil
}

// SamplesFrom picks the recorded series out of a snapshot.
func SamplesFrom(snap sysinfo.Snapshot) []Sample {
	out := make([]Sample, 0, 8+len(snap.Disks))
	add := func(metric, label string, v float64) {
		out = append(out, Sample{Key: Key{Metric: metric, Label: label}, Value: v})
	}
	if snap.CPU != nil {
		add(MetricCPU, "", snap.CPU.UsagePercent)
	}
	add(MetricLoad, "", snap.Load[0])
	if m := snap.Memory; m.TotalBytes >= m.AvailableBytes {
		add(MetricMemory, "", float64(m.TotalBytes-m.AvailableBytes))
	}
	if m := snap.Memory; m.SwapTotalBytes > 0 && m.SwapTotalBytes >= m.SwapFreeBytes {
		add(MetricSwap, "", float64(m.SwapTotalBytes-m.SwapFreeBytes))
	}
	if snap.Network != nil {
		// One pair of series for the machine, not one per interface:
		// interfaces come and go, and the total is what a chart shows.
		var rx, tx uint64
		for _, n := range snap.Network {
			rx += n.RxBytesPerSec
			tx += n.TxBytesPerSec
		}
		add(MetricNetRx, "", float64(rx))
		add(MetricNetTx, "", float64(tx))
	}
	for i, d := range snap.Disks {
		if i >= maxDisks {
			break
		}
		add(MetricDisk, d.Mount, float64(d.UsedBytes))
	}
	return out
}
