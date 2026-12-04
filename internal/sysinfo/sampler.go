package sysinfo

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// primeGap is how long Prime waits between its two readings.
const primeGap = 200 * time.Millisecond

// Sampler reads the counters behind CPU usage and network rates at a fixed
// interval and keeps the latest computed values, along with disk sizes.
//
// Rates need two readings some time apart, so they cannot be computed inside
// a request. Sampling in the background also keeps a slow filesystem from
// stalling an API call.
type Sampler struct {
	reader   *Reader
	interval time.Duration
	log      *slog.Logger

	mu      sync.RWMutex
	cpu     *CPU
	network []NetIface
	disks   []Disk

	// Used only by the goroutine that calls sample.
	prev    *reading
	lastErr string
}

type reading struct {
	at    time.Time
	cpu   cpuTimes
	cores int
	net   map[string]netCounters
}

// NewSampler returns a Sampler that reads through r every interval.
func NewSampler(r *Reader, interval time.Duration, log *slog.Logger) *Sampler {
	return &Sampler{reader: r, interval: interval, log: log}
}

// Prime takes two readings a short time apart so that the first API request
// already has CPU and network figures. Call it once before Run.
func (s *Sampler) Prime() {
	s.sampleAndLog()
	time.Sleep(primeGap)
	s.sampleAndLog()
}

// Run samples every interval until ctx is cancelled.
func (s *Sampler) Run(ctx context.Context) {
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.sampleAndLog()
		}
	}
}

// sampleAndLog logs a failure once when it starts and once when it clears,
// so a persistent fault does not write a line every interval.
func (s *Sampler) sampleAndLog() {
	err := s.sample()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg == s.lastErr {
		return
	}
	if err != nil {
		s.log.Warn("sampling failed", "err", err)
	} else {
		s.log.Info("sampling recovered")
	}
	s.lastErr = msg
}

// sample takes one reading and, if an earlier one exists, updates the
// published values.
func (s *Sampler) sample() error {
	cur, err := s.read()
	if err != nil {
		// Drop the old reading so the next good one is not compared
		// across the gap.
		s.prev = nil
		s.mu.Lock()
		s.cpu, s.network = nil, nil
		s.mu.Unlock()
		return err
	}
	disks := s.readDisks()

	var cpu *CPU
	var network []NetIface
	if s.prev != nil {
		if pct, ok := usagePercent(s.prev.cpu, cur.cpu); ok {
			cpu = &CPU{Cores: cur.cores, UsagePercent: pct}
		}
		network = netRates(s.prev.net, cur.net, cur.at.Sub(s.prev.at))
	}
	s.prev = cur

	s.mu.Lock()
	defer s.mu.Unlock()
	if cpu != nil {
		s.cpu = cpu
	}
	if network != nil {
		s.network = network
	}
	s.disks = disks
	return nil
}

func (s *Sampler) read() (*reading, error) {
	statFile, err := os.Open(filepath.Join(s.reader.procDir, "stat"))
	if err != nil {
		return nil, fmt.Errorf("open stat: %w", err)
	}
	defer statFile.Close()
	cpu, cores, err := parseStat(statFile)
	if err != nil {
		return nil, err
	}

	netFile, err := os.Open(filepath.Join(s.reader.procDir, "net/dev"))
	if err != nil {
		return nil, fmt.Errorf("open net/dev: %w", err)
	}
	defer netFile.Close()
	net, err := parseNetDev(netFile)
	if err != nil {
		return nil, err
	}

	return &reading{at: s.reader.now(), cpu: cpu, cores: cores, net: net}, nil
}

// readDisks returns nil if the mount table cannot be read. Disk figures are
// then left out of the snapshot; CPU and network are unaffected.
func (s *Sampler) readDisks() []Disk {
	f, err := os.Open(filepath.Join(s.reader.procDir, "self/mounts"))
	if err != nil {
		return nil
	}
	defer f.Close()
	mounts, err := parseMounts(f)
	if err != nil {
		return nil
	}
	return readDisks(selectMounts(mounts), s.reader.statfs)
}

// Snapshot returns a full reading: the Reader's values plus the latest CPU,
// disk and network figures.
func (s *Sampler) Snapshot() (Snapshot, error) {
	snap, err := s.reader.Snapshot()
	if err != nil {
		return Snapshot{}, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cpu != nil {
		c := *s.cpu
		snap.CPU = &c
	}
	snap.Disks = append([]Disk(nil), s.disks...)
	snap.Network = append([]NetIface(nil), s.network...)
	return snap, nil
}

// Host returns the machine description.
func (s *Sampler) Host() (Host, error) {
	return s.reader.Host()
}
