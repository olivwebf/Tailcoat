// Package history keeps a record of the machine's statistics over the last
// hour, day, week and month, so a client can draw a chart of each.
//
// It is a set of fixed-size rings, one per range. Each ring divides its range
// into a few hundred equal steps and keeps, for every series, the average and
// the highest value seen in each step. Nothing is ever appended: a new step
// overwrites the oldest, so the store's size depends on how many series there
// are and never on how long the agent has run.
//
// The rings live in memory and are written to one file every few minutes and
// when the agent stops. A crash loses those few minutes and nothing else.
package history

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"regexp"
	"sort"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Range is one of the periods a client can ask for.
type Range struct {
	Name   string
	Step   time.Duration
	Points int
}

// Ranges are the periods kept. Each has a few hundred points, which is as
// many as a small screen can show, so a query returns a ring as it is.
var Ranges = []Range{
	{Name: "hour", Step: 15 * time.Second, Points: 240},
	{Name: "day", Step: 5 * time.Minute, Points: 288},
	{Name: "week", Step: 30 * time.Minute, Points: 336},
	{Name: "month", Step: 2 * time.Hour, Points: 360},
}

// Metrics recorded. A series is a metric and, for metrics that exist once per
// something, a label saying which.
const (
	MetricCPU    = "cpu.usage_percent"
	MetricLoad   = "load.1m"
	MetricMemory = "memory.used_bytes"
	MetricSwap   = "swap.used_bytes"
	MetricNetRx  = "net.rx_bytes_per_sec"
	MetricNetTx  = "net.tx_bytes_per_sec"
	// MetricDisk is labelled with the mount point.
	MetricDisk = "disk.used_bytes"
)

const (
	// MaxSeries bounds how many series one range holds. A machine has a
	// handful; the bound is there so that a machine with hundreds of
	// mounts cannot make the store grow without limit.
	MaxSeries = 40

	// MaxLabelLen bounds a label, in bytes.
	MaxLabelLen = 255

	// behindGrace is how many readings are set aside, while the clock
	// reads earlier than the newest data, before the clock is believed.
	// See Record.
	behindGrace = 120
)

var metricPattern = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)

// Key names a series.
type Key struct {
	Metric string
	// Label is empty for a metric there is only one of.
	Label string
}

// Valid reports whether k can be stored. A label is text from the system,
// such as a mount point, so it is bounded and must be printable.
func (k Key) Valid() bool {
	if !metricPattern.MatchString(k.Metric) || len(k.Label) > MaxLabelLen || !utf8.ValidString(k.Label) {
		return false
	}
	for _, r := range k.Label {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Sample is one reading of one series.
type Sample struct {
	Key   Key
	Value float64
}

// column is one series in one ring. The slot for a step is its number modulo
// the ring's length. NaN means no data.
type column struct {
	avg []float32
	max []float32
}

func newColumn(n int) *column {
	c := &column{avg: make([]float32, n), max: make([]float32, n)}
	for i := range c.avg {
		c.avg[i], c.max[i] = nan32, nan32
	}
	return c
}

func (c *column) empty() bool {
	for _, v := range c.avg {
		if !isNaN(v) {
			return false
		}
	}
	return true
}

// running is the sum and count behind the average of the step being filled.
type running struct {
	sum float64
	n   int
}

type ring struct {
	def Range
	// last is the number of the newest step written: its start time in
	// seconds divided by the step length. It means nothing until has is
	// true.
	last int64
	has  bool
	cols map[Key]*column
	cur  map[Key]*running
}

func newRing(def Range) *ring {
	return &ring{def: def, cols: map[Key]*column{}, cur: map[Key]*running{}}
}

func (r *ring) stepSeconds() int64 { return int64(r.def.Step / time.Second) }

func (r *ring) slot(step int64) int {
	n := int64(r.def.Points)
	return int(((step % n) + n) % n)
}

func (r *ring) reset() {
	r.has = false
	r.cols, r.cur = map[Key]*column{}, map[Key]*running{}
}

// advance moves the ring forward to step, emptying every slot it passes.
func (r *ring) advance(step int64) {
	if !r.has {
		r.last, r.has = step, true
		return
	}
	if step <= r.last {
		return
	}
	gap := step - r.last
	if gap > int64(r.def.Points) {
		gap = int64(r.def.Points)
	}
	for _, c := range r.cols {
		for i := int64(0); i < gap; i++ {
			s := r.slot(step - i)
			c.avg[s], c.max[s] = nan32, nan32
		}
	}
	r.last = step
	r.cur = map[Key]*running{}
}

// Store holds the rings. It is safe for use by several goroutines.
type Store struct {
	mu     sync.Mutex
	rings  []*ring
	behind int
	// full is set when a series was turned away for lack of room, so the
	// caller can say so once.
	full bool
}

// NewStore returns an empty store.
func NewStore() *Store {
	s := &Store{}
	for _, def := range Ranges {
		s.rings = append(s.rings, newRing(def))
	}
	return s
}

// RecordResult says what Record did with a set of readings.
type RecordResult int

const (
	// Recorded means the readings were stored.
	Recorded RecordResult = iota
	// SetAside means they were dropped because the clock reads earlier
	// than data already stored.
	SetAside
	// ClockAccepted means the clock stayed earlier than the stored data
	// for so long that the store now believes the clock. The ranges that
	// lay in its future were emptied and the readings stored.
	ClockAccepted
)

// Record stores one reading of each series, taken at now.
//
// A server's clock is not always right. A machine without a battery-backed
// clock starts each boot at some earlier time and is corrected a little later
// from the network. Readings taken in between would land in old steps and
// overwrite real history, so while the clock reads earlier than the newest
// data, readings are set aside. If that goes on for behindGrace readings the
// stored data is what is wrong, stamped by a clock that ran ahead, and the
// ranges it affects are emptied.
func (s *Store) Record(now time.Time, samples []Sample) RecordResult {
	s.mu.Lock()
	defer s.mu.Unlock()

	result := Recorded
	behind := false
	for _, r := range s.rings {
		// One step back is a clock adjustment, not a wrong clock.
		if r.has && now.Unix()/r.stepSeconds() < r.last-1 {
			behind = true
		}
	}
	if behind {
		s.behind++
		if s.behind <= behindGrace {
			return SetAside
		}
		for _, r := range s.rings {
			if r.has && now.Unix()/r.stepSeconds() < r.last-1 {
				r.reset()
			}
		}
		result = ClockAccepted
	}
	s.behind = 0

	for _, r := range s.rings {
		step := now.Unix() / r.stepSeconds()
		if r.has && step < r.last {
			step = r.last
		}
		r.advance(step)
		slot := r.slot(step)
		for _, sm := range samples {
			if math.IsNaN(sm.Value) || math.IsInf(sm.Value, 0) || !sm.Key.Valid() {
				continue
			}
			c := r.cols[sm.Key]
			if c == nil {
				if len(r.cols) >= MaxSeries {
					s.full = true
					continue
				}
				c = newColumn(r.def.Points)
				r.cols[sm.Key] = c
			}
			run := r.cur[sm.Key]
			if run == nil {
				run = &running{}
				r.cur[sm.Key] = run
			}
			run.sum += sm.Value
			run.n++
			c.avg[slot] = float32(run.sum / float64(run.n))
			if v := float32(sm.Value); run.n == 1 || isNaN(c.max[slot]) || v > c.max[slot] {
				c.max[slot] = v
			}
		}
	}
	return result
}

// Full reports whether a series has been turned away because a range already
// held MaxSeries, and clears the report.
func (s *Store) Full() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	full := s.full
	s.full = false
	return full
}

// Series is one series over a range, oldest value first.
type Series struct {
	Key Key
	Avg Values
	Max Values
}

// Result is a range as returned to a client.
type Result struct {
	Range Range
	// Start is when the first point's step began. Point i covers the
	// step starting at Start + i*Range.Step. The last point is the step
	// in progress.
	Start  time.Time
	Series []Series
}

// metricOrder is the order series are returned in.
var metricOrder = map[string]int{
	MetricCPU: 0, MetricLoad: 1, MetricMemory: 2, MetricSwap: 3, MetricNetRx: 4, MetricNetTx: 5, MetricDisk: 6,
}

// DiskID names a disk's series in an address: the page says which disk to
// forget with this, never with the mount point itself.
func DiskID(mount string) string {
	sum := sha256.Sum256([]byte(mount))
	return hex.EncodeToString(sum[:8])
}

// ForgetDisk drops what is recorded for the disk that id names, from every
// range. It returns the disk's mount point, and false if no recorded disk
// has that id. A disk that is still mounted is recorded again from the next
// reading on.
func (s *Store) ForgetDisk(id string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	mount, found := "", false
	for _, r := range s.rings {
		for key := range r.cols {
			if key.Metric == MetricDisk && DiskID(key.Label) == id {
				mount, found = key.Label, true
				delete(r.cols, key)
				delete(r.cur, key)
			}
		}
		for key := range r.cur {
			if key.Metric == MetricDisk && DiskID(key.Label) == id {
				mount, found = key.Label, true
				delete(r.cur, key)
			}
		}
	}
	return mount, found
}

// Query returns the named range ending at now. The second result is false if
// there is no such range.
func (s *Store) Query(name string, now time.Time) (Result, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rings {
		if r.def.Name != name {
			continue
		}
		end := now.Unix() / r.stepSeconds()
		if r.has && r.last > end {
			end = r.last
		}
		res := Result{Range: r.def, Start: time.Unix((end-int64(r.def.Points)+1)*r.stepSeconds(), 0).UTC()}
		for key, c := range r.cols {
			if c.empty() {
				continue
			}
			avg, max := r.ordered(c, end)
			res.Series = append(res.Series, Series{Key: key, Avg: avg, Max: max})
		}
		sort.Slice(res.Series, func(i, j int) bool {
			a, b := res.Series[i].Key, res.Series[j].Key
			oa, okA := metricOrder[a.Metric]
			ob, okB := metricOrder[b.Metric]
			switch {
			case okA && okB && oa != ob:
				return oa < ob
			case okA != okB:
				return okA
			case a.Metric != b.Metric:
				return a.Metric < b.Metric
			}
			return a.Label < b.Label
		})
		return res, true
	}
	return Result{}, false
}

// ordered copies a column out of the ring, oldest first, as the Points steps
// ending at end. Steps the ring has not reached, or has passed, are NaN.
func (r *ring) ordered(c *column, end int64) (avg, max Values) {
	n := int64(r.def.Points)
	avg, max = make(Values, n), make(Values, n)
	for i := int64(0); i < n; i++ {
		step := end - n + 1 + i
		if !r.has || step > r.last || step <= r.last-n {
			avg[i], max[i] = nan32, nan32
			continue
		}
		s := r.slot(step)
		avg[i], max[i] = c.avg[s], c.max[s]
	}
	return avg, max
}

var nan32 = float32(math.NaN())

func isNaN(v float32) bool { return v != v }
