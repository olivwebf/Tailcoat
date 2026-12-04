package sysinfo

import (
	"bufio"
	"errors"
	"io"
	"math"
	"strconv"
	"strings"
)

// CPU is the processor section of a snapshot. UsagePercent covers all cores
// together, from 0 to 100, averaged over the last sampling interval.
type CPU struct {
	Cores        int     `json:"cores"`
	UsagePercent float64 `json:"usage_percent"`
}

// cpuTimes are cumulative jiffies since boot, summed over all cores.
type cpuTimes struct {
	total uint64
	idle  uint64 // idle plus iowait
}

// parseStat reads the aggregate "cpu" line of /proc/stat and counts the
// per-core "cpuN" lines.
func parseStat(r io.Reader) (cpuTimes, int, error) {
	var times cpuTimes
	var cores int
	found := false

	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 0 || !strings.HasPrefix(fields[0], "cpu") {
			continue
		}
		if fields[0] != "cpu" {
			if _, err := strconv.Atoi(fields[0][3:]); err == nil {
				cores++
			}
			continue
		}

		// user nice system idle iowait irq softirq steal guest guest_nice.
		// Guest time is already counted in user and nice, so only the
		// first eight are summed. Old kernels report as few as four.
		values := fields[1:]
		if len(values) < 4 {
			return cpuTimes{}, 0, errors.New("stat: cpu line has fewer than four values")
		}
		if len(values) > 8 {
			values = values[:8]
		}
		for i, v := range values {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return cpuTimes{}, 0, errors.New("stat: cpu value is not a number")
			}
			times.total += n
			if i == 3 || i == 4 {
				times.idle += n
			}
		}
		found = true
	}
	if err := sc.Err(); err != nil {
		return cpuTimes{}, 0, err
	}
	if !found {
		return cpuTimes{}, 0, errors.New("stat: no cpu line")
	}
	return times, cores, nil
}

// usagePercent returns the share of time spent not idle between two
// readings, rounded to one decimal place. ok is false when no time passed or
// the counters went backwards.
func usagePercent(prev, cur cpuTimes) (pct float64, ok bool) {
	if cur.total <= prev.total {
		return 0, false
	}
	dTotal := cur.total - prev.total
	var dIdle uint64
	// iowait can decrease slightly between readings, so idle may too.
	if cur.idle > prev.idle {
		dIdle = cur.idle - prev.idle
	}
	if dIdle > dTotal {
		dIdle = dTotal
	}
	pct = 100 * float64(dTotal-dIdle) / float64(dTotal)
	return math.Round(pct*10) / 10, true
}
