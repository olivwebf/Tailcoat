// Package processes finds the processes using the most CPU and memory.
//
// A process's command line is where passwords get written, so nothing here
// reads one. A process is described by the short name the kernel keeps for
// it, its owner, and the systemd unit it belongs to.
package processes

import (
	"context"
	"io"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// Top is how many processes each list holds.
	Top = 15

	// maxProcesses bounds how many processes one reading looks at.
	maxProcesses = 16384

	// clockTicks is how many of the kernel's ticks make a second in the
	// figures /proc gives. It is 100 on every Linux architecture.
	clockTicks = 100

	// kernelThread is the flag bit of a thread that belongs to the
	// kernel and not to any program.
	kernelThread = 0x00200000

	// sampleGap is how long a first reading waits before its second: CPU
	// use is a rate, and takes two readings to measure.
	sampleGap = 500 * time.Millisecond
	// maxGap is how old a reading may be and still serve as the first of
	// two. Past it the figure would describe the last half-minute, not now.
	maxGap = 30 * time.Second
	// cacheFor is how long an answer is reused.
	cacheFor = 2 * time.Second

	maxName = 32
)

// Process is one process.
type Process struct {
	PID int `json:"pid"`
	// Name is the kernel's short name for the process: the name of its
	// program, cut at 15 characters (a kernel thread's can run longer).
	// Never its arguments.
	Name string `json:"name"`
	// User is who it runs as, by name if the name can be found.
	User string `json:"user"`
	// Unit is the systemd service it belongs to, if any.
	Unit string `json:"unit,omitempty"`
	// Kernel is true for a thread of the kernel itself.
	Kernel bool `json:"kernel,omitempty"`
	// CPUPercent is CPU use over the measured interval, where 100 is one
	// core kept fully busy. A process with several threads can pass 100.
	CPUPercent float64 `json:"cpu_percent"`
	// MemoryBytes is the memory the process holds in RAM. Memory shared
	// between processes is counted in each.
	MemoryBytes uint64     `json:"memory_bytes"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
}

// List is the heaviest processes.
type List struct {
	// ByCPU is the processes that used the most CPU over the interval,
	// busiest first. One that used none is not listed, so on an idle
	// machine the list is short or empty.
	ByCPU []Process `json:"by_cpu"`
	// ByMemory is the processes holding the most memory, largest first.
	ByMemory []Process `json:"by_memory"`
	// Total is how many processes there are.
	Total int `json:"total"`
	// IntervalMS is the length of time CPU use was measured over.
	IntervalMS int64 `json:"interval_ms"`
	// Known is false if other users' processes cannot be seen, as on a
	// system that hides them. The lists are then empty: a list of the
	// agent's own processes would pass for the whole machine's.
	Known bool `json:"processes_known"`
	// Truncated is true if there were more processes than are looked at.
	Truncated bool `json:"truncated"`
}

// stat is what is read from one process's /proc/PID/stat.
type stat struct {
	name      string
	flags     uint64
	ticks     uint64 // CPU time used, in clock ticks
	startTick uint64 // when it started, in clock ticks since boot
	rssPages  uint64
}

// parseStat reads the text of /proc/PID/stat.
//
// The name is in parentheses and may itself hold spaces and parentheses,
// since a program may call itself anything. So the fields are counted from
// the last closing parenthesis, not from the start.
func parseStat(text string) (stat, bool) {
	open := strings.IndexByte(text, '(')
	end := strings.LastIndexByte(text, ')')
	if open < 0 || end < open {
		return stat{}, false
	}
	f := strings.Fields(text[end+1:])
	// f[0] is field 3 of the file (state). Wanted: flags (9), utime
	// (14), stime (15), starttime (22), rss (24).
	if len(f) < 22 {
		return stat{}, false
	}
	var s stat
	var err [5]error
	s.flags, err[0] = strconv.ParseUint(f[6], 10, 64)
	utime, e1 := strconv.ParseUint(f[11], 10, 64)
	stime, e2 := strconv.ParseUint(f[12], 10, 64)
	err[1], err[2] = e1, e2
	s.startTick, err[3] = strconv.ParseUint(f[19], 10, 64)
	rss, e4 := strconv.ParseInt(f[21], 10, 64)
	err[4] = e4
	for _, e := range err {
		if e != nil {
			return stat{}, false
		}
	}
	if utime > math.MaxUint64/4 || stime > math.MaxUint64/4 {
		return stat{}, false
	}
	if rss > 0 {
		s.rssPages = uint64(rss)
	}
	s.ticks = utime + stime
	s.name = Clean(text[open+1 : end])
	return s, true
}

var unitPattern = regexp.MustCompile(`^[A-Za-z0-9@_.:\\-]{1,200}\.service$`)

// parseCgroup reads the text of /proc/PID/cgroup and returns the systemd
// service the process belongs to, or "" if it belongs to none.
func parseCgroup(text string) string {
	path := ""
	for _, line := range strings.Split(text, "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		// The unified hierarchy has no controller names; the older
		// layout keeps systemd's tree under "name=systemd".
		if parts[1] == "" || parts[1] == "name=systemd" {
			path = parts[2]
			if parts[1] == "" {
				break
			}
		}
	}
	// The innermost service is the one: a user's own services sit inside
	// user@1000.service.
	unit := ""
	for _, part := range strings.Split(path, "/") {
		if unitPattern.MatchString(part) {
			unit = part
		}
	}
	return unit
}

// parseBootTime reads /proc/stat and returns when the machine booted.
func parseBootTime(text string) (time.Time, bool) {
	for _, line := range strings.Split(text, "\n") {
		if rest, ok := strings.CutPrefix(line, "btime "); ok {
			secs, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64)
			if err != nil || secs <= 0 {
				return time.Time{}, false
			}
			return time.Unix(secs, 0).UTC(), true
		}
	}
	return time.Time{}, false
}

// Clean makes a process's name safe to pass on. Any program can name itself
// anything, so a name is cleaned of control and invisible characters and
// bounded like any other text from outside.
func Clean(s string) string {
	out := make([]rune, 0, len(s))
	size := 0
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			r = 0xFFFD
		}
		n := utf8.RuneLen(r)
		if size+n > maxName {
			break
		}
		out = append(out, r)
		size += n
	}
	return string(out)
}

// entry is one process in one reading.
type entry struct {
	stat
	uid uint32
}

// sample is one reading of every process.
type sample struct {
	at        time.Time
	procs     map[int]entry
	known     bool
	truncated bool
}

// Reader measures the processes.
type Reader struct {
	// procDir is "/proc" outside tests.
	procDir string
	// owner returns the user a process directory belongs to.
	owner    func(path string) (uint32, bool)
	userName func(uid uint32) string
	pageSize uint64
	now      func() time.Time
	sleep    func(ctx context.Context, d time.Duration)

	mu       sync.Mutex
	prev     *sample
	cached   *List
	cachedAt time.Time
	names    map[uint32]string
}

// NewReader returns a Reader for this machine.
func NewReader() *Reader {
	return &Reader{
		procDir: "/proc",
		owner: func(path string) (uint32, bool) {
			info, err := os.Stat(path)
			if err != nil {
				return 0, false
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return 0, false
			}
			return st.Uid, true
		},
		userName: func(uid uint32) string {
			id := strconv.FormatUint(uint64(uid), 10)
			if u, err := user.LookupId(id); err == nil {
				return Clean(u.Username)
			}
			return id
		},
		pageSize: uint64(os.Getpagesize()),
		now:      time.Now,
		sleep: func(ctx context.Context, d time.Duration) {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
			case <-t.C:
			}
		},
	}
}

// readFile reads a small file under /proc.
func readFile(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 8<<10))
	if err != nil {
		return "", false
	}
	return string(data), true
}

// read takes one reading of every process.
func (r *Reader) read() *sample {
	s := &sample{at: r.now(), procs: map[int]entry{}}
	dir, err := os.Open(r.procDir)
	if err != nil {
		return s
	}
	defer dir.Close()
	for {
		names, err := dir.Readdirnames(512)
		for _, name := range names {
			pid, perr := strconv.Atoi(name)
			if perr != nil || pid <= 0 {
				continue
			}
			if len(s.procs) >= maxProcesses {
				s.truncated = true
				continue
			}
			base := filepath.Join(r.procDir, name)
			text, ok := readFile(filepath.Join(base, "stat"))
			if !ok {
				continue // it ended between being listed and being read
			}
			st, ok := parseStat(text)
			if !ok {
				continue
			}
			uid, _ := r.owner(base)
			s.procs[pid] = entry{stat: st, uid: uid}
		}
		if err != nil {
			break
		}
	}
	// The first process is always there. If it cannot be seen, the
	// system is hiding other users' processes from this one.
	_, s.known = s.procs[1]
	return s
}

// Current returns the heaviest processes. The first call, and a call after
// a long quiet spell, takes half a second: CPU use is measured between two
// readings.
func (r *Reader) Current(ctx context.Context) List {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cached != nil && r.now().Sub(r.cachedAt) < cacheFor {
		return *r.cached
	}
	prev := r.prev
	if prev == nil || r.now().Sub(prev.at) > maxGap {
		prev = r.read()
		r.sleep(ctx, sampleGap)
	}
	cur := r.read()
	list := r.compare(prev, cur)
	r.prev, r.cached, r.cachedAt = cur, &list, r.now()
	return list
}

// compare works out each process's CPU use between two readings and picks
// the heaviest.
func (r *Reader) compare(prev, cur *sample) List {
	list := List{ByCPU: []Process{}, ByMemory: []Process{}, Truncated: cur.truncated}
	if !cur.known {
		return list
	}
	list.Known, list.Total = true, len(cur.procs)
	interval := cur.at.Sub(prev.at)
	list.IntervalMS = interval.Milliseconds()

	var boot time.Time
	haveBoot := false
	if text, ok := readFile(filepath.Join(r.procDir, "stat")); ok {
		boot, haveBoot = parseBootTime(text)
	}

	all := make([]Process, 0, len(cur.procs))
	for pid, e := range cur.procs {
		p := Process{PID: pid, Name: e.name, Kernel: e.flags&kernelThread != 0, MemoryBytes: e.rssPages * r.pageSize}
		// A process number can be handed to a new process once its old
		// owner has gone. The start time tells the two apart; a
		// process that began since the last reading did all its work
		// inside the interval.
		used := e.ticks
		if old, ok := prev.procs[pid]; ok && old.startTick == e.startTick {
			if e.ticks >= old.ticks {
				used = e.ticks - old.ticks
			} else {
				used = 0
			}
		}
		if interval > 0 {
			pct := float64(used) / clockTicks / interval.Seconds() * 100
			// More than a thousand cores' worth is a clock that
			// jumped, not a process.
			if !math.IsNaN(pct) && !math.IsInf(pct, 0) && pct >= 0 && pct <= 100_000 {
				// A tenth of a percent is as fine as the kernel's
				// ticks can say.
				p.CPUPercent = math.Round(pct*10) / 10
			}
		}
		if haveBoot {
			at := boot.Add(time.Duration(e.startTick) * time.Second / clockTicks).Truncate(time.Second)
			p.StartedAt = &at
		}
		p.User = strconv.FormatUint(uint64(e.uid), 10) // replaced by a name for those that are shown
		all = append(all, p)
	}

	pick := func(less func(a, b Process) bool, listed func(p Process) bool) []Process {
		sort.Slice(all, func(i, j int) bool {
			if less(all[i], all[j]) != less(all[j], all[i]) {
				return less(all[i], all[j])
			}
			return all[i].PID < all[j].PID
		})
		n := 0
		for n < len(all) && n < Top && listed(all[n]) {
			n++
		}
		out := make([]Process, n)
		copy(out, all[:n])
		for i := range out {
			r.describe(&out[i], cur.procs[out[i].PID].uid)
		}
		return out
	}
	list.ByCPU = pick(func(a, b Process) bool { return a.CPUPercent > b.CPUPercent }, func(p Process) bool { return p.CPUPercent > 0 })
	list.ByMemory = pick(func(a, b Process) bool { return a.MemoryBytes > b.MemoryBytes }, func(p Process) bool { return p.MemoryBytes > 0 })
	return list
}

// describe fills in what is looked up only for a process that is shown:
// its owner's name and its systemd unit.
func (r *Reader) describe(p *Process, uid uint32) {
	if r.names == nil {
		r.names = map[uint32]string{}
	}
	name, ok := r.names[uid]
	if !ok {
		if len(r.names) > 1024 {
			r.names = map[uint32]string{}
		}
		name = r.userName(uid)
		r.names[uid] = name
	}
	p.User = name
	if text, ok := readFile(filepath.Join(r.procDir, strconv.Itoa(p.PID), "cgroup")); ok {
		p.Unit = parseCgroup(text)
	}
}
