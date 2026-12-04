package hardware

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limits on what is reported about arrays and pools.
const (
	MaxArrays       = 32
	MaxArrayMembers = 32
)

// Kinds of array.
const (
	// ArrayMD is a Linux software RAID array, as mdadm makes.
	ArrayMD = "md"
	// ArrayZFS is a ZFS pool.
	ArrayZFS = "zfs"
	// ArrayBtrfs is a Btrfs filesystem that spans several devices.
	ArrayBtrfs = "btrfs"
)

// States of an array.
const (
	// ArrayHealthy: every device is there and working.
	ArrayHealthy = "healthy"
	// ArrayDegraded: it still works, with a device missing or faulty.
	// The next failure may lose data.
	ArrayDegraded = "degraded"
	// ArrayFailed: it is not usable as it is.
	ArrayFailed = "failed"
	// ArrayUnknown: its state could not be read.
	ArrayUnknown = "unknown"
)

// Array is one set of disks used together, and whether all of them are
// still taking part: a software RAID array, a ZFS pool, or a Btrfs
// filesystem on several devices.
type Array struct {
	Kind string `json:"kind"`
	// Name is "md0", the pool's name, or the filesystem's label.
	Name string `json:"name"`
	// Level is how the devices are combined, where that can be read:
	// "raid1", "raid6"; for Btrfs, the profile its data is kept in.
	Level string `json:"level,omitempty"`
	State string `json:"state"`
	// Detail is what the system itself calls the state: "clean",
	// "DEGRADED".
	Detail string `json:"detail,omitempty"`
	// Devices is how many devices it is meant to have, and Missing how
	// many of them are absent or faulty. Zero where it cannot be read.
	Devices int `json:"devices,omitempty"`
	Missing int `json:"missing,omitempty"`
	// Activity is what a RAID array is busy with, if anything: "resync",
	// "recover", "check", "repair", "reshape". ProgressPercent is how far
	// along it is.
	Activity        string   `json:"activity,omitempty"`
	ProgressPercent *float64 `json:"progress_percent,omitempty"`
	// Errors is how many read, write and corruption errors a Btrfs
	// filesystem has counted on its devices since the counts were last
	// cleared. Absent where the kernel does not say.
	Errors *int `json:"errors,omitempty"`
	// Members are a RAID array's devices, each with the state the kernel
	// gives it: "in_sync", "faulty", "spare".
	Members []ArrayMember `json:"members,omitempty"`
}

// ArrayMember is one device of a RAID array.
type ArrayMember struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

var (
	mdNamePattern   = regexp.MustCompile(`^md[0-9]{1,4}$`)
	mdMemberPattern = regexp.MustCompile(`^dev-([A-Za-z0-9][A-Za-z0-9_-]{0,31})$`)
	// A word the kernel writes in one of these files: a state, a level,
	// an activity.
	wordPattern = regexp.MustCompile(`^[A-Za-z0-9_,-]{1,32}$`)
	// What ZFS accepts as a pool's name.
	poolNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.: -]{0,63}$`)
	uuidPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	devIDPattern    = regexp.MustCompile(`^[0-9]{1,5}$`)

	btrfsProfiles = map[string]bool{"single": true, "dup": true, "raid0": true, "raid1": true, "raid1c3": true, "raid1c4": true,
		"raid10": true, "raid5": true, "raid6": true}
)

// word returns what a one-word file holds, or "" if it is not one word of
// the kind the kernel writes.
func word(path string) string {
	w := readText(path)
	if !wordPattern.MatchString(w) {
		return ""
	}
	return w
}

// ReadArrays finds the machine's arrays and pools under root, which is "/"
// outside tests. Everything it reads, any user can read; no program is
// run. The list is empty on a machine that has none.
func ReadArrays(root string) []Array {
	out := []Array{}
	out = append(out, readMD(root)...)
	out = append(out, readZFS(root)...)
	out = append(out, readBtrfs(root)...)
	if len(out) > MaxArrays {
		out = out[:MaxArrays]
	}
	return out
}

// readMD reads Linux software RAID arrays from /sys/block/md*/md.
func readMD(root string) []Array {
	dir := filepath.Join(root, "sys/block")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Array
	for _, e := range entries {
		if !mdNamePattern.MatchString(e.Name()) || len(out) >= MaxArrays {
			continue
		}
		md := filepath.Join(dir, e.Name(), "md")
		state := word(filepath.Join(md, "array_state"))
		if state == "" || state == "clear" {
			// Not an array, or one that has been taken apart.
			continue
		}
		a := Array{Kind: ArrayMD, Name: e.Name(), Level: word(filepath.Join(md, "level")), Detail: state, State: ArrayHealthy}
		if n, err := strconv.Atoi(readText(filepath.Join(md, "raid_disks"))); err == nil && n > 0 && n <= 1024 {
			a.Devices = n
		}
		// "degraded" is how many devices a redundant array is short of.
		// Levels with no redundancy do not have the file.
		if n, err := strconv.Atoi(readText(filepath.Join(md, "degraded"))); err == nil && n > 0 && n <= 1024 {
			a.Missing = n
		}
		faulty := 0
		if members, err := os.ReadDir(md); err == nil {
			for _, m := range members {
				match := mdMemberPattern.FindStringSubmatch(m.Name())
				if match == nil || len(a.Members) >= MaxArrayMembers {
					continue
				}
				st := word(filepath.Join(md, m.Name(), "state"))
				if st == "" {
					st = "unknown"
				}
				if strings.Contains(st, "faulty") {
					faulty++
				}
				a.Members = append(a.Members, ArrayMember{Name: match[1], State: st})
			}
			sort.Slice(a.Members, func(i, j int) bool { return a.Members[i].Name < a.Members[j].Name })
		}
		switch {
		case state == "inactive" || state == "broken":
			a.State = ArrayFailed
		case a.Missing > 0 || faulty > 0:
			a.State = ArrayDegraded
			if a.Missing == 0 {
				a.Missing = faulty
			}
		}
		if act := word(filepath.Join(md, "sync_action")); act != "" && act != "idle" && act != "frozen" {
			a.Activity = act
			a.ProgressPercent = mdProgress(readText(filepath.Join(md, "sync_completed")))
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// mdProgress reads "1234 / 5678" as a percentage.
func mdProgress(text string) *float64 {
	done, total, ok := strings.Cut(text, "/")
	if !ok {
		return nil
	}
	d, err1 := strconv.ParseUint(strings.TrimSpace(done), 10, 64)
	t, err2 := strconv.ParseUint(strings.TrimSpace(total), 10, 64)
	if err1 != nil || err2 != nil || t == 0 || d > t {
		return nil
	}
	p := float64(int64(float64(d)/float64(t)*1000+0.5)) / 10
	return &p
}

// readZFS reads each ZFS pool's state from /proc/spl/kstat/zfs/<pool>/state,
// which the ZFS module provides to every user.
func readZFS(root string) []Array {
	dir := filepath.Join(root, "proc/spl/kstat/zfs")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Array
	for _, e := range entries {
		if !e.IsDir() || !poolNamePattern.MatchString(e.Name()) || len(out) >= MaxArrays {
			continue
		}
		a := Array{Kind: ArrayZFS, Name: e.Name(), State: ArrayUnknown}
		switch st := word(filepath.Join(dir, e.Name(), "state")); st {
		case "":
		case "ONLINE":
			a.State, a.Detail = ArrayHealthy, st
		case "DEGRADED":
			a.State, a.Detail = ArrayDegraded, st
		default:
			// FAULTED, UNAVAIL, SUSPENDED, REMOVED, OFFLINE: the pool
			// is not serving its data.
			a.State, a.Detail = ArrayFailed, st
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// readBtrfs reads Btrfs filesystems from /sys/fs/btrfs/<uuid>. One on a
// single device with no errors recorded is left out: it is not an array,
// and the disk list already covers its disk.
func readBtrfs(root string) []Array {
	dir := filepath.Join(root, "sys/fs/btrfs")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Array
	for _, e := range entries {
		if !uuidPattern.MatchString(e.Name()) || len(out) >= MaxArrays {
			continue
		}
		fs := filepath.Join(dir, e.Name())
		a := Array{Kind: ArrayBtrfs, Name: readText(filepath.Join(fs, "label")), State: ArrayUnknown}
		if a.Name == "" {
			a.Name = e.Name()[:8]
		}
		if devs, err := os.ReadDir(filepath.Join(fs, "devices")); err == nil {
			a.Devices = min(len(devs), 1024)
		}
		// Each device the filesystem expects has a directory here, on
		// kernels from 5.6; from 5.14 it also has its error counts.
		if infos, err := os.ReadDir(filepath.Join(fs, "devinfo")); err == nil {
			known, total, counted := 0, 0, false
			for i, d := range infos {
				if !devIDPattern.MatchString(d.Name()) || i >= 1024 {
					continue
				}
				info := filepath.Join(fs, "devinfo", d.Name())
				switch readText(filepath.Join(info, "missing")) {
				case "0":
					known++
				case "1":
					known++
					a.Missing++
				}
				if n, ok := btrfsErrors(filepath.Join(info, "error_stats")); ok {
					counted = true
					total = min(total+n, 1<<30)
				}
			}
			if known > 0 {
				a.State, a.Devices = ArrayHealthy, max(a.Devices, known)
				if a.Missing > 0 {
					a.State = ArrayDegraded
				}
			}
			if counted {
				a.Errors = &total
			}
		}
		if profiles, err := os.ReadDir(filepath.Join(fs, "allocation/data")); err == nil {
			for _, p := range profiles {
				if p.IsDir() && btrfsProfiles[p.Name()] {
					a.Level = p.Name()
					break
				}
			}
		}
		if a.Devices <= 1 && a.Missing == 0 && (a.Errors == nil || *a.Errors == 0) {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// btrfsErrors adds up a device's error counts: lines of a name and a
// number.
func btrfsErrors(path string) (int, bool) {
	f, err := os.ReadFile(path)
	if err != nil || len(f) > 4096 {
		return 0, false
	}
	total, any := 0, false
	for _, line := range strings.Split(string(f), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || !strings.HasSuffix(fields[0], "_errs") {
			continue
		}
		n, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		any = true
		total = min(total+int(min(n, 1<<30)), 1<<30)
	}
	return total, any
}

// arrayCacheFor is how long a reading of the arrays is reused.
const arrayCacheFor = 5 * time.Second

// ArrayReader reads the arrays, reusing a reading for a few seconds.
type ArrayReader struct {
	root string

	mu     sync.Mutex
	at     time.Time
	cached []Array
}

// NewArrayReader returns a reader for this machine.
func NewArrayReader() *ArrayReader { return &ArrayReader{root: "/"} }

// Current returns the arrays and pools.
func (r *ArrayReader) Current() []Array {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.at.IsZero() || time.Since(r.at) >= arrayCacheFor {
		r.cached, r.at = ReadArrays(r.root), time.Now()
	}
	return r.cached
}

// Unhealthy names the arrays and pools that are degraded or failed. One
// whose state cannot be read is not among them.
func (r *ArrayReader) Unhealthy() []string {
	var out []string
	for _, a := range r.Current() {
		if a.State == ArrayDegraded || a.State == ArrayFailed {
			out = append(out, a.Name)
		}
	}
	return out
}
