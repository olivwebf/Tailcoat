// Package sysinfo reads system statistics from /proc and /etc.
//
// Each parser takes its input as a string or io.Reader so it can be tested
// with fixtures. Reader ties the parsers to real files.
package sysinfo

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Host describes the machine. It does not change while the agent runs.
type Host struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Kernel   string `json:"kernel"`
	Arch     string `json:"arch"`
}

// Memory holds sizes in bytes.
type Memory struct {
	TotalBytes     uint64 `json:"total_bytes"`
	AvailableBytes uint64 `json:"available_bytes"`
	SwapTotalBytes uint64 `json:"swap_total_bytes"`
	SwapFreeBytes  uint64 `json:"swap_free_bytes"`
}

// Snapshot is the body of GET /v1/system.
//
// CPU, Disks and Network come from the Sampler, because rates need two
// readings. They are omitted when there is no reading for them.
type Snapshot struct {
	Time          time.Time  `json:"time"`
	Host          Host       `json:"host"`
	UptimeSeconds uint64     `json:"uptime_seconds"`
	Load          [3]float64 `json:"load"`
	Memory        Memory     `json:"memory"`
	CPU           *CPU       `json:"cpu,omitempty"`
	Disks         []Disk     `json:"disks,omitempty"`
	Network       []NetIface `json:"network,omitempty"`
}

// Reader reads statistics from a proc and etc tree. The zero value is not
// usable; call NewReader.
type Reader struct {
	procDir string
	etcDir  string
	now     func() time.Time
	statfs  statfsFunc
}

// NewReader returns a Reader for the running system.
func NewReader() *Reader {
	return &Reader{procDir: "/proc", etcDir: "/etc", now: time.Now, statfs: statfs}
}

// Snapshot gathers the values that need only one reading: host, uptime, load
// and memory. It fails if any required file cannot be read or parsed; the OS
// name alone is optional. Use Sampler.Snapshot for the full set.
func (r *Reader) Snapshot() (Snapshot, error) {
	host, err := r.Host()
	if err != nil {
		return Snapshot{}, err
	}

	uptimeRaw, err := os.ReadFile(filepath.Join(r.procDir, "uptime"))
	if err != nil {
		return Snapshot{}, fmt.Errorf("read uptime: %w", err)
	}
	uptime, err := parseUptime(string(uptimeRaw))
	if err != nil {
		return Snapshot{}, err
	}

	loadRaw, err := os.ReadFile(filepath.Join(r.procDir, "loadavg"))
	if err != nil {
		return Snapshot{}, fmt.Errorf("read loadavg: %w", err)
	}
	load, err := parseLoadavg(string(loadRaw))
	if err != nil {
		return Snapshot{}, err
	}

	memFile, err := os.Open(filepath.Join(r.procDir, "meminfo"))
	if err != nil {
		return Snapshot{}, fmt.Errorf("open meminfo: %w", err)
	}
	defer memFile.Close()
	mem, err := parseMeminfo(memFile)
	if err != nil {
		return Snapshot{}, err
	}

	return Snapshot{
		Time:          r.now().UTC().Truncate(time.Second),
		Host:          host,
		UptimeSeconds: uptime,
		Load:          load,
		Memory:        mem,
	}, nil
}

// Host reads the hostname, OS name, kernel release and architecture.
func (r *Reader) Host() (Host, error) {
	hostname, err := os.ReadFile(filepath.Join(r.procDir, "sys/kernel/hostname"))
	if err != nil {
		return Host{}, fmt.Errorf("read hostname: %w", err)
	}
	kernel, err := os.ReadFile(filepath.Join(r.procDir, "sys/kernel/osrelease"))
	if err != nil {
		return Host{}, fmt.Errorf("read kernel release: %w", err)
	}

	osName := "Linux"
	if f, err := os.Open(filepath.Join(r.etcDir, "os-release")); err == nil {
		if name := parseOSRelease(f); name != "" {
			osName = name
		}
		f.Close()
	}

	return Host{
		Hostname: strings.TrimSpace(string(hostname)),
		OS:       osName,
		Kernel:   strings.TrimSpace(string(kernel)),
		Arch:     runtime.GOARCH,
	}, nil
}

// parseUptime reads the first field of /proc/uptime, seconds since boot.
func parseUptime(s string) (uint64, error) {
	fields := strings.Fields(s)
	if len(fields) < 1 {
		return 0, errors.New("uptime: empty")
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || secs < 0 {
		return 0, errors.New("uptime: not a non-negative number")
	}
	return uint64(secs), nil
}

// parseLoadavg reads the 1, 5 and 15 minute load averages from /proc/loadavg.
func parseLoadavg(s string) ([3]float64, error) {
	var load [3]float64
	fields := strings.Fields(s)
	if len(fields) < 3 {
		return load, errors.New("loadavg: fewer than three fields")
	}
	for i := 0; i < 3; i++ {
		v, err := strconv.ParseFloat(fields[i], 64)
		if err != nil || v < 0 {
			return load, errors.New("loadavg: not a non-negative number")
		}
		load[i] = v
	}
	return load, nil
}

// parseMeminfo reads the fields it needs from /proc/meminfo. Values there
// are in kibibytes.
func parseMeminfo(r io.Reader) (Memory, error) {
	want := map[string]*uint64{}
	var mem Memory
	want["MemTotal"] = &mem.TotalBytes
	want["MemAvailable"] = &mem.AvailableBytes
	want["SwapTotal"] = &mem.SwapTotalBytes
	want["SwapFree"] = &mem.SwapFreeBytes
	seen := map[string]bool{}

	sc := bufio.NewScanner(r)
	for sc.Scan() {
		key, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		dst, wanted := want[key]
		if !wanted {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 1 {
			return Memory{}, fmt.Errorf("meminfo: %s has no value", key)
		}
		kib, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return Memory{}, fmt.Errorf("meminfo: %s is not a number", key)
		}
		*dst = kib * 1024
		seen[key] = true
	}
	if err := sc.Err(); err != nil {
		return Memory{}, fmt.Errorf("meminfo: %w", err)
	}
	// Swap fields can be absent on kernels built without swap. The two
	// memory fields are required.
	for _, key := range []string{"MemTotal", "MemAvailable"} {
		if !seen[key] {
			return Memory{}, fmt.Errorf("meminfo: %s missing", key)
		}
	}
	return mem, nil
}

// parseOSRelease returns PRETTY_NAME from an os-release file, or "" if it
// has none.
func parseOSRelease(r io.Reader) string {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || key != "PRETTY_NAME" {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 {
			first, last := value[0], value[len(value)-1]
			if (first == '"' || first == '\'') && first == last {
				value = value[1 : len(value)-1]
			}
		}
		return value
	}
	return ""
}
