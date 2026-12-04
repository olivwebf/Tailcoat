// Package hardware reads what a machine says about its own body:
// temperatures, fan speeds, and the health its disks report.
package hardware

import (
	"io"
	"math"
	"os"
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
	// MaxSensors bounds each list of sensors.
	MaxSensors = 64

	maxChips = 64
	maxText  = 64

	sensorCacheFor = 5 * time.Second
)

// Temperature is one temperature sensor.
type Temperature struct {
	// Chip is the name the kernel driver gives itself: "coretemp" or
	// "k10temp" for a processor, "nvme" for a drive, "acpitz" for the
	// mainboard's own zone.
	Chip string `json:"chip"`
	// Label says which sensor of the chip, such as "Core 0", if the
	// driver says.
	Label   string  `json:"label,omitempty"`
	Celsius float64 `json:"celsius"`
	// MaxCelsius and CriticalCelsius are the limits the hardware itself
	// declares, where it declares any.
	MaxCelsius      *float64 `json:"max_celsius,omitempty"`
	CriticalCelsius *float64 `json:"critical_celsius,omitempty"`
}

// Fan is one fan.
type Fan struct {
	Chip  string `json:"chip"`
	Label string `json:"label,omitempty"`
	RPM   int    `json:"rpm"`
}

// Sensors is every temperature and fan speed the kernel offers.
type Sensors struct {
	Temperatures []Temperature `json:"temperatures"`
	Fans         []Fan         `json:"fans"`
	// Known is false if the kernel's sensor directories are not there to
	// read. True with both lists empty means the machine reports no
	// sensors, which is usual for a virtual machine.
	Known bool `json:"sensors_known"`
}

var (
	hwmonDirPattern = regexp.MustCompile(`^hwmon[0-9]{1,3}$`)
	zoneDirPattern  = regexp.MustCompile(`^thermal_zone[0-9]{1,3}$`)
	inputPattern    = regexp.MustCompile(`^(temp|fan)([0-9]{1,2})_input$`)
)

// ReadSensors reads the kernel's hardware-monitoring files under root,
// which is "/" outside tests. Any user can read them.
func ReadSensors(root string) Sensors {
	out := Sensors{Temperatures: []Temperature{}, Fans: []Fan{}}
	hwmon := filepath.Join(root, "sys/class/hwmon")
	if entries, err := os.ReadDir(hwmon); err == nil {
		out.Known = true
		chips := 0
		for _, e := range entries {
			if !hwmonDirPattern.MatchString(e.Name()) || chips >= maxChips {
				continue
			}
			chips++
			readChip(filepath.Join(hwmon, e.Name()), &out)
		}
	}
	// Some small boards offer temperatures only as "thermal zones".
	zones := filepath.Join(root, "sys/class/thermal")
	if entries, err := os.ReadDir(zones); err == nil {
		out.Known = true
		if len(out.Temperatures) == 0 {
			for _, e := range entries {
				if !zoneDirPattern.MatchString(e.Name()) {
					continue
				}
				dir := filepath.Join(zones, e.Name())
				if c, ok := readMilli(filepath.Join(dir, "temp")); ok && plausibleCelsius(c) {
					out.Temperatures = append(out.Temperatures, Temperature{Chip: "thermal", Label: readText(filepath.Join(dir, "type")), Celsius: c})
				}
			}
		}
	}
	sort.SliceStable(out.Temperatures, func(i, j int) bool {
		a, b := out.Temperatures[i], out.Temperatures[j]
		if a.Chip != b.Chip {
			return a.Chip < b.Chip
		}
		return a.Label < b.Label
	})
	sort.SliceStable(out.Fans, func(i, j int) bool {
		a, b := out.Fans[i], out.Fans[j]
		if a.Chip != b.Chip {
			return a.Chip < b.Chip
		}
		return a.Label < b.Label
	})
	if len(out.Temperatures) > MaxSensors {
		out.Temperatures = out.Temperatures[:MaxSensors]
	}
	if len(out.Fans) > MaxSensors {
		out.Fans = out.Fans[:MaxSensors]
	}
	return out
}

// readChip adds one monitoring chip's sensors to out.
func readChip(dir string, out *Sensors) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	chip := readText(filepath.Join(dir, "name"))
	if chip == "" {
		chip = "unknown"
	}
	for _, e := range entries {
		m := inputPattern.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		prefix := filepath.Join(dir, m[1]+m[2])
		label := readText(prefix + "_label")
		switch m[1] {
		case "temp":
			c, ok := readMilli(prefix + "_input")
			if !ok || !plausibleCelsius(c) {
				continue
			}
			t := Temperature{Chip: chip, Label: label, Celsius: c}
			// A limit of zero, or one far beyond what any part
			// survives, is a driver with nothing to say.
			if v, ok := readMilli(prefix + "_max"); ok && v > 0 && v <= 150 {
				t.MaxCelsius = &v
			}
			if v, ok := readMilli(prefix + "_crit"); ok && v > 0 && v <= 150 {
				t.CriticalCelsius = &v
			}
			out.Temperatures = append(out.Temperatures, t)
		case "fan":
			text := readText(prefix + "_input")
			rpm, err := strconv.Atoi(text)
			if err != nil || rpm < 0 || rpm > 100000 {
				continue
			}
			out.Fans = append(out.Fans, Fan{Chip: chip, Label: label, RPM: rpm})
		}
	}
}

func plausibleCelsius(c float64) bool { return c >= -40 && c <= 150 }

// readMilli reads a file holding thousandths, as the kernel writes
// temperatures, and returns the value rounded to a tenth.
func readMilli(path string) (float64, bool) {
	n, err := strconv.ParseInt(readText(path), 10, 64)
	if err != nil || n < -1_000_000 || n > 1_000_000 {
		return 0, false
	}
	return math.Round(float64(n)/100) / 10, true
}

// readText reads a short one-line file and returns it cleaned. It returns
// "" if the file cannot be read.
func readText(path string) string {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, 256))
	return Clean(strings.TrimSpace(string(data)))
}

// Clean makes a name the hardware gave itself safe to pass on: bounded,
// valid UTF-8, with nothing invisible in it. A disk's model name is
// whatever its maker, or a virtual machine's owner, chose to put there.
func Clean(s string) string {
	out := make([]rune, 0, len(s))
	size := 0
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			r = 0xFFFD
		}
		n := utf8.RuneLen(r)
		if size+n > maxText {
			break
		}
		out = append(out, r)
		size += n
	}
	return strings.TrimSpace(string(out))
}

// SensorReader reads the sensors, reusing a reading for a few seconds.
type SensorReader struct {
	root string

	mu     sync.Mutex
	at     time.Time
	cached Sensors
}

// NewSensorReader returns a reader for this machine.
func NewSensorReader() *SensorReader { return &SensorReader{root: "/"} }

// Current returns the sensors.
func (r *SensorReader) Current() Sensors {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.at.IsZero() || time.Since(r.at) >= sensorCacheFor {
		r.cached, r.at = ReadSensors(r.root), time.Now()
	}
	return r.cached
}

// Hottest returns the highest temperature any sensor reports. ok is false
// if there is none to report.
func (r *SensorReader) Hottest() (celsius float64, ok bool) {
	for _, t := range r.Current().Temperatures {
		if !ok || t.Celsius > celsius {
			celsius, ok = t.Celsius, true
		}
	}
	return celsius, ok
}
