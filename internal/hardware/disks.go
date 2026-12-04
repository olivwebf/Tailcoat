package hardware

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// MaxDisks bounds how many disks are reported.
const MaxDisks = 32

// Kinds of disk.
const (
	KindHDD     = "hdd"
	KindSSD     = "ssd"
	KindNVMe    = "nvme"
	KindVirtual = "virtual"
	KindCard    = "card"
)

// Health verdicts.
const (
	// HealthPassed and HealthFailing are the disk's own verdict on
	// itself. HealthUnknown means there is no verdict: the disk does not
	// keep one, it is asleep, or it could not be asked.
	HealthPassed  = "passed"
	HealthFailing = "failing"
	HealthUnknown = "unknown"
)

// Disk is one disk and what it reports about its health.
//
// It carries no serial number and no other identifier of the unit. Nothing
// the page shows needs one, and it is what a warranty or theft claim is
// made with.
type Disk struct {
	// Name is the kernel's name for the disk: "sda", "nvme0n1".
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Model     string `json:"model,omitempty"`
	SizeBytes uint64 `json:"size_bytes"`
	Health    string `json:"health"`
	// Asleep is true if the disk was spun down when it was last looked
	// at. It is not woken to be asked; the figures are from when it was
	// last awake, if it has been.
	Asleep bool `json:"asleep,omitempty"`

	TemperatureCelsius *int `json:"temperature_celsius,omitempty"`
	PowerOnHours       *int `json:"power_on_hours,omitempty"`
	// For disks that speak ATA: sectors the disk has replaced with
	// spares, sectors waiting to be, and sectors it could not read.
	// Anything but zero is a disk on its way out.
	ReallocatedSectors   *int `json:"reallocated_sectors,omitempty"`
	PendingSectors       *int `json:"pending_sectors,omitempty"`
	UncorrectableSectors *int `json:"uncorrectable_sectors,omitempty"`
	// For NVMe: how much of its rated life the drive says it has used
	// (which can pass 100), how much spare space is left, and how many
	// errors it could not correct.
	PercentUsed           *int `json:"percent_used,omitempty"`
	AvailableSparePercent *int `json:"available_spare_percent,omitempty"`
	MediaErrors           *int `json:"media_errors,omitempty"`
}

var (
	// DiskNamePattern is every name a disk is taken to have. A name is
	// put after "/dev/" on a command line that runs as root, so nothing
	// else gets that far.
	DiskNamePattern = regexp.MustCompile(`^(sd[a-z]{1,3}|hd[a-z]|nvme[0-9]{1,3}n[0-9]{1,3}|vd[a-z]{1,3}|xvd[a-z]{1,3}|mmcblk[0-9]{1,2})$`)

	smartNamePattern = regexp.MustCompile(`^(sd[a-z]{1,3}|hd[a-z]|nvme[0-9]{1,3}n[0-9]{1,3})$`)
)

// HasSmart reports whether a disk of this name can be asked for its
// health at all. A virtual disk or a memory card cannot.
func HasSmart(name string) bool { return smartNamePattern.MatchString(name) }

// ListDisks finds the machine's disks under root, which is "/" outside
// tests: whole disks only, not partitions, not removable media, and not
// the kernel's own devices such as loops and RAM disks. known is false if
// the list could not be read. Any user can read it.
func ListDisks(root string) (disks []Disk, known bool) {
	dir := filepath.Join(root, "sys/block")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return []Disk{}, false
	}
	disks = []Disk{}
	for _, e := range entries {
		name := e.Name()
		if !DiskNamePattern.MatchString(name) {
			continue
		}
		base := filepath.Join(dir, name)
		if readText(filepath.Join(base, "removable")) == "1" {
			continue
		}
		sectors, err := strconv.ParseUint(readText(filepath.Join(base, "size")), 10, 64)
		if err != nil || sectors == 0 || sectors > 1<<54 {
			// No size is an empty card reader or a drive bay.
			continue
		}
		d := Disk{Name: name, SizeBytes: sectors * 512, Health: HealthUnknown, Model: readText(filepath.Join(base, "device/model"))}
		switch {
		case strings.HasPrefix(name, "nvme"):
			d.Kind = KindNVMe
		case strings.HasPrefix(name, "vd"), strings.HasPrefix(name, "xvd"):
			d.Kind = KindVirtual
		case strings.HasPrefix(name, "mmcblk"):
			d.Kind = KindCard
		case readText(filepath.Join(base, "queue/rotational")) == "0":
			d.Kind = KindSSD
		default:
			d.Kind = KindHDD
		}
		disks = append(disks, d)
	}
	sort.Slice(disks, func(i, j int) bool { return disks[i].Name < disks[j].Name })
	if len(disks) > MaxDisks {
		disks = disks[:MaxDisks]
	}
	return disks, true
}

// smartReport is the part of smartctl's JSON output that is read. Anything
// else in it, the serial number included, is not decoded at all.
type smartReport struct {
	Smartctl struct {
		ExitStatus int `json:"exit_status"`
		Messages   []struct {
			String string `json:"string"`
		} `json:"messages"`
	} `json:"smartctl"`
	ModelName    string `json:"model_name"`
	RotationRate *int   `json:"rotation_rate"`
	SmartStatus  *struct {
		Passed *bool `json:"passed"`
	} `json:"smart_status"`
	Temperature *struct {
		Current *int `json:"current"`
	} `json:"temperature"`
	PowerOnTime *struct {
		Hours *int `json:"hours"`
	} `json:"power_on_time"`
	ATA *struct {
		Table []struct {
			ID  int `json:"id"`
			Raw struct {
				Value *int64 `json:"value"`
			} `json:"raw"`
		} `json:"table"`
	} `json:"ata_smart_attributes"`
	NVMe *struct {
		AvailableSpare *int   `json:"available_spare"`
		PercentageUsed *int   `json:"percentage_used"`
		MediaErrors    *int64 `json:"media_errors"`
	} `json:"nvme_smart_health_information_log"`
}

// The ATA attributes that count bad sectors.
const (
	attrReallocated   = 5
	attrPending       = 197
	attrUncorrectable = 198
)

// ErrAsleep means the disk was spun down and was left that way.
var ErrAsleep = errors.New("disk is asleep")

// ErrNoVerdict means the report was a report but said nothing of the disk's
// health: the disk keeps no verdict, or could not be opened.
var ErrNoVerdict = errors.New("the report gives no verdict")

// ApplySmart reads smartctl's JSON report for a disk into d. It returns
// ErrAsleep if the report says the disk was in standby, ErrNoVerdict if it
// says nothing of the disk's health, and another error if the report is not
// one. In each of those cases d is left as it was.
//
// No verdict is an error, not a quiet success, so that the caller treats a
// disk that has stopped giving one the way it treats any disk that has gone
// silent: it loses a verdict of healthy and keeps one of failing.
//
// The report is the output of a program that read it from the disk, and a
// disk can say anything. Every figure is bounded before it is kept.
func ApplySmart(d *Disk, report []byte) error {
	var r smartReport
	if err := json.Unmarshal(report, &r); err != nil {
		return errors.New("not a smartctl report")
	}
	for _, m := range r.Smartctl.Messages {
		if strings.Contains(m.String, "STANDBY") || strings.Contains(m.String, "SLEEP") {
			return ErrAsleep
		}
	}
	if r.SmartStatus == nil || r.SmartStatus.Passed == nil {
		// What the kernel said of it stands.
		return ErrNoVerdict
	}
	d.Asleep = false
	d.Health = HealthFailing
	if *r.SmartStatus.Passed {
		d.Health = HealthPassed
	}
	if model := Clean(r.ModelName); model != "" {
		d.Model = model
	}
	if r.RotationRate != nil && *r.RotationRate >= 0 && *r.RotationRate <= 30000 && d.Kind != KindNVMe {
		// Zero is how a solid-state drive answers. The kernel's own
		// guess is wrong behind some controllers.
		d.Kind = KindHDD
		if *r.RotationRate == 0 {
			d.Kind = KindSSD
		}
	}
	d.TemperatureCelsius, d.PowerOnHours = nil, nil
	d.ReallocatedSectors, d.PendingSectors, d.UncorrectableSectors = nil, nil, nil
	d.PercentUsed, d.AvailableSparePercent, d.MediaErrors = nil, nil, nil
	if r.Temperature != nil {
		d.TemperatureCelsius = bounded(r.Temperature.Current, -40, 150)
	}
	if r.PowerOnTime != nil {
		d.PowerOnHours = bounded(r.PowerOnTime.Hours, 0, 1_000_000)
	}
	if r.ATA != nil {
		for i, a := range r.ATA.Table {
			if i >= 256 {
				break
			}
			switch a.ID {
			case attrReallocated:
				d.ReallocatedSectors = bounded64(a.Raw.Value)
			case attrPending:
				d.PendingSectors = bounded64(a.Raw.Value)
			case attrUncorrectable:
				d.UncorrectableSectors = bounded64(a.Raw.Value)
			}
		}
	}
	if r.NVMe != nil {
		d.PercentUsed = bounded(r.NVMe.PercentageUsed, 0, 255)
		d.AvailableSparePercent = bounded(r.NVMe.AvailableSpare, 0, 100)
		d.MediaErrors = bounded64(r.NVMe.MediaErrors)
	}
	return nil
}

func bounded(v *int, lo, hi int) *int {
	if v == nil || *v < lo || *v > hi {
		return nil
	}
	n := *v
	return &n
}

// bounded64 keeps a count that is a plausible count. Some drives pack other
// things into the same field, which makes a number in the trillions.
func bounded64(v *int64) *int {
	if v == nil || *v < 0 || *v > 1_000_000_000 {
		return nil
	}
	n := int(*v)
	return &n
}
