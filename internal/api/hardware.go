package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/olivwebf/tailcoat/internal/hardware"
	"github.com/olivwebf/tailcoat/internal/helper"
)

// HardwareSource supplies the hardware view. Sensors may be read by anyone
// and are read when asked for; the disks' health comes from the helper, in
// the background.
type HardwareSource struct {
	Sensors interface{ Current() hardware.Sensors }
	// Disks is the last reading of the disks' health. It may be nil.
	Disks interface {
		Current() (hardware.DiskReading, bool)
	}
	// ListDisks lists the disks without their health, for when there is
	// no reading. Nil means hardware.ListDisks on this machine.
	ListDisks func() ([]hardware.Disk, bool)
	// Arrays reads the RAID arrays and storage pools. It may be nil.
	Arrays interface{ Current() []hardware.Array }
}

// Hardware is the body of GET /v1/hardware.
type Hardware struct {
	hardware.Sensors
	Disks []hardware.Disk `json:"disks"`
	// DisksKnown is false if the machine's disks could not be listed.
	DisksKnown bool `json:"disks_known"`
	// HealthKnown is false if the disks are listed without their health:
	// the helper is not running, smartctl is not installed, or the first
	// reading has not finished. Every disk's health is then "unknown".
	HealthKnown     bool       `json:"health_known"`
	HealthCheckedAt *time.Time `json:"health_checked_at,omitempty"`
	// Arrays are the software RAID arrays, ZFS pools and Btrfs
	// filesystems on several devices. Empty on a machine with none.
	Arrays []hardware.Array `json:"arrays"`
}

// registerHardware adds the hardware view to mux. It takes no input.
func registerHardware(mux *http.ServeMux, src *HardwareSource) {
	list := src.ListDisks
	if list == nil {
		list = func() ([]hardware.Disk, bool) { return hardware.ListDisks("/") }
	}
	mux.HandleFunc("GET /v1/hardware", func(w http.ResponseWriter, r *http.Request) {
		out := Hardware{Sensors: src.Sensors.Current(), Disks: []hardware.Disk{}, Arrays: []hardware.Array{}}
		if src.Arrays != nil {
			out.Arrays = src.Arrays.Current()
		}
		if src.Disks != nil {
			if reading, ok := src.Disks.Current(); ok {
				at := reading.CheckedAt.UTC()
				out.Disks, out.DisksKnown, out.HealthKnown, out.HealthCheckedAt = reading.Disks, true, reading.HealthKnown, &at
			}
		}
		if !out.DisksKnown {
			out.Disks, out.DisksKnown = list()
		}
		writeJSON(w, http.StatusOK, out)
	})
}

// HelperDisks asks the helper for the disks, for the agent's background
// reading.
type HelperDisks struct {
	Runner ActionRunner
}

// Ask gets one reading.
func (h HelperDisks) Ask(context.Context) (hardware.DiskReading, error) {
	resp, err := h.Runner.Do(helper.Request{Op: helper.OpDisks})
	if err != nil {
		return hardware.DiskReading{}, err
	}
	if !resp.OK || resp.DisksCheckedAt == nil {
		return hardware.DiskReading{}, errors.New("the helper refused")
	}
	return hardware.DiskReading{Disks: resp.Disks, HealthKnown: resp.HealthKnown, CheckedAt: *resp.DisksCheckedAt}, nil
}
