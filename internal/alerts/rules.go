// Package alerts checks the owner's rules around the clock and shows the
// owner which are true.
//
// A rule comes from the config. The agent evaluates every rule a few times a
// minute against the same readings the API serves. A rule whose condition
// has held for as long as the rule asks is firing. The current state of
// every rule is served to the page, and each change is recorded on the
// timeline. Nothing is sent anywhere, unless the config turns notifications
// on: the engine then tells whoever sends them of each change.
package alerts

import (
	"math"
	"strings"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/sysinfo"
)

// Reading is what the rules are evaluated against.
type Reading struct {
	// Snapshot is the machine's statistics. SnapshotOK is false if they
	// could not be read.
	Snapshot   sysinfo.Snapshot
	SnapshotOK bool
	// Services is each watched unit's active state. ServicesOK is false
	// if the states could not be read.
	Services   map[string]string
	ServicesOK bool
	// Containers is each container's state, by name. ContainersOK is
	// false if the list could not be read.
	Containers   map[string]string
	ContainersOK bool
	// Jobs is what is known of each reporting job, by ID.
	Jobs map[string]JobState
	// Checks is how each health check last went, by ID.
	Checks map[string]CheckState
	// Updates is what is known about pending package updates.
	Updates UpdateState
	// Hardware is what is known about the disks and the sensors.
	Hardware HardwareState
}

// HardwareState is what a rule needs to know about the hardware.
type HardwareState struct {
	// DisksKnown is false if the disks' health has not been read.
	DisksKnown bool
	// FailingDisks names the disks that report themselves failing.
	FailingDisks []string
	// UnhealthyArrays names the RAID arrays and storage pools that are
	// degraded or failed. Reading them cannot fail: a machine with none
	// has an empty list.
	UnhealthyArrays []string
	// Hottest is the highest temperature any sensor reports, and
	// TemperatureKnown whether there is a sensor to report one.
	Hottest          float64
	TemperatureKnown bool
}

// UpdateState is what a rule needs to know about pending updates.
type UpdateState struct {
	Known           bool
	SecurityPending bool
	RebootRequired  bool
}

// CheckState is what a rule needs to know about a health check.
type CheckState struct {
	HasRun bool
	OK     bool
}

// JobState is what a rule needs to know about a job.
type JobState struct {
	HasRun     bool
	LastFailed bool
	Overdue    bool
}

// result is one rule evaluated against one reading.
type result struct {
	// ok is false when there is nothing to judge by: the figure could
	// not be read, or the thing the rule names does not exist. The rule
	// then keeps the state it had.
	ok bool
	// active is whether the rule's condition holds.
	active bool
	// value is the figure compared, for display.
	value float64
	// subject is what the figure belongs to when the rule could be about
	// several things: the mount of the fullest disk.
	subject string
}

// evaluate judges one rule.
func evaluate(rule config.Alert, r Reading) result {
	if rule.Kind == config.AlertService {
		state, known := r.Services[rule.Unit]
		if !r.ServicesOK || !known || state == "" {
			return result{}
		}
		// "reloading" is an active unit re-reading its config. Every
		// other state, including the ones on the way up or down, is not
		// active: a unit stuck restarting should alert, and for_seconds
		// is what keeps an ordinary restart quiet.
		return result{ok: true, active: state != "active" && state != "reloading", subject: rule.Unit}
	}
	switch rule.Kind {
	case config.AlertContainer:
		if !r.ContainersOK {
			return result{}
		}
		// A container that does not exist is not running. That is the
		// case the rule is for: one that was removed, or never came
		// back after an update.
		return result{ok: true, active: r.Containers[rule.Container] != "running", subject: rule.Container}
	case config.AlertDiskFailing:
		if !r.Hardware.DisksKnown {
			return result{}
		}
		return result{ok: true, active: len(r.Hardware.FailingDisks) > 0, subject: strings.Join(r.Hardware.FailingDisks, ", ")}
	case config.AlertStorage:
		return result{ok: true, active: len(r.Hardware.UnhealthyArrays) > 0, subject: strings.Join(r.Hardware.UnhealthyArrays, ", ")}
	case config.AlertTemperature:
		if !r.Hardware.TemperatureKnown || rule.Above == nil || math.IsNaN(r.Hardware.Hottest) {
			return result{}
		}
		return result{ok: true, active: r.Hardware.Hottest > *rule.Above, value: r.Hardware.Hottest}
	case config.AlertSecurityUpdates:
		if !r.Updates.Known {
			return result{}
		}
		return result{ok: true, active: r.Updates.SecurityPending}
	case config.AlertReboot:
		if !r.Updates.Known {
			return result{}
		}
		return result{ok: true, active: r.Updates.RebootRequired}
	case config.AlertCheck:
		check, known := r.Checks[rule.Check]
		if !known || !check.HasRun {
			return result{}
		}
		return result{ok: true, active: !check.OK, subject: rule.Check}
	case config.AlertJobFailed:
		job, known := r.Jobs[rule.Job]
		if !known || !job.HasRun {
			return result{}
		}
		return result{ok: true, active: job.LastFailed, subject: rule.Job}
	case config.AlertJobMissed:
		job, known := r.Jobs[rule.Job]
		if !known {
			return result{}
		}
		return result{ok: true, active: job.Overdue, subject: rule.Job}
	}
	if !r.SnapshotOK || rule.Above == nil {
		return result{}
	}
	snap := r.Snapshot
	var value float64
	subject := ""
	switch rule.Kind {
	case config.AlertDisk:
		found := false
		for _, d := range snap.Disks {
			if rule.Mount != "" && d.Mount != rule.Mount {
				continue
			}
			// As df computes it: used out of what an ordinary user
			// could use, leaving out the space reserved for root.
			denominator := d.UsedBytes + d.AvailableBytes
			if denominator == 0 {
				continue
			}
			pct := 100 * float64(d.UsedBytes) / float64(denominator)
			if !found || pct > value {
				value, subject, found = pct, d.Mount, true
			}
		}
		if !found {
			return result{}
		}
	case config.AlertMemory:
		m := snap.Memory
		if m.TotalBytes == 0 || m.AvailableBytes > m.TotalBytes {
			return result{}
		}
		value = 100 * float64(m.TotalBytes-m.AvailableBytes) / float64(m.TotalBytes)
	case config.AlertSwap:
		m := snap.Memory
		if m.SwapFreeBytes > m.SwapTotalBytes {
			return result{}
		}
		// A machine with no swap is using none of it.
		if m.SwapTotalBytes > 0 {
			value = 100 * float64(m.SwapTotalBytes-m.SwapFreeBytes) / float64(m.SwapTotalBytes)
		}
	case config.AlertCPU:
		if snap.CPU == nil {
			return result{}
		}
		value = snap.CPU.UsagePercent
	case config.AlertLoad:
		if snap.CPU == nil || snap.CPU.Cores < 1 {
			return result{}
		}
		value = snap.Load[0] / float64(snap.CPU.Cores)
	default:
		return result{}
	}
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return result{}
	}
	return result{ok: true, active: value > *rule.Above, value: value, subject: subject}
}
