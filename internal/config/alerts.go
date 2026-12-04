package config

import (
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"unicode"
	"unicode/utf8"
)

// Limits on alerts, and on the addresses checks reach.
const (
	MaxAlerts          = 64
	MaxAlertForSeconds = 24 * 3600
	MaxURLLen          = 2048
)

// Alert kinds. Each compares one figure with a threshold, except the last.
const (
	// AlertDisk is how full a disk is, as df reports it. Mount names the
	// disk; without it the rule covers every disk.
	AlertDisk = "disk.used_percent"
	// AlertMemory is memory in use, as a share of the total.
	AlertMemory = "memory.used_percent"
	// AlertSwap is swap in use, as a share of the total.
	AlertSwap = "swap.used_percent"
	// AlertCPU is CPU in use across all cores.
	AlertCPU = "cpu.usage_percent"
	// AlertLoad is the one-minute load average divided by the number of
	// cores, so the same threshold means the same thing on any machine.
	AlertLoad = "load.per_core"
	// AlertService is true while a watched unit is not active. It has no
	// threshold.
	AlertService = "service.not_active"
	// AlertContainer is true while the named container is not running.
	AlertContainer = "container.not_running"
	// AlertJobFailed is true while a job's most recent run failed.
	AlertJobFailed = "job.failed"
	// AlertJobMissed is true while a job has not reported a run within
	// the time its expect_every_seconds allows.
	AlertJobMissed = "job.missed"
	// AlertCheck is true while a health check is failing.
	AlertCheck = "check.failing"
	// AlertSecurityUpdates is true while a security update is waiting to
	// be installed, and AlertReboot while the machine needs a reboot for
	// an installed update to take effect. Neither takes anything else.
	AlertSecurityUpdates = "updates.security_pending"
	AlertReboot          = "updates.reboot_required"
	// AlertDiskFailing is true while any disk reports that it is
	// failing. It takes nothing else.
	AlertDiskFailing = "disk.failing"
	// AlertStorage is true while a software RAID array, a ZFS pool or a
	// Btrfs filesystem on several devices is degraded or failed. It
	// takes nothing else.
	AlertStorage = "storage.degraded"
	// AlertTemperature is the hottest reading of any temperature sensor,
	// in degrees Celsius.
	AlertTemperature = "temperature.celsius"
)

// MaxAlertCelsius is the highest temperature threshold accepted. Nothing in
// a server survives more.
const MaxAlertCelsius = 150

// thresholdless reports whether an alert kind is a condition that is simply
// true or false, with no figure to compare.
func thresholdless(kind string) bool {
	return kind == AlertService || kind == AlertContainer || kind == AlertJobFailed || kind == AlertJobMissed || kind == AlertCheck ||
		kind == AlertSecurityUpdates || kind == AlertReboot || kind == AlertDiskFailing || kind == AlertStorage
}

// Alert is one rule the agent checks around the clock.
type Alert struct {
	ID    string `toml:"id"`
	Label string `toml:"label"`
	Kind  string `toml:"kind"`
	// Above is the threshold. A pointer, so that leaving it out can be
	// told from writing 0.
	Above *float64 `toml:"above"`
	// ForSeconds is how long the condition must hold before the alert
	// fires. Zero fires at once.
	ForSeconds int `toml:"for_seconds"`
	// Mount applies to AlertDisk, and Unit to AlertService.
	Mount string `toml:"mount"`
	Unit  string `toml:"unit"`
	// Container applies to AlertContainer, Job to the job kinds, and
	// Check to AlertCheck.
	Container string `toml:"container"`
	Job       string `toml:"job"`
	Check     string `toml:"check"`
}

var (
	alertKinds = map[string]bool{AlertDisk: true, AlertMemory: true, AlertSwap: true, AlertCPU: true, AlertLoad: true, AlertService: true,
		AlertContainer: true, AlertJobFailed: true, AlertJobMissed: true, AlertCheck: true, AlertSecurityUpdates: true, AlertReboot: true,
		AlertDiskFailing: true, AlertStorage: true, AlertTemperature: true}
)

// validateAlerts checks [[alerts]].
func (c Config) validateAlerts(add func(format string, args ...any)) {
	watched := map[string]bool{}
	for _, u := range c.Services.Watch {
		watched[u] = true
	}

	if len(c.Alerts) > MaxAlerts {
		add("alerts: at most %d entries", MaxAlerts)
	}
	seen := map[string]bool{}
	for i, a := range c.Alerts {
		field := fmt.Sprintf("alerts[%d]", i)
		if err := checkID(a.ID); err != nil {
			add("%s.id: %v", field, err)
		} else if seen[a.ID] {
			add("%s.id: duplicate id %q", field, a.ID)
		}
		seen[a.ID] = true
		if err := checkLabel(a.Label); err != nil {
			add("%s.label: %v", field, err)
		}
		if a.ForSeconds < 0 || a.ForSeconds > MaxAlertForSeconds {
			add("%s.for_seconds: must be between 0 and %d", field, MaxAlertForSeconds)
		}
		if !alertKinds[a.Kind] {
			add("%s.kind: must be one of %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s", field, AlertDisk, AlertMemory, AlertSwap, AlertCPU, AlertLoad, AlertService,
				AlertContainer, AlertJobFailed, AlertJobMissed, AlertCheck, AlertSecurityUpdates, AlertReboot, AlertDiskFailing, AlertStorage, AlertTemperature)
			continue
		}
		// A setting that belongs to another kind is a mistake worth
		// reporting: the owner meant it to do something.
		if a.Kind != AlertDisk && a.Mount != "" {
			add("%s.mount: belongs only to kind = %q", field, AlertDisk)
		}
		if a.Kind != AlertService && a.Unit != "" {
			add("%s.unit: belongs only to kind = %q", field, AlertService)
		}
		if a.Kind != AlertCheck && a.Check != "" {
			add("%s.check: belongs only to kind = %q", field, AlertCheck)
		}
		if a.Kind != AlertContainer && a.Container != "" {
			add("%s.container: belongs only to kind = %q", field, AlertContainer)
		}
		if a.Kind != AlertJobFailed && a.Kind != AlertJobMissed && a.Job != "" {
			add("%s.job: belongs only to the job kinds", field)
		}
		if thresholdless(a.Kind) && a.Above != nil {
			add("%s.above: a %s alert has no threshold", field, a.Kind)
		}
		if (a.Kind == AlertDiskFailing || a.Kind == AlertStorage || a.Kind == AlertTemperature) && !c.Hardware.Enabled {
			add("%s.kind: needs [hardware] enabled = true", field)
		}
		switch a.Kind {
		case AlertDiskFailing, AlertStorage:
			continue
		case AlertSecurityUpdates, AlertReboot:
			if !c.Updates.Enabled {
				add("%s.kind: needs [updates] enabled = true", field)
			}
			continue
		case AlertCheck:
			found := false
			for _, ch := range c.Checks {
				found = found || ch.ID == a.Check
			}
			if !found {
				add("%s.check: must be the id of a [[checks]] entry", field)
			}
			continue
		case AlertContainer:
			if !containerPattern.MatchString(a.Container) {
				add("%s.container: must be the container's name", field)
			} else if !c.Containers.Enabled {
				// The helper answers about containers only if the
				// owner has enabled that.
				add("%s.container: needs [containers] enabled = true", field)
			}
			continue
		case AlertJobFailed, AlertJobMissed:
			var job *Job
			for i := range c.Jobs {
				if c.Jobs[i].ID == a.Job {
					job = &c.Jobs[i]
				}
			}
			switch {
			case job == nil:
				add("%s.job: must be the id of a [[jobs]] entry", field)
			case a.Kind == AlertJobMissed && job.ExpectEverySeconds == 0:
				add("%s.job: job %q has no expect_every_seconds, so it cannot be missed", field, job.ID)
			}
			continue
		}

		if a.Kind == AlertService {
			switch err := checkUnit(a.Unit, watchSuffixes); {
			case err != nil:
				add("%s.unit: %v", field, err)
			case !watched[a.Unit]:
				// The agent reads the state only of units it has
				// been told to watch.
				add("%s.unit: %s must also be listed in services.watch", field, a.Unit)
			}
			continue
		}

		// The rest compare a figure with a threshold.
		limit := 100.0
		switch {
		case a.Above == nil:
			add("%s.above: is required", field)
		case math.IsNaN(*a.Above) || math.IsInf(*a.Above, 0):
			add("%s.above: must be a number", field)
		case a.Kind == AlertTemperature && (*a.Above <= 0 || *a.Above > MaxAlertCelsius):
			add("%s.above: must be more than 0 and at most %d", field, MaxAlertCelsius)
		case a.Kind == AlertTemperature:
		case a.Kind == AlertLoad && (*a.Above <= 0 || *a.Above > limit):
			add("%s.above: must be more than 0 and at most %v", field, limit)
		case a.Kind != AlertLoad && (*a.Above <= 0 || *a.Above >= limit):
			// At 100 a percentage can never be above the threshold,
			// and the alert would never fire.
			add("%s.above: must be more than 0 and less than %v", field, limit)
		}
		if a.Kind == AlertDisk && a.Mount != "" {
			if err := checkMount(a.Mount); err != nil {
				add("%s.mount: %v", field, err)
			}
		}
	}
}

// checkMount accepts an absolute path in its simplest form.
func checkMount(mount string) error {
	if len(mount) > MaxPathLen {
		return fmt.Errorf("is longer than %d bytes", MaxPathLen)
	}
	if !utf8.ValidString(mount) {
		return errors.New("is not valid UTF-8")
	}
	for _, r := range mount {
		if unicode.IsControl(r) {
			return errors.New("contains a control character")
		}
	}
	if !filepath.IsAbs(mount) || filepath.Clean(mount) != mount {
		return errors.New("must be an absolute path such as / or /home, with no . or .. segments or trailing slash")
	}
	return nil
}
