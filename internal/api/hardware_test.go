package api

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/hardware"
	"github.com/olivwebf/tailcoat/internal/helper"
)

type fakeSensors hardware.Sensors

func (f fakeSensors) Current() hardware.Sensors { return hardware.Sensors(f) }

type fakeDisks struct {
	reading hardware.DiskReading
	ok      bool
}

func (f fakeDisks) Current() (hardware.DiskReading, bool) { return f.reading, f.ok }

func TestHardware(t *testing.T) {
	max := 80.0
	temp := 31
	sensors := fakeSensors{Known: true,
		Temperatures: []hardware.Temperature{{Chip: "coretemp", Label: "Package id 0", Celsius: 45.5, MaxCelsius: &max}},
		Fans:         []hardware.Fan{{Chip: "nct6775", RPM: 1180}}}
	at := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	disks := fakeDisks{ok: true, reading: hardware.DiskReading{HealthKnown: true, CheckedAt: at, Disks: []hardware.Disk{
		{Name: "sda", Kind: hardware.KindHDD, Model: "WDC WD40EFRX", SizeBytes: 4000787030016, Health: hardware.HealthPassed, TemperatureCelsius: &temp}}}}
	listed := 0
	list := func() ([]hardware.Disk, bool) {
		listed++
		return []hardware.Disk{{Name: "sda", Kind: hardware.KindHDD, SizeBytes: 4000787030016, Health: hardware.HealthUnknown}}, true
	}
	h := NewHandler(Sources{System: goodSystem(), Hardware: &HardwareSource{Sensors: sensors, Disks: disks, ListDisks: list}}, quietLogger())

	var info Info
	json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "hardware"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}
	body := strings.TrimSpace(do(t, h, "GET", "/v1/hardware?disk=sdb&path=/dev/sdb").Body.String())
	want := `{"temperatures":[{"chip":"coretemp","label":"Package id 0","celsius":45.5,"max_celsius":80}],"fans":[{"chip":"nct6775","rpm":1180}],"sensors_known":true,` +
		`"disks":[{"name":"sda","kind":"hdd","model":"WDC WD40EFRX","size_bytes":4000787030016,"health":"passed","temperature_celsius":31}],` +
		`"disks_known":true,"health_known":true,"health_checked_at":"2026-11-24T12:00:00Z","arrays":[]}`
	if body != want {
		t.Errorf("body = %s\nwant   %s", body, want)
	}
	if listed != 0 {
		t.Error("the disks were listed again though a reading was at hand")
	}

	// No reading yet, or no helper: the disks are still listed, and the
	// answer says their health is not known.
	for name, src := range map[string]*HardwareSource{
		"no reading yet": {Sensors: sensors, Disks: fakeDisks{}, ListDisks: list},
		"no poller":      {Sensors: sensors, ListDisks: list},
	} {
		body := do(t, NewHandler(Sources{System: goodSystem(), Hardware: src}, quietLogger()), "GET", "/v1/hardware").Body.String()
		if !strings.Contains(body, `"disks":[{"name":"sda","kind":"hdd","size_bytes":4000787030016,"health":"unknown"}],"disks_known":true,"health_known":false,"arrays":[]}`) {
			t.Errorf("%s: %s", name, body)
		}
	}
	// Nothing readable at all.
	none := &HardwareSource{Sensors: fakeSensors{Temperatures: []hardware.Temperature{}, Fans: []hardware.Fan{}},
		ListDisks: func() ([]hardware.Disk, bool) { return []hardware.Disk{}, false }}
	body = strings.TrimSpace(do(t, NewHandler(Sources{System: goodSystem(), Hardware: none}, quietLogger()), "GET", "/v1/hardware").Body.String())
	if body != `{"temperatures":[],"fans":[],"sensors_known":false,"disks":[],"disks_known":false,"health_known":false,"arrays":[]}` {
		t.Errorf("nothing readable: %s", body)
	}
	// Arrays and pools are passed on as they were read.
	p := 42.5
	none.Arrays = fakeArrays{{Kind: hardware.ArrayMD, Name: "md0", Level: "raid1", State: hardware.ArrayDegraded, Detail: "clean", Devices: 2, Missing: 1,
		Activity: "recover", ProgressPercent: &p, Members: []hardware.ArrayMember{{Name: "sda1", State: "in_sync"}}}}
	body = do(t, NewHandler(Sources{System: goodSystem(), Hardware: none}, quietLogger()), "GET", "/v1/hardware").Body.String()
	if !strings.Contains(body, `"arrays":[{"kind":"md","name":"md0","level":"raid1","state":"degraded","detail":"clean","devices":2,"missing":1,`+
		`"activity":"recover","progress_percent":42.5,"members":[{"name":"sda1","state":"in_sync"}]}]`) {
		t.Errorf("arrays: %s", body)
	}
	if rec := do(t, NewHandler(Sources{System: goodSystem()}, quietLogger()), "GET", "/v1/hardware"); rec.Code != http.StatusNotFound {
		t.Errorf("with hardware off: %d", rec.Code)
	}
}

func TestHelperDisks(t *testing.T) {
	at := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	h := &containerHelper{resp: helper.Response{OK: true, HealthKnown: true, DisksCheckedAt: &at,
		Disks: []hardware.Disk{{Name: "sda", Health: hardware.HealthFailing}}}}
	src := HelperDisks{Runner: h}
	got, err := src.Ask(context.Background())
	if err != nil || !got.HealthKnown || !got.CheckedAt.Equal(at) || len(got.Disks) != 1 || got.Disks[0].Health != hardware.HealthFailing {
		t.Errorf("reading = %+v, %v", got, err)
	}
	// The question carries nothing but itself.
	if len(h.calls) != 1 || !reflect.DeepEqual(h.calls[0], helper.Request{Op: helper.OpDisks}) {
		t.Errorf("helper calls = %+v", h.calls)
	}
	// A refusal, the helper down, or an answer with no time on it, is
	// not a reading.
	for name, bad := range map[string]*containerHelper{
		"refused": {resp: helper.Response{Code: helper.CodeNotFound}},
		"down":    {err: helper.ErrUnreachable},
		"no time": {resp: helper.Response{OK: true, Disks: []hardware.Disk{{Name: "sda"}}}},
	} {
		if _, err := (HelperDisks{Runner: bad}).Ask(context.Background()); err == nil {
			t.Errorf("%s: taken for a reading", name)
		}
	}
}

type fakeArrays []hardware.Array

func (f fakeArrays) Current() []hardware.Array { return f }
