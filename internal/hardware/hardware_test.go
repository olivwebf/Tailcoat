package hardware

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestReadSensors(t *testing.T) {
	root := tree(t, map[string]string{
		"sys/class/hwmon/hwmon0/name":        "coretemp\n",
		"sys/class/hwmon/hwmon0/temp1_input": "45000\n",
		"sys/class/hwmon/hwmon0/temp1_label": "Package id 0\n",
		"sys/class/hwmon/hwmon0/temp1_max":   "80000\n",
		"sys/class/hwmon/hwmon0/temp1_crit":  "100000\n",
		"sys/class/hwmon/hwmon0/temp2_input": "43250\n",
		"sys/class/hwmon/hwmon0/temp2_label": "Core 0\n",
		"sys/class/hwmon/hwmon1/name":        "nvme\n",
		"sys/class/hwmon/hwmon1/temp1_input": "36850\n",
		"sys/class/hwmon/hwmon1/temp1_label": "Composite\n",
		// A driver with nothing to say about limits says zero, or
		// something absurd.
		"sys/class/hwmon/hwmon1/temp1_max":  "0\n",
		"sys/class/hwmon/hwmon1/temp1_crit": "65261850\n",
		"sys/class/hwmon/hwmon2/name":       "nct6775\n",
		"sys/class/hwmon/hwmon2/fan1_input": "1180\n",
		"sys/class/hwmon/hwmon2/fan2_input": "0\n",
		"sys/class/hwmon/hwmon2/fan2_label": "Rear\n",
		// Not sensors: other files a chip's directory holds.
		"sys/class/hwmon/hwmon2/in0_input":   "1024\n",
		"sys/class/hwmon/hwmon2/pwm1":        "128\n",
		"sys/class/hwmon/hwmon2/temp1_alarm": "0\n",
		"sys/class/hwmon/not-a-chip/name":    "x\n",
		// Thermal zones are used only when no chip gives a temperature.
		"sys/class/thermal/thermal_zone0/type": "x86_pkg_temp\n",
		"sys/class/thermal/thermal_zone0/temp": "99000\n",
	})
	s := ReadSensors(root)
	data, _ := json.Marshal(s)
	want := `{"temperatures":[` +
		`{"chip":"coretemp","label":"Core 0","celsius":43.3},` +
		`{"chip":"coretemp","label":"Package id 0","celsius":45,"max_celsius":80,"critical_celsius":100},` +
		`{"chip":"nvme","label":"Composite","celsius":36.9}],` +
		`"fans":[{"chip":"nct6775","rpm":1180},{"chip":"nct6775","label":"Rear","rpm":0}],"sensors_known":true}`
	if string(data) != want {
		t.Errorf("sensors = %s\nwant      %s", data, want)
	}
}

func TestReadSensorsThermalZonesOnly(t *testing.T) {
	// A small board: no monitoring chips, one zone.
	root := tree(t, map[string]string{
		"sys/class/thermal/thermal_zone0/type":   "cpu-thermal\n",
		"sys/class/thermal/thermal_zone0/temp":   "51121\n",
		"sys/class/thermal/cooling_device0/type": "Processor\n",
	})
	s := ReadSensors(root)
	if !s.Known || len(s.Temperatures) != 1 || s.Temperatures[0] != (Temperature{Chip: "thermal", Label: "cpu-thermal", Celsius: 51.1}) {
		t.Errorf("sensors = %+v", s)
	}
}

// No sensors is the usual state of a virtual machine and is an answer. No
// directories at all is not.
func TestReadSensorsNoneAndUnknown(t *testing.T) {
	vm := tree(t, map[string]string{"sys/class/thermal/.keep": ""})
	if data, _ := json.Marshal(ReadSensors(vm)); string(data) != `{"temperatures":[],"fans":[],"sensors_known":true}` {
		t.Errorf("virtual machine = %s", data)
	}
	if data, _ := json.Marshal(ReadSensors(t.TempDir())); string(data) != `{"temperatures":[],"fans":[],"sensors_known":false}` {
		t.Errorf("nothing readable = %s", data)
	}
}

func TestReadSensorsOddValues(t *testing.T) {
	files := map[string]string{"sys/class/hwmon/hwmon0/name": "odd\x1b[31m chip\nsecond line\n"}
	bad := []string{"", "hot", "-274000", "999999999999999999999", "200000", "45000 extra", "4.5e4", "\x00\x01"}
	for i, v := range bad {
		files["sys/class/hwmon/hwmon0/temp"+strconv.Itoa(i+1)+"_input"] = v
	}
	files["sys/class/hwmon/hwmon0/fan1_input"] = "-5"
	files["sys/class/hwmon/hwmon0/fan2_input"] = "99999999"
	files["sys/class/hwmon/hwmon0/fan3_input"] = "fast"
	// One good reading, with a label made to mislead.
	files["sys/class/hwmon/hwmon0/temp20_input"] = "-12500"
	files["sys/class/hwmon/hwmon0/temp20_label"] = "Core‮ 0" + strings.Repeat("x", 500)
	s := ReadSensors(tree(t, files))
	if len(s.Temperatures) != 1 || s.Temperatures[0].Celsius != -12.5 || len(s.Fans) != 0 {
		t.Fatalf("sensors = %+v", s)
	}
	got := s.Temperatures[0]
	if len(got.Label) > maxText || strings.ContainsAny(got.Label+got.Chip, "‮\x1b\n") {
		t.Errorf("text not cleaned: %q / %q", got.Chip, got.Label)
	}
}

func TestReadSensorsBounds(t *testing.T) {
	files := map[string]string{}
	for chip := 0; chip < 100; chip++ {
		dir := "sys/class/hwmon/hwmon" + strconv.Itoa(chip) + "/"
		files[dir+"name"] = "chip" + strconv.Itoa(chip)
		for i := 1; i <= 9; i++ {
			files[dir+"temp"+strconv.Itoa(i)+"_input"] = "40000"
			files[dir+"fan"+strconv.Itoa(i)+"_input"] = "900"
		}
	}
	s := ReadSensors(tree(t, files))
	if len(s.Temperatures) != MaxSensors || len(s.Fans) != MaxSensors {
		t.Errorf("%d temperatures, %d fans", len(s.Temperatures), len(s.Fans))
	}
}

func TestHottest(t *testing.T) {
	r := &SensorReader{root: tree(t, map[string]string{
		"sys/class/hwmon/hwmon0/name":        "coretemp",
		"sys/class/hwmon/hwmon0/temp1_input": "45000",
		"sys/class/hwmon/hwmon0/temp2_input": "71500",
		"sys/class/hwmon/hwmon0/temp3_input": "-5000",
	})}
	if c, ok := r.Hottest(); !ok || c != 71.5 {
		t.Errorf("hottest = %v, %v", c, ok)
	}
	// A reading is reused for a moment.
	os.RemoveAll(filepath.Join(r.root, "sys"))
	if c, ok := r.Hottest(); !ok || c != 71.5 {
		t.Errorf("second reading = %v, %v", c, ok)
	}
	none := &SensorReader{root: t.TempDir()}
	if _, ok := none.Hottest(); ok {
		t.Error("a temperature from a machine with no sensors")
	}
}

func TestListDisks(t *testing.T) {
	root := tree(t, map[string]string{
		"sys/block/sda/size":              "7814037168\n",
		"sys/block/sda/removable":         "0\n",
		"sys/block/sda/queue/rotational":  "1\n",
		"sys/block/sda/device/model":      "WDC WD40EFRX-68N\n",
		"sys/block/sdb/size":              "976773168\n",
		"sys/block/sdb/removable":         "0\n",
		"sys/block/sdb/queue/rotational":  "0\n",
		"sys/block/sdb/device/model":      "Samsung SSD 860 \n",
		"sys/block/nvme0n1/size":          "1953525168\n",
		"sys/block/nvme0n1/device/model":  "KINGSTON SNV2S1000G\n",
		"sys/block/vda/size":              "83886080\n",
		"sys/block/mmcblk0/size":          "62333952\n",
		"sys/block/sdc/size":              "30031872\n", // a USB stick
		"sys/block/sdc/removable":         "1\n",
		"sys/block/sdd/size":              "0\n", // an empty card reader
		"sys/block/loop0/size":            "1024\n",
		"sys/block/zram0/size":            "1024\n",
		"sys/block/dm-0/size":             "1024\n",
		"sys/block/md0/size":              "1024\n",
		"sys/block/sr0/size":              "1024\n",
		"sys/block/nvme0n1p1/size":        "1024\n",
		"sys/block/sda1/size":             "1024\n",
		"sys/block/sda;reboot/size":       "1024\n",
		"sys/block/..sda/size":            "1024\n",
		"sys/block/sdaaaaaaaaaaaaaa/size": "1024\n",
	})
	disks, known := ListDisks(root)
	data, _ := json.Marshal(disks)
	want := `[{"name":"mmcblk0","kind":"card","size_bytes":31914983424,"health":"unknown"},` +
		`{"name":"nvme0n1","kind":"nvme","model":"KINGSTON SNV2S1000G","size_bytes":1000204886016,"health":"unknown"},` +
		`{"name":"sda","kind":"hdd","model":"WDC WD40EFRX-68N","size_bytes":4000787030016,"health":"unknown"},` +
		`{"name":"sdb","kind":"ssd","model":"Samsung SSD 860","size_bytes":500107862016,"health":"unknown"},` +
		`{"name":"vda","kind":"virtual","size_bytes":42949672960,"health":"unknown"}]`
	if !known || string(data) != want {
		t.Errorf("disks = %s\nwant    %s", data, want)
	}
	for _, d := range disks {
		if HasSmart(d.Name) != (d.Kind == KindHDD || d.Kind == KindSSD || d.Kind == KindNVMe) {
			t.Errorf("HasSmart(%s) = %v", d.Name, HasSmart(d.Name))
		}
	}
	if disks, known := ListDisks(t.TempDir()); known || disks == nil || len(disks) != 0 {
		t.Errorf("with nothing readable: %v, %v", disks, known)
	}
}

// Only a plain disk name is ever put on a command line.
func TestDiskNames(t *testing.T) {
	for _, good := range []string{"sda", "sdz", "sdaa", "hda", "nvme0n1", "nvme12n3", "vda", "xvda", "mmcblk0"} {
		if !DiskNamePattern.MatchString(good) {
			t.Errorf("%q refused", good)
		}
	}
	for _, bad := range []string{"", "sd", "sda1", "sdA", "sda ", " sda", "sda\n", "-sda", "sda -x", "sda/../sdb", "../sda", "/dev/sda",
		"nvme0", "nvme0n1p1", "nvme0n", "loop0", "dm-0", "md0", "sr0", "sda;id", "sda$(id)", "sd*", "--all", "sda\x00"} {
		if DiskNamePattern.MatchString(bad) || HasSmart(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, name := range []string{"vda", "xvda", "mmcblk0"} {
		if HasSmart(name) {
			t.Errorf("%q would be asked for its health", name)
		}
	}
}

const smartHDD = `{"json_format_version":[1,0],"smartctl":{"version":[7,4],"exit_status":0},
"device":{"name":"/dev/sda","info_name":"/dev/sda [SAT]","type":"sat","protocol":"ATA"},
"model_family":"Western Digital Red","model_name":"WDC WD40EFRX-68N32N0","serial_number":"WD-SERIAL-SECRET-123",
"wwn":{"naa":5,"oui":5358,"id":123456789},"firmware_version":"82.00A82",
"user_capacity":{"blocks":7814037168,"bytes":4000787030016},"rotation_rate":5400,
"smart_support":{"available":true,"enabled":true},"smart_status":{"passed":true},
"ata_smart_attributes":{"revision":16,"table":[
{"id":1,"name":"Raw_Read_Error_Rate","value":200,"worst":200,"thresh":51,"when_failed":"","raw":{"value":0,"string":"0"}},
{"id":5,"name":"Reallocated_Sector_Ct","value":200,"worst":200,"thresh":140,"when_failed":"","raw":{"value":0,"string":"0"}},
{"id":9,"name":"Power_On_Hours","value":41,"worst":41,"thresh":0,"when_failed":"","raw":{"value":43210,"string":"43210"}},
{"id":194,"name":"Temperature_Celsius","value":117,"worst":101,"thresh":0,"when_failed":"","raw":{"value":33,"string":"33"}},
{"id":197,"name":"Current_Pending_Sector","value":200,"worst":200,"thresh":0,"when_failed":"","raw":{"value":0,"string":"0"}},
{"id":198,"name":"Offline_Uncorrectable","value":100,"worst":253,"thresh":0,"when_failed":"","raw":{"value":0,"string":"0"}}]},
"power_on_time":{"hours":43210},"power_cycle_count":61,"temperature":{"current":33}}`

const smartFailingSSD = `{"smartctl":{"version":[7,2],"exit_status":24},"model_name":"OldSSD 120GB","serial_number":"SERIAL-SECRET",
"rotation_rate":0,"smart_status":{"passed":false},
"ata_smart_attributes":{"table":[
{"id":5,"raw":{"value":1832,"string":"1832"}},
{"id":197,"raw":{"value":48,"string":"48"}},
{"id":198,"raw":{"value":281474976710655,"string":"65535 65535 65535"}}]},
"power_on_time":{"hours":61234},"temperature":{"current":44}}`

const smartNVMe = `{"smartctl":{"version":[7,4],"exit_status":0},
"device":{"name":"/dev/nvme0n1","info_name":"/dev/nvme0n1","type":"nvme","protocol":"NVMe"},
"model_name":"KINGSTON SNV2S1000G","serial_number":"SERIAL-SECRET","firmware_version":"SBM02103",
"smart_status":{"passed":true,"nvme":{"value":0}},
"nvme_smart_health_information_log":{"critical_warning":0,"temperature":36,"available_spare":100,"available_spare_threshold":10,
"percentage_used":3,"data_units_read":1234567,"data_units_written":7654321,"power_cycles":120,"power_on_hours":5120,
"unsafe_shutdowns":14,"media_errors":0,"num_err_log_entries":0},
"temperature":{"current":36},"power_cycle_count":120,"power_on_time":{"hours":5120}}`

// What smartctl 7.4 printed, on the machine these tests were written on, for
// a virtual disk and for a device that is not there.
const (
	smartVirtual = `{"json_format_version":[1,0],"smartctl":{"version":[7,4],"pre_release":false,"svn_revision":"5530","platform_info":"x86_64-linux-6.18.44-fc-v819","build_info":"(local build)","argv":["smartctl","--json=c","--nocheck=standby","-i","-H","-A","/dev/vda"],"messages":[{"string":"/dev/vda: Unable to detect device type","severity":"error"}],"exit_status":1},"local_time":{"time_t":1795543816,"asctime":"Tue Nov 24 13:10:16 2026 EST"}}`
	smartMissing = `{"json_format_version":[1,0],"smartctl":{"version":[7,4],"argv":["smartctl","--json=c","--nocheck=standby","-i","-H","-A","/dev/nosuch"],"messages":[{"string":"Smartctl open device: /dev/nosuch failed: No such device","severity":"error"}],"exit_status":2}}`
	smartStandby = `{"smartctl":{"version":[7,4],"messages":[{"string":"Device is in STANDBY mode, exit(2)","severity":"information"}],"exit_status":2},"device":{"name":"/dev/sda","type":"sat"}}`
)

func TestApplySmart(t *testing.T) {
	d := Disk{Name: "sda", Kind: KindSSD, SizeBytes: 4000787030016, Health: HealthUnknown, Model: "WDC WD40EFRX-68N"}
	if err := ApplySmart(&d, []byte(smartHDD)); err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(d)
	// The kernel took it for solid-state; the disk says it spins.
	want := `{"name":"sda","kind":"hdd","model":"WDC WD40EFRX-68N32N0","size_bytes":4000787030016,"health":"passed",` +
		`"temperature_celsius":33,"power_on_hours":43210,"reallocated_sectors":0,"pending_sectors":0,"uncorrectable_sectors":0}`
	if string(data) != want {
		t.Errorf("disk = %s\nwant   %s", data, want)
	}

	ssd := Disk{Name: "sdb", Kind: KindHDD, Health: HealthUnknown}
	if err := ApplySmart(&ssd, []byte(smartFailingSSD)); err != nil {
		t.Fatal(err)
	}
	if ssd.Health != HealthFailing || ssd.Kind != KindSSD || *ssd.ReallocatedSectors != 1832 || *ssd.PendingSectors != 48 {
		t.Errorf("failing disk = %+v", ssd)
	}
	// A count too large to be a count is some drive's packed field.
	if ssd.UncorrectableSectors != nil {
		t.Errorf("uncorrectable = %d", *ssd.UncorrectableSectors)
	}

	nvme := Disk{Name: "nvme0n1", Kind: KindNVMe, Health: HealthUnknown}
	if err := ApplySmart(&nvme, []byte(smartNVMe)); err != nil {
		t.Fatal(err)
	}
	data, _ = json.Marshal(nvme)
	want = `{"name":"nvme0n1","kind":"nvme","model":"KINGSTON SNV2S1000G","size_bytes":0,"health":"passed",` +
		`"temperature_celsius":36,"power_on_hours":5120,"percent_used":3,"available_spare_percent":100,"media_errors":0}`
	if string(data) != want {
		t.Errorf("nvme = %s\nwant   %s", data, want)
	}

	// The serial number is in every report and in none of the results.
	for _, d := range []Disk{d, ssd, nvme} {
		if data, _ := json.Marshal(d); strings.Contains(string(data), "SECRET") || strings.Contains(strings.ToLower(string(data)), "serial") {
			t.Errorf("a serial number got through: %s", data)
		}
	}
}

func TestApplySmartNoVerdict(t *testing.T) {
	for name, report := range map[string]string{"virtual disk": smartVirtual, "missing device": smartMissing,
		"empty object": `{}`, "no status": `{"model_name":"x","temperature":{"current":30}}`, "null status": `{"smart_status":{"passed":null}}`} {
		d := Disk{Name: "vda", Kind: KindVirtual, Health: HealthUnknown}
		if err := ApplySmart(&d, []byte(report)); !errors.Is(err, ErrNoVerdict) || d.Health != HealthUnknown || d.TemperatureCelsius != nil || d.Model != "" {
			t.Errorf("%s: %+v, %v", name, d, err)
		}
	}
	// Asleep: said so, and what was known before is kept.
	hours := 100
	d := Disk{Name: "sda", Kind: KindHDD, Health: HealthPassed, PowerOnHours: &hours}
	if err := ApplySmart(&d, []byte(smartStandby)); !errors.Is(err, ErrAsleep) || d.Health != HealthPassed || d.PowerOnHours == nil {
		t.Errorf("asleep: %+v, %v", d, err)
	}
	// Not a report at all.
	for _, junk := range []string{"", "smartctl: command not found", "[1,2,3]", `{"smart_status":"yes"}`, `{"smart_status":{"passed":"true"}}`, "\x00\xff"} {
		d := Disk{Name: "sda", Health: HealthPassed}
		if err := ApplySmart(&d, []byte(junk)); err == nil || d.Health != HealthPassed {
			t.Errorf("%q: %+v, %v", junk, d, err)
		}
	}
}

// A disk's answers come from its firmware, or from whoever built the
// virtual machine. None of them is taken on trust.
func TestApplySmartHostileReport(t *testing.T) {
	var table strings.Builder
	for i := 0; i < 5000; i++ {
		table.WriteString(`{"id":5,"raw":{"value":` + strconv.Itoa(i) + `}},`)
	}
	report := `{"model_name":"Evil\u001b[2J‮Disk` + strings.Repeat("A", 5000) + `","rotation_rate":-7,
"smart_status":{"passed":true},"temperature":{"current":9000},"power_on_time":{"hours":-1},
"ata_smart_attributes":{"table":[` + table.String() + `{"id":197,"raw":{"value":-4}}]},
"nvme_smart_health_information_log":{"available_spare":250,"percentage_used":100000,"media_errors":-1}}`
	d := Disk{Name: "sda", Kind: KindHDD, Health: HealthUnknown}
	if err := ApplySmart(&d, []byte(report)); err != nil {
		t.Fatal(err)
	}
	if d.TemperatureCelsius != nil || d.PowerOnHours != nil || d.PendingSectors != nil || d.PercentUsed != nil ||
		d.AvailableSparePercent != nil || d.MediaErrors != nil {
		t.Errorf("an impossible figure was kept: %+v", d)
	}
	if len(d.Model) > maxText || strings.ContainsAny(d.Model, "\x1b‮") {
		t.Errorf("model = %q", d.Model)
	}
	// Only the start of an endless table is read.
	if d.ReallocatedSectors == nil || *d.ReallocatedSectors != 255 {
		t.Errorf("reallocated = %v", d.ReallocatedSectors)
	}
}
