package hardware

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// arrayTree is tree, with a name ending in "/" made an empty directory.
func arrayTree(t *testing.T, files map[string]string) string {
	t.Helper()
	plain := map[string]string{}
	var dirs []string
	for name, body := range files {
		if strings.HasSuffix(name, "/") {
			dirs = append(dirs, name)
			continue
		}
		plain[name] = body
	}
	root := tree(t, plain)
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestAMachineWithNoArraysHasAnEmptyList(t *testing.T) {
	got := ReadArrays(arrayTree(t, map[string]string{"sys/block/sda/size": "100\n"}))
	if got == nil || len(got) != 0 {
		t.Fatalf("got %#v, want an empty list", got)
	}
	if got := ReadArrays(filepath.Join(t.TempDir(), "absent")); got == nil || len(got) != 0 {
		t.Fatalf("got %#v for a root that is not there", got)
	}
}

func TestMDArrays(t *testing.T) {
	root := arrayTree(t, map[string]string{
		// A healthy mirror.
		"sys/block/md0/md/array_state":    "clean\n",
		"sys/block/md0/md/level":          "raid1\n",
		"sys/block/md0/md/raid_disks":     "2\n",
		"sys/block/md0/md/degraded":       "0\n",
		"sys/block/md0/md/sync_action":    "idle\n",
		"sys/block/md0/md/dev-sdb1/state": "in_sync\n",
		"sys/block/md0/md/dev-sda1/state": "in_sync\n",
		// One short of three, and rebuilding onto a new device.
		"sys/block/md1/md/array_state":    "active\n",
		"sys/block/md1/md/level":          "raid5\n",
		"sys/block/md1/md/raid_disks":     "3\n",
		"sys/block/md1/md/degraded":       "1\n",
		"sys/block/md1/md/sync_action":    "recover\n",
		"sys/block/md1/md/sync_completed": "250 / 1000\n",
		"sys/block/md1/md/dev-sdc1/state": "in_sync\n",
		"sys/block/md1/md/dev-sdd1/state": "in_sync\n",
		"sys/block/md1/md/dev-sde1/state": "spare\n",
		// A device marked faulty that the kernel has not yet counted.
		"sys/block/md2/md/array_state":    "active\n",
		"sys/block/md2/md/level":          "raid1\n",
		"sys/block/md2/md/raid_disks":     "2\n",
		"sys/block/md2/md/dev-sdf1/state": "faulty,write_error\n",
		"sys/block/md2/md/dev-sdg1/state": "in_sync\n",
		// Not running.
		"sys/block/md3/md/array_state": "inactive\n",
		// Taken apart: not an array any more.
		"sys/block/md4/md/array_state": "clear\n",
		// A striped set has no "degraded" file.
		"sys/block/md5/md/array_state": "clean\n",
		"sys/block/md5/md/level":       "raid0\n",
		"sys/block/md5/md/raid_disks":  "2\n",
		// Not md devices.
		"sys/block/sda/size":             "100\n",
		"sys/block/mdx/md/array_state":   "clean\n",
		"sys/block/md0p1/md/array_state": "clean\n",
	})
	got := ReadArrays(root)
	byName := map[string]Array{}
	for _, a := range got {
		if a.Kind != ArrayMD {
			t.Errorf("%s: kind %q", a.Name, a.Kind)
		}
		byName[a.Name] = a
	}
	if len(got) != 5 {
		t.Fatalf("got %d arrays, want 5: %+v", len(got), got)
	}
	if a := byName["md0"]; a.State != ArrayHealthy || a.Level != "raid1" || a.Devices != 2 || a.Missing != 0 || a.Activity != "" ||
		len(a.Members) != 2 || a.Members[0].Name != "sda1" || a.Detail != "clean" {
		t.Errorf("md0: %+v", a)
	}
	if a := byName["md1"]; a.State != ArrayDegraded || a.Missing != 1 || a.Activity != "recover" || a.ProgressPercent == nil || *a.ProgressPercent != 25 {
		t.Errorf("md1: %+v", a)
	}
	if a := byName["md2"]; a.State != ArrayDegraded || a.Missing != 1 {
		t.Errorf("md2: %+v", a)
	}
	if a := byName["md3"]; a.State != ArrayFailed {
		t.Errorf("md3: %+v", a)
	}
	if a := byName["md5"]; a.State != ArrayHealthy || a.Level != "raid0" {
		t.Errorf("md5: %+v", a)
	}
}

func TestMDProgress(t *testing.T) {
	for text, want := range map[string]float64{"0 / 10": 0, "1 / 3": 33.3, "10 / 10": 100} {
		if got := mdProgress(text); got == nil || *got != want {
			t.Errorf("%q: got %v, want %v", text, got, want)
		}
	}
	for _, text := range []string{"", "none", "5 / 0", "11 / 10", "-1 / 10", "a / b", "1e9 / 2e9", "1 / 2 / 3"} {
		if got := mdProgress(text); got != nil {
			t.Errorf("%q: got %v, want nothing", text, *got)
		}
	}
}

func TestZFSPools(t *testing.T) {
	root := arrayTree(t, map[string]string{
		"proc/spl/kstat/zfs/tank/state":   "ONLINE\n",
		"proc/spl/kstat/zfs/backup/state": "DEGRADED\n",
		"proc/spl/kstat/zfs/old/state":    "FAULTED\n",
		"proc/spl/kstat/zfs/gone/state":   "SUSPENDED\n",
		"proc/spl/kstat/zfs/quiet/io":     "1 2 3\n",
		// Files beside the pools are the module's own figures.
		"proc/spl/kstat/zfs/arcstats":  "hits 4 1\n",
		"proc/spl/kstat/zfs/<b>/state": "ONLINE\n",
	})
	want := map[string]string{"tank": ArrayHealthy, "backup": ArrayDegraded, "old": ArrayFailed, "gone": ArrayFailed, "quiet": ArrayUnknown}
	got := ReadArrays(root)
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for _, a := range got {
		if a.Kind != ArrayZFS || want[a.Name] != a.State {
			t.Errorf("%s: %+v, want state %q", a.Name, a, want[a.Name])
		}
	}
	if got[0].Name != "backup" {
		t.Errorf("not in order: %+v", got)
	}
}

func TestBtrfsFilesystems(t *testing.T) {
	const (
		pool   = "sys/fs/btrfs/11111111-2222-3333-4444-555555555555/"
		single = "sys/fs/btrfs/aaaaaaaa-2222-3333-4444-555555555555/"
		short  = "sys/fs/btrfs/bbbbbbbb-2222-3333-4444-555555555555/"
		errs   = "sys/fs/btrfs/cccccccc-2222-3333-4444-555555555555/"
		old    = "sys/fs/btrfs/dddddddd-2222-3333-4444-555555555555/"
	)
	stats := func(n string) string {
		return "write_errs " + n + "\nread_errs 0\nflush_errs 0\ncorruption_errs 0\ngeneration_errs 0\n"
	}
	root := arrayTree(t, map[string]string{
		// Two devices, both there.
		pool + "label":                      "tank\n",
		pool + "devices/sda1/":              "",
		pool + "devices/sdb1/":              "",
		pool + "devinfo/1/missing":          "0\n",
		pool + "devinfo/2/missing":          "0\n",
		pool + "devinfo/1/error_stats":      stats("0"),
		pool + "devinfo/2/error_stats":      stats("0"),
		pool + "allocation/data/raid1/":     "",
		pool + "allocation/data/bytes_used": "5\n",
		// One device: not an array.
		single + "label":                 "root\n",
		single + "devices/sdc1/":         "",
		single + "devinfo/1/missing":     "0\n",
		single + "devinfo/1/error_stats": stats("0"),
		// Mounted degraded: one of two is missing. No label.
		short + "label":             "\n",
		short + "devices/sdd1/":     "",
		short + "devinfo/1/missing": "0\n",
		short + "devinfo/2/missing": "1\n",
		// One device that has counted errors is worth showing.
		errs + "label":                 "data\n",
		errs + "devices/sde1/":         "",
		errs + "devinfo/1/missing":     "0\n",
		errs + "devinfo/1/error_stats": stats("7"),
		// An older kernel: the devices, and nothing about them.
		old + "label":         "legacy\n",
		old + "devices/sdf1/": "",
		old + "devices/sdg1/": "",
		// Not a filesystem.
		"sys/fs/btrfs/features/raid56": "1\n",
	})
	got := ReadArrays(root)
	byName := map[string]Array{}
	for _, a := range got {
		byName[a.Name] = a
	}
	if len(got) != 4 {
		t.Fatalf("got %d, want 4: %+v", len(got), got)
	}
	if a := byName["tank"]; a.Kind != ArrayBtrfs || a.State != ArrayHealthy || a.Devices != 2 || a.Level != "raid1" || a.Errors == nil || *a.Errors != 0 {
		t.Errorf("tank: %+v", a)
	}
	if a := byName["bbbbbbbb"]; a.State != ArrayDegraded || a.Missing != 1 || a.Devices != 2 {
		t.Errorf("degraded: %+v", a)
	}
	if a := byName["data"]; a.State != ArrayHealthy || a.Errors == nil || *a.Errors != 7 {
		t.Errorf("data: %+v", a)
	}
	if a := byName["legacy"]; a.State != ArrayUnknown || a.Devices != 2 || a.Errors != nil {
		t.Errorf("legacy: %+v", a)
	}
}

// What the kernel's files hold is text from outside the program. None of it
// may reach the page as anything but a short plain word.
func TestArraysRefuseHostileText(t *testing.T) {
	long := strings.Repeat("A", 5000)
	root := arrayTree(t, map[string]string{
		"sys/block/md0/md/array_state":                                            "clean\n",
		"sys/block/md0/md/level":                                                  "<script>alert(1)</script>\n",
		"sys/block/md0/md/raid_disks":                                             "99999999999999999999\n",
		"sys/block/md0/md/degraded":                                               "-4\n",
		"sys/block/md0/md/sync_action":                                            "resync; rm -rf /\n",
		"sys/block/md0/md/sync_completed":                                         long,
		"sys/block/md0/md/dev-sda1/state":                                         "in_sync\x1b[31m\n",
		"sys/block/md0/md/dev-<img>/state":                                        "in_sync\n",
		"sys/block/md1/md/array_state":                                            long,
		"proc/spl/kstat/zfs/tank/state":                                           "ONLINE\nDEGRADED\n",
		"proc/spl/kstat/zfs/" + strings.Repeat("p", 80) + "/state":                "ONLINE\n",
		"sys/fs/btrfs/11111111-2222-3333-4444-555555555555/label":                 "<b>x</b>\x07\n",
		"sys/fs/btrfs/11111111-2222-3333-4444-555555555555/devices/a/":            "",
		"sys/fs/btrfs/11111111-2222-3333-4444-555555555555/devices/b/":            "",
		"sys/fs/btrfs/11111111-2222-3333-4444-555555555555/devinfo/1/missing":     "yes\n",
		"sys/fs/btrfs/11111111-2222-3333-4444-555555555555/devinfo/1/error_stats": "write_errs 99999999999999999999999\nread_errs -1\nx 5\nwrite_errs 18446744073709551615\n",
		"sys/fs/btrfs/11111111-2222-3333-4444-555555555555/allocation/data/<i>/":  "",
		"sys/fs/btrfs/../../etc/label":                                            "x\n",
	})
	got := ReadArrays(root)
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
	md, zfs, bt := got[0], got[1], got[2]
	if md.Name != "md0" || md.Level != "" || md.Devices != 0 || md.Missing != 0 || md.Activity != "" || md.ProgressPercent != nil ||
		len(md.Members) != 1 || md.Members[0].State != "unknown" || md.State != ArrayHealthy {
		t.Errorf("md: %+v", md)
	}
	if zfs.Name != "tank" || zfs.State != ArrayUnknown || zfs.Detail != "" {
		t.Errorf("zfs: %+v", zfs)
	}
	if bt.Kind != ArrayBtrfs || strings.ContainsAny(bt.Name, "\x07\x1b") || len(bt.Name) > 64 || bt.Level != "" || bt.State != ArrayUnknown ||
		bt.Errors == nil || *bt.Errors != 1<<30 {
		t.Errorf("btrfs: %+v", bt)
	}
}

func TestArraysAreLimited(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < MaxArrays+20; i++ {
		files["sys/block/md"+itoa(i)+"/md/array_state"] = "clean\n"
		files["proc/spl/kstat/zfs/p"+itoa(i)+"/state"] = "ONLINE\n"
	}
	for i := 0; i < MaxArrayMembers+20; i++ {
		files["sys/block/md0/md/dev-sd"+itoa(i)+"/state"] = "in_sync\n"
	}
	got := ReadArrays(arrayTree(t, files))
	if len(got) != MaxArrays {
		t.Fatalf("got %d arrays", len(got))
	}
	for _, a := range got {
		if len(a.Members) > MaxArrayMembers {
			t.Errorf("%s has %d members", a.Name, len(a.Members))
		}
	}
}

func itoa(i int) string {
	return string(rune('0'+i/10)) + string(rune('0'+i%10))
}

func TestUnhealthyNamesDegradedAndFailed(t *testing.T) {
	r := &ArrayReader{root: arrayTree(t, map[string]string{
		"sys/block/md0/md/array_state":  "clean\n",
		"sys/block/md1/md/array_state":  "clean\n",
		"sys/block/md1/md/degraded":     "1\n",
		"proc/spl/kstat/zfs/tank/state": "FAULTED\n",
		"proc/spl/kstat/zfs/quiet/io":   "1\n",
	})}
	got := strings.Join(r.Unhealthy(), ",")
	if got != "md1,tank" {
		t.Fatalf("got %q", got)
	}
	if len(r.Current()) != 4 {
		t.Fatalf("got %+v", r.Current())
	}
}
