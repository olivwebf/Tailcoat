package sysinfo

import (
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestParseStat(t *testing.T) {
	in := `cpu  100 5 50 800 40 0 5 0 20 0
cpu0 50 2 25 400 20 0 3 0 10 0
cpu1 50 3 25 400 20 0 2 0 10 0
intr 12345 0 0
cpufreq 1 2 3
`
	times, cores, err := parseStat(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	// Guest (20) is not added: it is already inside user.
	if times.total != 1000 {
		t.Errorf("total = %d, want 1000", times.total)
	}
	if times.idle != 840 {
		t.Errorf("idle = %d, want 840 (idle + iowait)", times.idle)
	}
	if cores != 2 {
		t.Errorf("cores = %d, want 2", cores)
	}
}

func TestParseStatOldKernelAndErrors(t *testing.T) {
	times, _, err := parseStat(strings.NewReader("cpu 10 0 10 80\n"))
	if err != nil {
		t.Fatal(err)
	}
	if times.total != 100 || times.idle != 80 {
		t.Errorf("times = %+v", times)
	}
	for name, in := range map[string]string{
		"no cpu line":  "intr 1 2 3\n",
		"too few":      "cpu 1 2 3\n",
		"not a number": "cpu 1 2 x 4\n",
		"empty":        "",
	} {
		if _, _, err := parseStat(strings.NewReader(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestUsagePercent(t *testing.T) {
	cases := []struct {
		name      string
		prev, cur cpuTimes
		want      float64
		ok        bool
	}{
		{"quarter busy", cpuTimes{1000, 800}, cpuTimes{1400, 1100}, 25, true},
		{"fully idle", cpuTimes{1000, 800}, cpuTimes{1100, 900}, 0, true},
		{"fully busy", cpuTimes{1000, 800}, cpuTimes{1100, 800}, 100, true},
		{"rounds to one decimal", cpuTimes{0, 0}, cpuTimes{3, 2}, 33.3, true},
		{"idle went backwards", cpuTimes{1000, 800}, cpuTimes{1100, 790}, 100, true},
		{"no time passed", cpuTimes{1000, 800}, cpuTimes{1000, 800}, 0, false},
		{"counter reset", cpuTimes{1000, 800}, cpuTimes{10, 5}, 0, false},
	}
	for _, c := range cases {
		got, ok := usagePercent(c.prev, c.cur)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got (%v, %v), want (%v, %v)", c.name, got, ok, c.want, c.ok)
		}
	}
}

const netDevFixture = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo:  174824     245    0    0    0     0          0         0   174824     245    0    0    0     0       0          0
  eth0:  118719     125    0    0    0     0          0         0   113424     148    0    0    0     0       0          0
veth1a2b:    500       5    0    0    0     0          0         0      600       6    0    0    0     0       0          0
docker0:1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0
`

func TestParseNetDev(t *testing.T) {
	got, err := parseNetDev(strings.NewReader(netDevFixture))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]netCounters{
		"eth0":    {rx: 118719, tx: 113424},
		"docker0": {rx: 1000, tx: 2000},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	for name, in := range map[string]string{
		"too few columns": "eth0: 1 2 3\n",
		"not a number":    "eth0: x 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n",
	} {
		if _, err := parseNetDev(strings.NewReader(in)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestNetRates(t *testing.T) {
	prev := map[string]netCounters{
		"eth0":  {rx: 1000, tx: 500},
		"wg0":   {rx: 9000, tx: 9000},
		"gone0": {rx: 1, tx: 1},
	}
	cur := map[string]netCounters{
		"eth0": {rx: 5000, tx: 1500}, // +4000, +1000 over 2 s
		"wg0":  {rx: 100, tx: 9400},  // rx reset, tx +400
		"new0": {rx: 777, tx: 777},   // not in prev
	}
	got := netRates(prev, cur, 2*time.Second)
	want := []NetIface{
		{Iface: "eth0", RxBytesPerSec: 2000, TxBytesPerSec: 500},
		{Iface: "new0"},
		{Iface: "wg0", RxBytesPerSec: 0, TxBytesPerSec: 200},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	for _, iface := range netRates(prev, cur, 0) {
		if iface.RxBytesPerSec != 0 || iface.TxBytesPerSec != 0 {
			t.Errorf("zero elapsed should give zero rates, got %+v", iface)
		}
	}
}

const mountsFixture = `proc /proc proc rw,relatime 0 0
sysfs /sys sysfs rw 0 0
tmpfs /run tmpfs rw 0 0
/dev/sda2 / ext4 rw,relatime 0 0
/dev/sda2 /var/lib/docker/overlay2 ext4 rw,relatime 0 0
/dev/sda1 /boot/efi vfat rw 0 0
/dev/sdb1 /mnt/My\040Media ext4 rw 0 0
/dev/loop3 /snap/core22/1234 squashfs ro 0 0
/dev/sdc /opt/image squashfs ro 0 0
overlay /var/lib/docker/overlay2/abc/merged overlay rw 0 0
tank/data /tank/data zfs rw 0 0
fileserver:/export /mnt/nfs nfs4 rw 0 0
//nas/share /mnt/smb cifs rw 0 0
short
`

func TestSelectMounts(t *testing.T) {
	all, err := parseMounts(strings.NewReader(mountsFixture))
	if err != nil {
		t.Fatal(err)
	}
	got := selectMounts(all)
	want := []mount{
		{device: "/dev/sda2", path: "/", fs: "ext4"},
		{device: "/dev/sda1", path: "/boot/efi", fs: "vfat"},
		{device: "/dev/sdb1", path: "/mnt/My Media", fs: "ext4"},
		{device: "tank/data", path: "/tank/data", fs: "zfs"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestUnescapeMount(t *testing.T) {
	cases := map[string]string{
		`/plain`:        "/plain",
		`/a\040b`:       "/a b",
		`/tab\011here`:  "/tab\there",
		`/back\134`:     `/back\`,
		`/trailing\04`:  `/trailing\04`,
		`/not\999octal`: `/not\999octal`,
	}
	for in, want := range cases {
		if got := unescapeMount(in); got != want {
			t.Errorf("unescapeMount(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestReadDisksSkipsFailures(t *testing.T) {
	mounts := []mount{
		{device: "/dev/a", path: "/", fs: "ext4"},
		{device: "/dev/b", path: "/hidden", fs: "ext4"},
		{device: "/dev/c", path: "/empty", fs: "ext4"},
	}
	statfs := func(path string) (uint64, uint64, uint64, error) {
		switch path {
		case "/":
			return 1000, 600, 350, nil
		case "/hidden":
			return 0, 0, 0, errors.New("permission denied")
		default:
			return 0, 0, 0, nil
		}
	}
	got := readDisks(mounts, statfs)
	want := []Disk{{Mount: "/", Device: "/dev/a", FS: "ext4", TotalBytes: 1000, UsedBytes: 600, AvailableBytes: 350}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

// samplerFixture builds a Sampler over a temporary proc tree with a clock
// the test controls.
type samplerFixture struct {
	t       *testing.T
	proc    string
	clock   time.Time
	sampler *Sampler
}

func newSamplerFixture(t *testing.T) *samplerFixture {
	t.Helper()
	f := &samplerFixture{t: t, proc: t.TempDir(), clock: time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)}
	writeTree(t, f.proc, map[string]string{
		"uptime":               "100.0 100.0\n",
		"loadavg":              "0.10 0.20 0.30 1/10 99\n",
		"meminfo":              meminfoFixture,
		"sys/kernel/hostname":  "example-host\n",
		"sys/kernel/osrelease": "6.8.0-generic\n",
		"self/mounts":          "/dev/sda2 / ext4 rw 0 0\ntmpfs /run tmpfs rw 0 0\n",
	})
	r := &Reader{
		procDir: f.proc,
		etcDir:  t.TempDir(),
		now:     func() time.Time { return f.clock },
		statfs:  func(string) (uint64, uint64, uint64, error) { return 1000, 600, 350, nil },
	}
	f.sampler = NewSampler(r, time.Second, slog.New(slog.NewTextHandler(io.Discard, nil)))
	return f
}

func (f *samplerFixture) set(stat, netDev string) {
	f.t.Helper()
	writeTree(f.t, f.proc, map[string]string{"stat": stat, "net/dev": netDev})
}

func TestSamplerComputesRatesAcrossTwoReadings(t *testing.T) {
	f := newSamplerFixture(t)

	f.set("cpu 100 0 100 800 0 0 0 0\ncpu0 100 0 100 800 0 0 0 0\n",
		"eth0: 1000 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0\n")
	if err := f.sampler.sample(); err != nil {
		t.Fatal(err)
	}
	snap, err := f.sampler.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snap.CPU != nil || snap.Network != nil {
		t.Errorf("one reading should give no rates, got cpu=%v network=%v", snap.CPU, snap.Network)
	}
	if len(snap.Disks) != 1 || snap.Disks[0].Mount != "/" {
		t.Errorf("disks = %+v", snap.Disks)
	}

	// Two seconds later: 200 more jiffies, 150 of them idle; 4000 bytes in.
	f.clock = f.clock.Add(2 * time.Second)
	f.set("cpu 125 0 125 950 0 0 0 0\ncpu0 125 0 125 950 0 0 0 0\n",
		"eth0: 5000 0 0 0 0 0 0 0 1500 0 0 0 0 0 0 0\n")
	if err := f.sampler.sample(); err != nil {
		t.Fatal(err)
	}
	snap, err = f.sampler.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snap.CPU == nil || snap.CPU.Cores != 1 || snap.CPU.UsagePercent != 25 {
		t.Errorf("cpu = %+v, want 1 core at 25%%", snap.CPU)
	}
	wantNet := []NetIface{{Iface: "eth0", RxBytesPerSec: 2000, TxBytesPerSec: 500}}
	if !reflect.DeepEqual(snap.Network, wantNet) {
		t.Errorf("network = %+v, want %+v", snap.Network, wantNet)
	}
	if snap.Host.Hostname != "example-host" || snap.UptimeSeconds != 100 {
		t.Errorf("reader values missing from snapshot: %+v", snap)
	}
}

func TestSamplerDropsRatesAfterFailure(t *testing.T) {
	f := newSamplerFixture(t)
	good := "eth0: 1000 0 0 0 0 0 0 0 500 0 0 0 0 0 0 0\n"

	f.set("cpu 100 0 100 800\n", good)
	f.sampler.sample()
	f.clock = f.clock.Add(time.Second)
	f.set("cpu 150 0 150 900\n", good)
	f.sampler.sample()
	if snap, _ := f.sampler.Snapshot(); snap.CPU == nil {
		t.Fatal("expected a CPU figure after two good readings")
	}

	f.set("garbage\n", good)
	if err := f.sampler.sample(); err == nil {
		t.Fatal("want error for unparseable stat")
	}
	if snap, _ := f.sampler.Snapshot(); snap.CPU != nil || snap.Network != nil {
		t.Errorf("stale rates kept after a failed reading: cpu=%v network=%v", snap.CPU, snap.Network)
	}

	// The first good reading after a failure must not be compared with
	// the one from before it.
	f.clock = f.clock.Add(time.Hour)
	f.set("cpu 9000 0 9000 9000\n", good)
	f.sampler.sample()
	if snap, _ := f.sampler.Snapshot(); snap.CPU != nil {
		t.Errorf("rate computed across a gap: %+v", snap.CPU)
	}
}

func TestSnapshotReturnsCopies(t *testing.T) {
	f := newSamplerFixture(t)
	f.set("cpu 100 0 100 800\n", "eth0: 1 0 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n")
	f.sampler.sample()
	f.clock = f.clock.Add(time.Second)
	f.set("cpu 150 0 150 900\n", "eth0: 2 0 0 0 0 0 0 0 2 0 0 0 0 0 0 0\n")
	f.sampler.sample()

	first, _ := f.sampler.Snapshot()
	first.CPU.UsagePercent = -1
	first.Disks[0].Mount = "changed"
	first.Network[0].Iface = "changed"

	second, _ := f.sampler.Snapshot()
	if second.CPU.UsagePercent == -1 || second.Disks[0].Mount == "changed" || second.Network[0].Iface == "changed" {
		t.Error("a caller could modify the sampler's stored values")
	}
}

// A filesystem a user mounted through FUSE can call its device anything,
// answer a size query with any figure, or never answer. Its type gives it
// away, and it is not measured. Nor is a mount whose name could not be
// shown safely.
func TestSelectMountsLeavesOutWhatAUserCanFake(t *testing.T) {
	table := strings.Join([]string{
		`/dev/sda2 / ext4 rw 0 0`,
		`/dev/sdz9 /run/lock/evil fuse.evil rw,nosuid,nodev,user_id=1000 0 0`,
		`/dev/sda1 /home/mallory/x fuse rw,user_id=1000 0 0`,
		`/dev/sdb1 /mnt/windows fuseblk rw,allow_other 0 0`,
		`/dev/sdc1 /mnt/line\012break ext4 rw 0 0`,
		`/dev/sdd1 /mnt/esc\033[2J ext4 rw 0 0`,
		`/dev/sde1 /mnt/` + strings.Repeat("a", 400) + ` ext4 rw 0 0`,
		`server:/export /mnt/nfs nfs4 rw 0 0`,
		`/dev/sdf1 /mnt/unknown somethingnew rw 0 0`,
	}, "\n") + "\n"
	all, err := parseMounts(strings.NewReader(table))
	if err != nil {
		t.Fatal(err)
	}
	got := selectMounts(all)
	want := []mount{
		{device: "/dev/sda2", path: "/", fs: "ext4"},
		{device: "/dev/sdb1", path: "/mnt/windows", fs: "fuseblk"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}
