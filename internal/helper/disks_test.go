package helper

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/hardware"
)

// fakeSmart stands in for smartctl.
type fakeSmart struct {
	mu      sync.Mutex
	reports map[string]string
	errs    map[string]error
	calls   []string
	absent  bool
}

func (f *fakeSmart) CanReadSmart() bool { return !f.absent }

func (f *fakeSmart) ReadSmart(_ context.Context, disk string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, disk)
	if err := f.errs[disk]; err != nil {
		return nil, err
	}
	return []byte(f.reports[disk]), nil
}

const (
	reportPassed  = `{"model_name":"Good Disk","serial_number":"SERIAL-SECRET","rotation_rate":7200,"smart_status":{"passed":true},"temperature":{"current":31},"power_on_time":{"hours":1000},"ata_smart_attributes":{"table":[{"id":5,"raw":{"value":0}}]}}`
	reportFailing = `{"model_name":"Bad Disk","serial_number":"SERIAL-SECRET","rotation_rate":0,"smart_status":{"passed":false},"ata_smart_attributes":{"table":[{"id":5,"raw":{"value":900}}]}}`
	reportAsleep  = `{"smartctl":{"messages":[{"string":"Device is in STANDBY mode, exit(2)"}],"exit_status":2}}`
)

func diskTree(t *testing.T) string {
	return writeTree(t, map[string]string{
		"sys/block/sda/size":             "7814037168\n",
		"sys/block/sda/queue/rotational": "1\n",
		"sys/block/sdb/size":             "976773168\n",
		"sys/block/sdb/queue/rotational": "0\n",
		"sys/block/vda/size":             "83886080\n",
		"sys/block/loop0/size":           "100\n",
		"sys/block/sdz;reboot/size":      "100\n",
	})
}

func TestListDisks(t *testing.T) {
	f := newFixture(t)
	smart := &fakeSmart{reports: map[string]string{"sda": reportPassed, "sdb": reportFailing}}
	f.h.opts.Smart = smart
	f.h.opts.DisksRoot = diskTree(t)
	ask := func(p phone) Response {
		return f.h.Handle(context.Background(), Request{Op: OpDisks, Who: p.who})
	}

	// Off unless the config says otherwise, whoever asks. No disk is
	// touched, and the refusal is recorded.
	resp := ask(f.operator)
	if resp.OK || resp.Code != CodeNotFound || len(resp.Disks) != 0 {
		t.Fatalf("with the hardware view off: %+v", resp)
	}
	if e := f.lastAudit(); e.Event != "disks" || e.Outcome != "refused" || e.Reason != "hardware not enabled in config" {
		t.Errorf("audit entry = %+v", e)
	}
	if len(smart.calls) != 0 || len(f.runner.calls) != 0 {
		t.Errorf("something ran: %v %v", smart.calls, f.runner.calls)
	}

	f.writeConfig("[hardware]\nenabled = true\n")
	before := len(f.auditEntries())
	resp = ask(f.viewer)
	data, _ := json.Marshal(resp.Disks)
	want := `[{"name":"sda","kind":"hdd","model":"Good Disk","size_bytes":4000787030016,"health":"passed","temperature_celsius":31,"power_on_hours":1000,"reallocated_sectors":0},` +
		`{"name":"sdb","kind":"ssd","model":"Bad Disk","size_bytes":500107862016,"health":"failing","reallocated_sectors":900},` +
		`{"name":"vda","kind":"virtual","size_bytes":42949672960,"health":"unknown"}]`
	if !resp.OK || !resp.HealthKnown || resp.DisksCheckedAt == nil || string(data) != want {
		t.Fatalf("disks = %s\nwant    %s\n%+v", data, want, resp)
	}
	// Only real disks are asked, each once, by a name from the kernel's
	// list: not the virtual disk, and not the entry with a command in
	// its name.
	if strings.Join(smart.calls, ",") != "sda,sdb" {
		t.Errorf("disks asked = %v", smart.calls)
	}
	whole, _ := json.Marshal(resp)
	if strings.Contains(string(whole), "SECRET") || strings.Contains(strings.ToLower(string(whole)), "serial") {
		t.Errorf("a serial number got through: %s", whole)
	}
	if len(f.auditEntries()) != before {
		t.Error("a granted read was logged")
	}

	// The reading is reused: the agent cannot make the helper question
	// the disks over and over.
	for i := 0; i < 5; i++ {
		ask(f.operator)
	}
	if len(smart.calls) != 2 {
		t.Errorf("6 requests asked the disks %d times", len(smart.calls))
	}

	// Nothing in a request can name a disk or add to what is asked.
	f.h.disks = nil
	smart.calls = nil
	var req Request
	json.Unmarshal([]byte(`{"op":"disks","disk":"sdq","device":"/dev/sdq","log_id":"sdq","action_id":"sdq","args":["--all"],"limit":99,"depth":99}`), &req)
	if resp := f.h.Handle(context.Background(), req); !resp.OK || len(resp.Disks) != 3 || strings.Join(smart.calls, ",") != "sda,sdb" {
		t.Errorf("with extra fields: %+v, asked %v", resp, smart.calls)
	}
}

func TestListDisksWithoutSmartctl(t *testing.T) {
	f := newFixture(t)
	f.writeConfig("[hardware]\nenabled = true\n")
	f.h.opts.DisksRoot = diskTree(t)
	ask := func() Response {
		return f.h.Handle(context.Background(), Request{Op: OpDisks, Who: f.viewer.who})
	}
	// No means of asking at all: the disks are listed, and the answer
	// says their health is not known.
	resp := ask()
	if !resp.OK || resp.HealthKnown || len(resp.Disks) != 3 || resp.Disks[0].Health != "unknown" {
		t.Errorf("with no smart reader: %+v", resp)
	}
	// smartctl not installed.
	f.h.disks = nil
	smart := &fakeSmart{absent: true}
	f.h.opts.Smart = smart
	if resp := ask(); !resp.OK || resp.HealthKnown || len(smart.calls) != 0 {
		t.Errorf("with smartctl absent: %+v, asked %v", resp, smart.calls)
	}
	// The kernel's list unreadable: no answer, and no invented one.
	f.h.disks = nil
	f.h.opts.DisksRoot = t.TempDir()
	if resp := ask(); resp.OK || resp.Code != CodeInternal || len(resp.Disks) != 0 {
		t.Errorf("with no list: %+v", resp)
	}
}

func TestListDisksAsleepAndSilent(t *testing.T) {
	f := newFixture(t)
	f.writeConfig("[hardware]\nenabled = true\n")
	smart := &fakeSmart{reports: map[string]string{"sda": reportPassed, "sdb": reportPassed}, errs: map[string]error{}}
	f.h.opts.Smart = smart
	f.h.opts.DisksRoot = diskTree(t)
	ask := func() Response {
		f.h.disksAt = time.Time{} // as if the last reading had gone stale
		return f.h.Handle(context.Background(), Request{Op: OpDisks, Who: f.viewer.who})
	}
	if resp := ask(); resp.Disks[0].Health != "passed" || resp.Disks[1].Health != "passed" {
		t.Fatalf("to begin with: %+v", resp.Disks)
	}

	// sda spins down. It is not woken, it is marked asleep, and what it
	// last said stands. sdb stops answering: its old verdict does not.
	smart.reports["sda"] = reportAsleep
	smart.errs["sdb"] = errors.New("smartctl: exit status 2")
	resp := ask()
	sda, sdb := resp.Disks[0], resp.Disks[1]
	if !sda.Asleep || sda.Health != "passed" || sda.PowerOnHours == nil || *sda.PowerOnHours != 1000 {
		t.Errorf("a sleeping disk = %+v", sda)
	}
	if sdb.Health != "unknown" || sdb.Asleep || sdb.PowerOnHours != nil {
		t.Errorf("a silent disk = %+v", sdb)
	}

	// It wakes, and the mark goes.
	smart.reports["sda"] = reportFailing
	if resp := ask(); resp.Disks[0].Asleep || resp.Disks[0].Health != "failing" {
		t.Errorf("after waking: %+v", resp.Disks[0])
	}

	// A failing disk that stops answering has not got better: its
	// verdict stands, where a healthy one's would not.
	smart.reports["sda"] = "Segmentation fault"
	if resp := ask(); resp.Disks[0].Health != "failing" {
		t.Errorf("a failing disk after a broken report: %+v", resp.Disks[0])
	}
	smart.errs["sda"] = errors.New("smartctl: no report")
	if resp := ask(); resp.Disks[0].Health != "failing" {
		t.Errorf("a failing disk gone silent: %+v", resp.Disks[0])
	}
	delete(smart.errs, "sda")
	// The review's case: smartctl answers, in JSON, with no verdict in
	// it, as it does when the disk can no longer be opened. That is
	// silence too, and a failing disk stays failing through it.
	for _, report := range []string{`{}`, `{"smartctl":{"exit_status":2}}`, `{"smart_status":{"passed":null}}`} {
		smart.reports["sda"] = report
		if resp := ask(); resp.Disks[0].Health != "failing" {
			t.Errorf("a failing disk after a report with no verdict (%s): %+v", report, resp.Disks[0])
		}
	}
	// And a healthy one does not stay healthy through it.
	smart.reports["sdb"] = reportPassed
	delete(smart.errs, "sdb")
	ask()
	smart.reports["sdb"] = `{}`
	if resp := ask(); resp.Disks[1].Health != "unknown" {
		t.Errorf("a healthy disk after a report with no verdict: %+v", resp.Disks[1])
	}

	// A report that is not a report leaves a healthy disk unknown.
	smart.reports["sda"] = reportPassed
	ask()
	smart.reports["sda"] = "Segmentation fault"
	if resp := ask(); resp.Disks[0].Health != "unknown" {
		t.Errorf("after a broken report: %+v", resp.Disks[0])
	}

	// A disk asleep the first time it is seen has no verdict to keep.
	f.h.disks = nil
	smart.reports["sda"] = reportAsleep
	if resp := ask(); !resp.Disks[0].Asleep || resp.Disks[0].Health != "unknown" {
		t.Errorf("asleep from the start: %+v", resp.Disks[0])
	}
}

func TestListDisksFailClosed(t *testing.T) {
	f := newFixture(t)
	smart := &fakeSmart{reports: map[string]string{"sda": reportPassed}}
	f.h.opts.Smart = smart
	f.h.opts.DisksRoot = diskTree(t)
	f.writeConfig("[hardware\nenabled = ")
	resp := f.h.Handle(context.Background(), Request{Op: OpDisks, Who: f.viewer.who})
	if resp.OK || resp.Code != CodeInternal || len(resp.Disks) != 0 || len(smart.calls) != 0 {
		t.Errorf("with a broken config: %+v", resp)
	}
	if e := f.lastAudit(); e.Event != "disks" || e.Outcome != "refused" || e.Reason != "config unreadable" {
		t.Errorf("audit entry = %+v", e)
	}
}

func TestSmartArgs(t *testing.T) {
	args, err := smartArgs("/usr/sbin/smartctl", "nvme0n1")
	if err != nil {
		t.Fatal(err)
	}
	sep := -1
	for i, a := range args {
		if a == "--" {
			sep = i
			break
		}
	}
	if sep < 0 {
		t.Fatalf("no -- separator: %q", args)
	}
	// Everything before the separator is an option of systemd-run, each
	// in one piece.
	for _, opt := range args[:sep] {
		if !strings.HasPrefix(opt, "--") {
			t.Errorf("a bare value before the separator: %q", opt)
		}
	}
	// After it: the program, fixed options, and the disk last.
	want := []string{"/usr/sbin/smartctl", "--json=c", "--nocheck=standby", "--info", "--health", "--attributes", "/dev/nvme0n1"}
	if got := args[sep+1:]; strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("command = %q", got)
	}
	joined := strings.Join(args[:sep], " ")
	for _, opt := range []string{"--pipe", "--wait", "--collect", "--no-ask-password", "--unit=tailcoat-smart-nvme0n1.service",
		"--property=RuntimeMaxSec=15", "--property=PrivateNetwork=yes", "--property=ProtectSystem=strict", "--property=NoNewPrivileges=yes"} {
		if !strings.Contains(joined, opt) {
			t.Errorf("missing %s in %q", opt, joined)
		}
	}
	// Nothing that changes a disk is ever asked of it.
	for _, a := range args {
		for _, bad := range []string{"--test", "-t", "--set", "-s", "--smart", "--offlineauto", "--saveauto", "-X", "--abort", "--all", "-x"} {
			if a == bad || strings.HasPrefix(a, bad+"=") {
				t.Errorf("argument %q could change the disk or widen what is read", a)
			}
		}
	}
	for _, bad := range []string{"", "vda", "sda1", "sda -x", "-sda", "../sda", "sda;reboot", "sda\n", "loop0", "nvme0", "mmcblk0", "/dev/sda"} {
		if _, err := smartArgs("/usr/sbin/smartctl", bad); err == nil {
			t.Errorf("disk %q accepted", bad)
		}
	}
	if _, err := smartArgs("smartctl", "sda"); err == nil {
		t.Error("a program found by searching PATH was accepted")
	}
}

// fakeSystemdRun writes a stand-in for systemd-run: a script that does what
// the real one does as far as the helper can see, which is run the command
// after "--" and pass its output and exit status back.
func fakeSystemdRun(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "systemd-run")
	script := "#!/bin/sh\nwhile [ \"$1\" != \"--\" ]; do shift; done\nshift\nexec \"$@\"\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadSmart(t *testing.T) {
	dir := t.TempDir()
	smartctl := filepath.Join(dir, "smartctl")
	write := func(script string) {
		if err := os.WriteFile(smartctl, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	checked := ""
	s := &Systemctl{runPath: fakeSystemdRun(t, dir), smartPath: smartctl, checkRoot: func(p string) error { checked = p; return nil }}
	if !s.CanReadSmart() {
		t.Fatal("cannot read smart")
	}

	// The report comes back whole, and the arguments are the fixed ones
	// with the disk last.
	write(`printf '{"args":"%s"}' "$*"`)
	out, err := s.ReadSmart(context.Background(), "sda")
	if err != nil || string(out) != `{"args":"--json=c --nocheck=standby --info --health --attributes /dev/sda"}` {
		t.Errorf("report = %s, %v", out, err)
	}
	if checked != smartctl {
		t.Errorf("the program was not checked before it ran: %q", checked)
	}

	// A failing disk makes smartctl exit non-zero. The report still counts.
	write(`printf '{"smart_status":{"passed":false}}'; exit 8`)
	if out, err := s.ReadSmart(context.Background(), "sda"); err != nil || !strings.Contains(string(out), "passed") {
		t.Errorf("non-zero exit with a report: %s, %v", out, err)
	}
	// No report at all is an error, whatever the exit status.
	for _, script := range []string{"exit 0", "exit 1", "echo oops >&2; exit 2"} {
		write(script)
		if out, err := s.ReadSmart(context.Background(), "sda"); err == nil || out != nil {
			t.Errorf("%q: %s, %v", script, out, err)
		}
	}
	// A report without end is cut off, not held in memory.
	write(`head -c 3000000 /dev/zero | tr '\0' 'x'`)
	if out, err := s.ReadSmart(context.Background(), "sda"); err != nil || len(out) != maxSmartReport {
		t.Errorf("endless report: %d bytes, %v", len(out), err)
	}
	// One that never finishes is ended.
	write(`printf '{'; sleep 30`)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	start := time.Now()
	s.ReadSmart(ctx, "sda")
	cancel()
	if time.Since(start) > 5*time.Second {
		t.Errorf("a stuck reading took %v", time.Since(start))
	}

	// A name that is not a disk's never reaches a command line.
	write(`echo ran > ` + filepath.Join(dir, "ran"))
	for _, bad := range []string{"vda", "sda1", "sda;id", "../sda", "-x"} {
		if _, err := s.ReadSmart(context.Background(), bad); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
		t.Error("smartctl ran for a name that is not a disk's")
	}

	// A program someone other than root could change is not run.
	s.checkRoot = func(string) error { return errors.New("writable by others") }
	if _, err := s.ReadSmart(context.Background(), "sda"); err == nil {
		t.Error("ran a program that failed the ownership check")
	}
	if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
		t.Error("smartctl ran after failing the ownership check")
	}

	// Without smartctl or systemd-run there is nothing to ask with.
	for _, s := range []*Systemctl{{runPath: "", smartPath: smartctl}, {runPath: fakeSystemdRun(t, dir), smartPath: ""}} {
		if s.CanReadSmart() {
			t.Error("can read smart with a tool missing")
		}
		if _, err := s.ReadSmart(context.Background(), "sda"); err == nil {
			t.Error("read with a tool missing")
		}
	}
}

// A disk that was passed over for lack of time keeps its answer for a while,
// not for ever.
func TestSkippedDiskDoesNotStayHealthyForEver(t *testing.T) {
	f := newFixture(t)
	f.writeConfig("[hardware]\nenabled = true\n")
	smart := &fakeSmart{reports: map[string]string{"sda": reportPassed, "sdb": reportFailing}, errs: map[string]error{}}
	f.h.opts.Smart = smart
	f.h.opts.DisksRoot = diskTree(t)
	if resp := f.h.Handle(context.Background(), Request{Op: OpDisks, Who: f.viewer.who}); resp.Disks[0].Health != "passed" || resp.Disks[1].Health != "failing" {
		t.Fatalf("to begin with: %+v", resp.Disks)
	}
	// A reading whose time is already up asks nothing.
	skipAll := func() []hardware.Disk {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		list, _ := hardware.ListDisks(f.h.opts.DisksRoot)
		f.h.disksMu.Lock()
		defer f.h.disksMu.Unlock()
		f.h.disks = f.h.readHealth(ctx, list)
		return f.h.disks
	}
	if got := skipAll(); got[0].Health != "passed" || got[1].Health != "failing" {
		t.Errorf("skipped a moment after being asked: %+v", got)
	}
	// As if both were last asked long ago.
	for name := range f.h.diskAsked {
		f.h.diskAsked[name] = time.Now().Add(-2 * maxUnaskedFor)
	}
	if got := skipAll(); got[0].Health != "unknown" || got[1].Health != "failing" {
		t.Errorf("skipped long after being asked: %+v", got)
	}
}
