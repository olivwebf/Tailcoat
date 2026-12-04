package helper

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// failedRecord builds one record of a failed login, in the layout the
// system's login programs write: 384 bytes, with the kind at 0, the
// terminal at 8, the user name at 44, the host at 76 and the time at 340.
func failedRecord(user, host string, at time.Time) string {
	b := make([]byte, 384)
	binary.LittleEndian.PutUint16(b[0:], 6)
	copy(b[8:40], "ssh:notty")
	copy(b[44:76], user)
	copy(b[76:332], host)
	binary.LittleEndian.PutUint32(b[340:], uint32(at.Unix()))
	return string(b)
}

func TestFailedLogins(t *testing.T) {
	f := newFixture(t)
	now := f.h.opts.Now()
	f.h.opts.LoginsRoot = writeTree(t, map[string]string{
		"var/log/btmp": failedRecord("root", "198.51.100.9", now.Add(-2*time.Hour)) +
			failedRecord("Tr0ub4dor&3-TYPED-PASSWORD", "203.0.113.7", now.Add(-time.Hour)) +
			failedRecord("alice", "203.0.113.7", now.Add(-time.Minute)),
		// Somewhere a request must not be able to send the helper.
		"etc/shadow": failedRecord("SHADOW_CONTENT", "SHADOW_HOST", now),
	})
	f.h.opts.UserExists = func(name string) bool { return name == "root" || name == "alice" }
	ask := func(p phone) Response {
		return f.h.Handle(context.Background(), Request{Op: OpFailedLogins, Who: p.who})
	}

	// Off unless the config says otherwise, whoever asks. Nothing is
	// read, and the refusal is recorded.
	resp := ask(f.operator)
	if resp.OK || resp.Code != CodeNotFound || resp.FailedLogins != nil {
		t.Fatalf("with the overview off: %+v", resp)
	}
	if e := f.lastAudit(); e.Event != "failed_logins" || e.Outcome != "refused" || e.Reason != "security not enabled in config" {
		t.Errorf("audit entry = %+v", e)
	}
	if len(f.runner.calls) != 0 {
		t.Errorf("something was run: %+v", f.runner.calls)
	}

	f.writeConfig("[security]\nenabled = true\n")
	before := len(f.auditEntries())
	resp = ask(f.viewer)
	if !resp.OK || resp.FailedLogins == nil || resp.FailedLogins.Last24h != 3 || len(resp.FailedLogins.Recent) != 3 {
		t.Fatalf("summary = %+v", resp)
	}
	got := resp.FailedLogins
	if got.Recent[0].User != "alice" || !got.Recent[0].KnownUser || got.Recent[1].User != "" || got.Recent[1].KnownUser || got.Recent[2].User != "root" {
		t.Errorf("recent = %+v", got.Recent)
	}
	if len(got.TopHosts) != 2 || got.TopHosts[0].Host != "203.0.113.7" || got.TopHosts[0].Count != 2 {
		t.Errorf("top hosts = %+v", got.TopHosts)
	}
	// What was typed where a user name belongs is never passed on unless
	// it is an account: it is sometimes a password.
	data, _ := json.Marshal(resp)
	if strings.Contains(string(data), "Tr0ub4dor") || strings.Contains(string(data), "PASSWORD") {
		t.Errorf("the reply carries what was typed: %s", data)
	}
	if len(f.auditEntries()) != before {
		t.Error("a granted read was logged")
	}
	if len(f.runner.calls) != 0 {
		t.Errorf("something was run: %+v", f.runner.calls)
	}

	// The reading is reused: the agent cannot make the helper read the
	// record again and again.
	if err := os.WriteFile(filepath.Join(f.h.opts.LoginsRoot, "var/log/btmp"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if again := ask(f.operator); !again.OK || again.FailedLogins.Last24h != 3 {
		t.Errorf("second reading = %+v", again)
	}

	// Nothing in a request can point the helper at another file or
	// stretch what it reads.
	var req Request
	json.Unmarshal([]byte(`{"op":"failed_logins","path":"/etc/shadow","root":"/etc","file":"../../etc/shadow","log_id":"../../etc/shadow","limit":1000000,"depth":1000000,"before_ns":1,"after_ns":1,"action_id":"shadow"}`), &req)
	resp = f.h.Handle(context.Background(), req)
	data, _ = json.Marshal(resp)
	if !resp.OK || strings.Contains(string(data), "SHADOW") || len(resp.FailedLogins.Recent) != 3 {
		t.Errorf("with extra fields: %s", data)
	}
}

// The files the helper depends on being unreadable is a refusal, recorded,
// with nothing read.
func TestFailedLoginsFailClosed(t *testing.T) {
	f := newFixture(t)
	now := f.h.opts.Now()
	f.h.opts.LoginsRoot = writeTree(t, map[string]string{"var/log/btmp": failedRecord("root", "h", now)})
	f.h.opts.UserExists = func(string) bool { return true }
	f.writeConfig("[security]\nenabled = true\n")
	ask := func() Response {
		return f.h.Handle(context.Background(), Request{Op: OpFailedLogins, Who: f.viewer.who})
	}
	if resp := ask(); !resp.OK {
		t.Fatalf("to begin with: %+v", resp)
	}
	// Forget the reading, so that what follows is not answered from it.
	f.h.failed = nil

	f.writeConfig("[security\nenabled = ")
	resp := ask()
	if resp.OK || resp.Code != CodeInternal || resp.FailedLogins != nil {
		t.Errorf("with a broken config: %+v", resp)
	}
	if e := f.lastAudit(); e.Event != "failed_logins" || e.Outcome != "refused" || e.Reason != "config unreadable" {
		t.Errorf("audit entry = %+v", e)
	}
	if len(f.runner.calls) != 0 {
		t.Errorf("something was run: %+v", f.runner.calls)
	}

	// A system that keeps no such record: no answer, and no invented one.
	f.writeConfig("[security]\nenabled = true\n")
	f.h.opts.LoginsRoot = t.TempDir()
	if resp := ask(); resp.OK || resp.Code != CodeInternal || resp.FailedLogins != nil {
		t.Errorf("with no record: %+v", resp)
	}
}

func TestUserExists(t *testing.T) {
	if !userExists("root") {
		t.Error("root is not an account")
	}
	for _, name := range []string{"", "no-such-user-tailcoat-test", "root\n", "../etc/passwd", "ROOT", strings.Repeat("a", 200), "hunter2 password", "root:x:0"} {
		if userExists(name) {
			t.Errorf("%q passed for an account", name)
		}
	}
}
