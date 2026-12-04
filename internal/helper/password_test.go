package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/password"
)

const testPassword = "correct horse"

func (f *fixture) setPassword(text string) {
	f.t.Helper()
	hash, err := password.Hash(text)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := password.Write(filepath.Join(f.dir, "password"), hash); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) runWith(p phone, actionID, pass string) Response {
	return f.h.Handle(context.Background(), Request{Op: OpRun, Who: p.who, ActionID: actionID, Password: pass})
}

func (f *fixture) passwordSet() bool {
	f.t.Helper()
	resp := f.h.Handle(context.Background(), Request{Op: OpStatus, Who: f.operator.who})
	if !resp.OK {
		f.t.Fatalf("status: %+v", resp)
	}
	return resp.PasswordSet
}

func TestCommandNeedsThePasswordOnceOneIsSet(t *testing.T) {
	f := newFixture(t)

	// With no password set, a command runs as it always did.
	if f.passwordSet() {
		t.Error("a password is reported though none is set")
	}
	if resp := f.runAction(f.operator, "redeploy"); !resp.OK {
		t.Fatalf("with no password set: %+v", resp)
	}
	f.now = f.now.Add(time.Minute)

	f.setPassword(testPassword)
	if !f.passwordSet() {
		t.Error("the password is not reported")
	}
	before := len(f.runner.commands())
	resp := f.runAction(f.operator, "redeploy")
	if resp.OK || resp.Code != CodePasswordRequired {
		t.Fatalf("with no password given: %+v", resp)
	}
	if last := f.lastAudit(); last.Event != "run" || last.Outcome != "refused" || last.Reason != "no password given" || last.ActionID != "redeploy" {
		t.Errorf("audit = %+v", last)
	}
	resp = f.runWith(f.operator, "redeploy", "not the password")
	if resp.OK || resp.Code != CodePasswordWrong {
		t.Fatalf("with the wrong password: %+v", resp)
	}
	if last := f.lastAudit(); last.Outcome != "refused" || last.Reason != "wrong password" {
		t.Errorf("audit = %+v", last)
	}
	if got := len(f.runner.commands()); got != before {
		t.Fatalf("the command ran %d times without the password", got-before)
	}

	if resp := f.runWith(f.operator, "redeploy", testPassword); !resp.OK {
		t.Fatalf("with the password: %+v", resp)
	}
	if got := len(f.runner.commands()); got != before+1 {
		t.Errorf("the command ran %d times", got-before)
	}
	// Neither password is anywhere in the record.
	if log := f.audit.String(); strings.Contains(log, testPassword) || strings.Contains(log, "not the password") {
		t.Error("a password is in the audit log")
	}

	// What is not a command runs without it, as before.
	if resp := f.runAction(f.operator, "restart-web"); !resp.OK {
		t.Errorf("a restart, with a password set and none given: %+v", resp)
	}

	// Taking the password away again opens commands at once.
	f.now = f.now.Add(time.Minute)
	password.Clear(filepath.Join(f.dir, "password"))
	if resp := f.runAction(f.operator, "redeploy"); !resp.OK || f.passwordSet() {
		t.Errorf("after clearing the password: %+v", resp)
	}
}

func TestWrongPasswordsAreLimited(t *testing.T) {
	f := newFixture(t)
	f.setPassword(testPassword)
	for i := 0; i < maxWrongPasswords; i++ {
		if resp := f.runWith(f.operator, "redeploy", "guess number one"); resp.Code != CodePasswordWrong {
			t.Fatalf("guess %d: %+v", i, resp)
		}
		f.now = f.now.Add(time.Second)
	}
	// Now even the right one is refused, from anyone.
	resp := f.runWith(f.viewer, "redeploy", testPassword)
	if resp.OK || resp.Code != CodeRateLimited {
		t.Fatalf("after too many guesses: %+v", resp)
	}
	if last := f.lastAudit(); last.Reason != "wrong password limit" {
		t.Errorf("audit = %+v", last)
	}
	if len(f.runner.commands()) != 0 {
		t.Fatal("the command ran")
	}
	// A request with no password is not a guess, and says what it needs.
	if resp := f.runAction(f.operator, "redeploy"); resp.Code != CodePasswordRequired {
		t.Errorf("no password, while locked: %+v", resp)
	}
	// Once the window has moved on, the right one works again.
	f.now = f.now.Add(wrongPasswordWindow)
	if resp := f.runWith(f.operator, "redeploy", testPassword); !resp.OK {
		t.Errorf("after the wait: %+v", resp)
	}
}

func TestAnUnusablePasswordFileClosesCommands(t *testing.T) {
	f := newFixture(t)
	if err := os.WriteFile(filepath.Join(f.dir, "password"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !f.passwordSet() {
		t.Error("an unusable password file is reported as no password")
	}
	resp := f.runWith(f.operator, "redeploy", testPassword)
	if resp.OK || resp.Code != CodeInternal || len(f.runner.commands()) != 0 {
		t.Fatalf("with an empty password file: %+v", resp)
	}
	// A file holding something that is no hash matches nothing.
	os.WriteFile(filepath.Join(f.dir, "password"), []byte(testPassword+"\n"), 0o600)
	if resp := f.runWith(f.operator, "redeploy", testPassword); resp.OK || resp.Code != CodePasswordWrong {
		t.Errorf("with a file that holds no hash: %+v", resp)
	}
}

func (r *fakeRunner) commands() []CommandSpec {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]CommandSpec{}, r.specs...)
}
