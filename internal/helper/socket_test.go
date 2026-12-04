package helper

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/actions"
)

func serveFixture(t *testing.T, f *fixture, allowedUID uint32) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "run", "helper.sock")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.h.Serve(ctx, path, allowedUID) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("Serve did not stop")
		}
	})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return path
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("the socket never appeared")
	return ""
}

func TestOverTheSocket(t *testing.T) {
	f := newFixture(t)
	path := serveFixture(t, f, uint32(os.Geteuid()))
	client := &Client{Path: path, Timeout: 5 * time.Second}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o660 {
		t.Errorf("socket mode = %04o, want 0660", info.Mode().Perm())
	}

	resp, err := client.Do(Request{Op: OpRun, Who: f.operator.who, ActionID: "restart-web"})
	if err != nil || !resp.OK || resp.Status != actions.StatusSucceeded {
		t.Fatalf("run: %+v, %v", resp, err)
	}
	if got := f.runner.ran(); len(got) != 1 || got[0] != "restart web.service" {
		t.Errorf("ran %v", got)
	}
}

func TestSocketRejectsMalformedAndOversizeMessages(t *testing.T) {
	f := newFixture(t)
	path := serveFixture(t, f, uint32(os.Geteuid()))

	send := func(payload string) string {
		conn, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		conn.Write([]byte(payload))
		buf := make([]byte, 4096)
		n, _ := conn.Read(buf)
		return string(buf[:n])
	}
	if got := send("this is not json\n"); !strings.Contains(got, CodeBadRequest) {
		t.Errorf("malformed request: %q", got)
	}
	if got := send(`{"op":"run"}` + "\n"); !strings.Contains(got, CodeNotFound) {
		t.Errorf("run naming no action: %q", got)
	}
	// A line longer than the limit gets no reply and runs nothing.
	if got := send(strings.Repeat("x", maxMessage+100) + "\n"); got != "" {
		t.Errorf("oversize request got a reply: %.60q", got)
	}
	if len(f.runner.ran()) != 0 {
		t.Error("something ran")
	}
}

// Only the agent's user and root may use the socket. The helper learns who
// is connecting from the kernel.
func TestSocketChecksThePeerUser(t *testing.T) {
	f := newFixture(t)
	me := uint32(os.Geteuid())
	if me == 0 {
		// Root is always allowed, so there is nothing to refuse from here.
		// The live test covers a third user being turned away.
		t.Skip("running as root: every connection from this process is allowed")
	}
	path := serveFixture(t, f, me+1) // allow some other user, not this one
	client := &Client{Path: path, Timeout: 3 * time.Second}
	if resp, err := client.Do(Request{Op: OpRun, Who: f.operator.who, ActionID: "restart-web"}); err == nil {
		t.Errorf("a connection from a user who is not the agent was served: %+v", resp)
	}
}

func TestClientReportsAnAbsentHelper(t *testing.T) {
	client := &Client{Path: filepath.Join(t.TempDir(), "absent.sock"), Timeout: time.Second}
	if _, err := client.Do(Request{Op: OpStatus}); err != ErrUnreachable {
		t.Errorf("err = %v, want ErrUnreachable", err)
	}
}

func TestServeRefusesToReplaceAFile(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(t.TempDir(), "not-a-socket")
	if err := os.WriteFile(path, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.h.Serve(context.Background(), path, 0); err == nil {
		t.Error("Serve replaced a regular file with its socket")
	}
	if data, _ := os.ReadFile(path); string(data) != "keep me" {
		t.Error("the file was changed")
	}
}
