package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/jobs"
)

func TestJobRun(t *testing.T) {
	dir := t.TempDir()
	socket := filepath.Join(dir, "jobs.sock")
	// The test's own user must be allowed to report, whoever that is.
	users := []string{}
	if name := os.Getenv("USER"); name != "" && os.Getuid() != 0 {
		users = append(users, name)
	}
	if os.Getuid() != 0 && len(users) == 0 {
		t.Skip("cannot tell which user the test runs as")
	}
	store := jobs.Open([]config.Job{{ID: "backup", Label: "Backup", Users: users, KeepOutput: true}}, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- store.Serve(ctx, socket) }()
	t.Cleanup(func() { cancel(); <-done })
	waitUntil(t, "the job socket to appear", func() bool { _, err := os.Stat(socket); return err == nil })

	script := filepath.Join(dir, "job.sh")
	os.WriteFile(script, []byte("#!/bin/sh\necho \"to stdout: $1\"\necho 'to stderr' >&2\ncat\nexit \"$2\"\n"), 0o755)

	var out, errOut bytes.Buffer
	err := jobRun([]string{"-socket", socket, "backup", "--", script, "an argument; with $(shell) text", "0"}, strings.NewReader("from stdin\n"), &out, &errOut)
	if err != nil {
		t.Fatalf("a successful job: %v (stderr %q)", err, errOut.String())
	}
	// The command ran as it would have without the wrapper.
	if out.String() != "to stdout: an argument; with $(shell) text\nfrom stdin\n" || errOut.String() != "to stderr\n" {
		t.Errorf("stdout %q, stderr %q", out.String(), errOut.String())
	}
	st := store.Current()[0]
	if st.LastRun == nil || st.LastRun.ExitCode != 0 || !strings.Contains(st.LastRun.Output, "to stdout") || !strings.Contains(st.LastRun.Output, "to stderr") || st.LastSuccessAt == nil {
		t.Fatalf("recorded: %+v", st.LastRun)
	}

	// A failing job fails with its own exit status, and that is recorded.
	err = jobRun([]string{"-socket", socket, "backup", "--", script, "x", "7"}, strings.NewReader(""), io.Discard, io.Discard)
	var status exitStatus
	if !errors.As(err, &status) || int(status) != 7 {
		t.Errorf("a failing job: %v", err)
	}
	if st := store.Current()[0]; st.LastRun.ExitCode != 7 || st.ConsecutiveFailures != 1 {
		t.Errorf("recorded: %+v", st.LastRun)
	}

	// The agent being unreachable does not change the job's result.
	errOut.Reset()
	err = jobRun([]string{"-socket", filepath.Join(dir, "absent.sock"), "backup", "--", script, "x", "0"}, strings.NewReader(""), io.Discard, &errOut)
	if err != nil || !strings.Contains(errOut.String(), "was not recorded") {
		t.Errorf("with no agent: err %v, stderr %q", err, errOut.String())
	}
	// Nor does the agent refusing the report.
	errOut.Reset()
	err = jobRun([]string{"-socket", socket, "not-in-the-config", "--", script, "x", "0"}, strings.NewReader(""), io.Discard, &errOut)
	if err != nil || !strings.Contains(errOut.String(), "[[jobs]]") {
		t.Errorf("unknown job: err %v, stderr %q", err, errOut.String())
	}
	// A command that cannot be started.
	errOut.Reset()
	err = jobRun([]string{"-socket", socket, "backup", "--", filepath.Join(dir, "no-such-program")}, strings.NewReader(""), io.Discard, &errOut)
	if !errors.As(err, &status) || int(status) != 127 || !strings.Contains(errOut.String(), "cannot run") {
		t.Errorf("a missing program: %v, stderr %q", err, errOut.String())
	}
	if st := store.Current()[0]; st.LastRun.ExitCode != -1 {
		t.Errorf("a missing program was recorded as %+v", st.LastRun)
	}
	// A long-running job's duration is measured.
	os.WriteFile(script, []byte("#!/bin/sh\nsleep 0.3\n"), 0o755)
	jobRun([]string{"-socket", socket, "backup", "--", script}, strings.NewReader(""), io.Discard, io.Discard)
	if d := store.Current()[0].LastRun.DurationMS; d < 250 || d > 5000 {
		t.Errorf("duration = %d ms", d)
	}

	for _, bad := range [][]string{{}, {"backup"}, {"backup", "--"}, {"-socket", socket}} {
		if err := jobRun(bad, strings.NewReader(""), io.Discard, io.Discard); err != errUsage {
			t.Errorf("%q: %v", bad, err)
		}
	}
	_ = time.Now
}
