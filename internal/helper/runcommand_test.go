package helper

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A command that fails says so in plain words. systemd-run, run with
// --quiet and --wait, prints nothing then and exits with the command's own
// status, which used to come out as "systemd-run: exit status 1: ".
func TestRunCommandFailureReasons(t *testing.T) {
	dir := t.TempDir()
	s := &Systemctl{runPath: fakeSystemdRun(t, dir)}
	runArgv := func(argv ...string) error {
		return s.RunCommand(context.Background(), CommandSpec{
			Unit: "tailcoat-cmd-test.service", Description: "test", User: "nobody", TimeoutSeconds: 5, Argv: argv,
		})
	}
	run := func(script string) error { return runArgv("/bin/sh", "-c", script) }
	// An argument may not hold $, so a command that signals itself is a
	// script of its own.
	killsItself := filepath.Join(dir, "kills-itself")
	if err := os.WriteFile(killsItself, []byte("#!/bin/sh\nkill -TERM $$\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := run("exit 0"); err != nil {
		t.Errorf("success: %v", err)
	}
	if err := run("exit 3"); err == nil || err.Error() != "the command exited with status 3" {
		t.Errorf("silent failure: %v", err)
	}
	if err := runArgv(killsItself); err == nil || !strings.HasPrefix(err.Error(), "the command was ended by a signal") {
		t.Errorf("signal: %v", err)
	}
	// When systemd-run has something to say, for example that the unit
	// could not be started, its words are kept.
	err := run("echo 'Failed to start transient service unit: Unit tailcoat-cmd-test.service already exists.' >&2; exit 1")
	if err == nil || !strings.Contains(err.Error(), "systemd-run: exit status 1: Failed to start transient service unit") {
		t.Errorf("systemd-run's own message: %v", err)
	}
}
