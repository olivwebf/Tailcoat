package main

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"time"

	"github.com/olivwebf/tailcoat/internal/jobs"
)

// exitStatus is an error that carries the exit status the tool should end
// with, so that a wrapped job's own status is passed on unchanged.
type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if extra := len(t.buf) - t.max; extra > 0 {
		t.buf = append(t.buf[:0], t.buf[extra:]...)
	}
	return len(p), nil
}

// jobRun runs a command and tells the agent how it went:
//
//	tailcoat job run backup -- /usr/local/bin/backup.sh --full
//
// It is meant for a crontab line or a systemd unit. The command runs
// exactly as it would have without the wrapper: same arguments, same input
// and output, same exit status. If the agent cannot be told, a line on
// standard error says so and the job's own result still stands.
func jobRun(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := newFlagSet("job run")
	socket := fs.String("socket", jobs.DefaultSocket, "")
	if err := parse(fs, args); err != nil || fs.NArg() < 2 {
		return errUsage
	}
	id, command := fs.Arg(0), fs.Args()[1:]
	// "--" between the ID and the command is optional but expected.
	if command[0] == "--" {
		command = command[1:]
	}
	if len(command) == 0 {
		return errUsage
	}

	keep := &tailBuffer{max: jobs.MaxOutput}
	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stdin = stdin
	cmd.Stdout = io.MultiWriter(stdout, keep)
	cmd.Stderr = io.MultiWriter(stderr, keep)

	started := time.Now()
	runErr := cmd.Run()
	rep := jobs.Report{ID: id, DurationMS: time.Since(started).Milliseconds()}
	status := 0
	var exit *exec.ExitError
	switch {
	case runErr == nil:
	case errors.As(runErr, &exit) && exit.ExitCode() >= 0:
		status = exit.ExitCode()
		rep.ExitCode = status
	default:
		// Killed by a signal, or never started.
		rep.ExitCode = -1
		status = 1
		if !errors.As(runErr, &exit) {
			fmt.Fprintf(stderr, "tailcoat: cannot run %s: %v\n", command[0], runErr)
			status = 127
		}
	}
	keep.mu.Lock()
	rep.Output = string(keep.buf)
	keep.mu.Unlock()

	if err := jobs.Send(*socket, rep); err != nil {
		fmt.Fprintf(stderr, "tailcoat: the job's result was not recorded: %v\n", err)
	}
	if status != 0 {
		return exitStatus(status)
	}
	return nil
}
