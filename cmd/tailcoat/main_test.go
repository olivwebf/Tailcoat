package main

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/version"
)

func runCLI(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := run(args, &out)
	return out.String(), err
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{nil, {"nope"}, {"pair"}, {"devices", "list"}, {"terminal", "setup"}, {"job"}, {"notify"}, {"check", "extra"}, {"version", "extra"}} {
		if _, err := runCLI(t, args...); !errors.Is(err, errUsage) {
			t.Errorf("%v: err = %v, want a usage error", args, err)
		}
	}
}

func TestVersion(t *testing.T) {
	for _, arg := range []string{"version", "-version", "--version"} {
		out, err := runCLI(t, arg)
		if err != nil || out != "tailcoat "+version.Agent+"\n" {
			t.Errorf("%s: %q, %v", arg, out, err)
		}
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}
