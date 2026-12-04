package main

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/olivwebf/tailcoat/internal/password"
)

func TestPasswordCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "password")
	do := func(in string, args ...string) (string, error) {
		var out bytes.Buffer
		err := passwordCmd(append(args, "-file", path), strings.NewReader(in), &out)
		return out.String(), err
	}

	if out, err := do("", "status"); err != nil || !strings.Contains(out, "No password is set") {
		t.Errorf("status with none: %q %v", out, err)
	}
	if out, err := do("", "clear"); err != nil || !strings.Contains(out, "nothing to clear") {
		t.Errorf("clear with none: %q %v", out, err)
	}
	if _, err := do("short\n", "set"); err == nil {
		t.Error("a short password was accepted")
	}
	if _, err := password.Read(path, true); !errors.Is(err, password.ErrNotSet) {
		t.Errorf("a refused password left a file: %v", err)
	}

	out, err := do("correct horse\nsecond line is ignored\n", "set")
	if err != nil || strings.Contains(out, "correct horse") {
		t.Fatalf("set: %q %v", out, err)
	}
	hash, err := password.Read(path, true)
	if err != nil || !password.Matches(hash, "correct horse") {
		t.Fatalf("what was kept does not match: %v", err)
	}
	if out, err := do("", "status"); err != nil || !strings.Contains(out, "A password is set") {
		t.Errorf("status: %q %v", out, err)
	}
	// With no line ending, as from printf.
	if _, err := do("another one", "set"); err != nil {
		t.Fatal(err)
	}
	if hash, _ := password.Read(path, true); !password.Matches(hash, "another one") {
		t.Error("the password was not replaced")
	}
	if out, err := do("", "clear"); err != nil || !strings.Contains(out, "cleared") {
		t.Errorf("clear: %q %v", out, err)
	}
	if _, err := password.Read(path, true); !errors.Is(err, password.ErrNotSet) {
		t.Errorf("after clear: %v", err)
	}

	// A password given as an argument is refused, and the reason says
	// what to do instead of repeating the usage.
	if _, err := do("", "set", "on the command line"); err == nil || errors.Is(err, errUsage) || !strings.Contains(err.Error(), "command line") {
		t.Errorf("a password as an argument: %v", err)
	}
	for _, args := range [][]string{{}, {"show"}, {"clear", "extra"}} {
		var out bytes.Buffer
		if err := passwordCmd(args, strings.NewReader(""), &out); !errors.Is(err, errUsage) {
			t.Errorf("%v: %v", args, err)
		}
	}
}
