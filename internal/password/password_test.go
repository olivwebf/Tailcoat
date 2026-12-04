package password

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHashAndMatch(t *testing.T) {
	hash, err := Hash("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=19456,t=2,p=1$") || strings.Contains(hash, "correct") {
		t.Errorf("hash = %q", hash)
	}
	if !Matches(hash, "correct horse") {
		t.Error("the password does not match its own hash")
	}
	for _, wrong := range []string{"", "correct horse ", "Correct horse", "correct hors", strings.Repeat("x", MaxLength+1)} {
		if Matches(hash, wrong) {
			t.Errorf("%q matches", wrong)
		}
	}
	// The same password is never kept the same way twice.
	again, _ := Hash("correct horse")
	if again == hash {
		t.Error("two hashes of one password are the same")
	}
}

func TestCheck(t *testing.T) {
	for _, bad := range []string{"", "short", "seven77", strings.Repeat("x", MaxLength+1), "two\nlines here", "nul\x00inside", "bad\xffutf8 text"} {
		if Check(bad) == nil {
			t.Errorf("%q is accepted", bad)
		}
		if _, err := Hash(bad); err == nil {
			t.Errorf("%q is hashed", bad)
		}
	}
	for _, good := range []string{"eight888", "pass phrase with spaces", "pässwörd", strings.Repeat("x", MaxLength)} {
		if err := Check(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
}

func TestADamagedHashMatchesNothing(t *testing.T) {
	good, _ := Hash("correct horse")
	parts := strings.Split(good, "$")
	with := func(i int, s string) string {
		p := append([]string{}, parts...)
		p[i] = s
		return strings.Join(p, "$")
	}
	for name, hash := range map[string]string{
		"empty":             "",
		"plain text":        "correct horse",
		"another scheme":    with(1, "argon2i"),
		"another version":   with(2, "v=16"),
		"no cost":           with(3, ""),
		"too much memory":   with(3, "m=4194304,t=2,p=1"),
		"no memory":         with(3, "m=0,t=2,p=1"),
		"no passes":         with(3, "m=19456,t=0,p=1"),
		"too many passes":   with(3, "m=19456,t=1000000,p=1"),
		"no threads":        with(3, "m=19456,t=2,p=0"),
		"a salt of nothing": with(4, ""),
		"a key of nothing":  with(5, ""),
		"a key not base64":  with(5, "!!!"),
		"something after":   good + "$more",
	} {
		if Matches(hash, "correct horse") {
			t.Errorf("%s: matches", name)
		}
	}
}

func TestReadWriteClear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "password")
	if _, err := Read(path, true); !errors.Is(err, ErrNotSet) {
		t.Fatalf("with no file: %v", err)
	}
	hash, _ := Hash("correct horse")
	if err := Write(path, hash); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the file: %v %v", info, err)
	}
	got, err := Read(path, true)
	if err != nil || got != hash {
		t.Fatalf("read back %q: %v", got, err)
	}
	// A second one replaces the first and leaves nothing beside it.
	other, _ := Hash("another one")
	if err := Write(path, other); err != nil {
		t.Fatal(err)
	}
	if got, _ := Read(path, true); !Matches(got, "another one") || Matches(got, "correct horse") {
		t.Error("the old password still works")
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".password-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}

	// Outside development, a file that is not root's is not believed.
	if os.Getuid() != 0 {
		if _, err := Read(path, false); err == nil || errors.Is(err, ErrNotSet) {
			t.Errorf("a file that is not root's: %v", err)
		}
	}
	for name, content := range map[string]string{"empty": "", "too big": strings.Repeat("x", maxFile+1)} {
		os.WriteFile(path, []byte(content), 0o600)
		if _, err := Read(path, true); err == nil || errors.Is(err, ErrNotSet) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := Clear(path); err != nil {
		t.Fatal(err)
	}
	if err := Clear(path); err != nil {
		t.Errorf("clearing what is not set: %v", err)
	}
	if _, err := Read(path, true); !errors.Is(err, ErrNotSet) {
		t.Errorf("after clearing: %v", err)
	}
}
