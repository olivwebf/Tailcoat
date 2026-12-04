// Package password keeps the one password an owner may set on a server,
// which the helper then asks for before it runs a command action or lets
// the page add an action.
//
// Only a hash of it is kept, in a file that root alone can read. It is set
// on the server, by root, with "tailcoat password set": never from the page.
// The helper is the only program that checks it.
package password

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// DefaultPath is where the hash is kept.
const DefaultPath = "/etc/tailcoat/password"

const (
	// MinLength and MaxLength bound a password, in bytes. The upper
	// bound keeps a request from making the helper hash megabytes.
	MinLength = 8
	MaxLength = 256

	// The cost of one check: 19 MiB of memory and two passes, which is
	// what OWASP gives as the least for Argon2id. The helper allows only
	// a few wrong guesses in any five minutes on top of this.
	memoryKiB = 19 * 1024
	passes    = 2
	threads   = 1
	saltLen   = 16
	keyLen    = 32

	// The most a stored hash may ask of whoever checks it, so that a
	// damaged file cannot make the helper use all its memory.
	maxMemoryKiB = 256 * 1024
	maxPasses    = 16
	maxThreads   = 8

	maxFile = 1024
)

// ErrNotSet means no password has been set on this server.
var ErrNotSet = errors.New("no password is set")

// Check says why text cannot be a password, or nil if it can.
func Check(text string) error {
	switch {
	case len(text) < MinLength:
		return fmt.Errorf("a password must be at least %d characters long", MinLength)
	case len(text) > MaxLength:
		return fmt.Errorf("a password must be at most %d bytes long", MaxLength)
	case !utf8.ValidString(text) || strings.ContainsAny(text, "\x00\r\n"):
		return errors.New("a password must be one line of text")
	}
	return nil
}

// Hash returns what to keep in place of text.
func Hash(text string) (string, error) {
	if err := Check(text); err != nil {
		return "", err
	}
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(text), salt, passes, memoryKiB, threads, keyLen)
	enc := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, memoryKiB, passes, threads,
		enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// Matches reports whether text is the password that hash was made from. A
// hash that cannot be understood matches nothing.
func Matches(hash, text string) bool {
	if len(text) > MaxLength {
		return false
	}
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return false
	}
	var memory, time uint32
	var par uint8
	if n, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &time, &par); err != nil || n != 3 {
		return false
	}
	if memory < 8 || memory > maxMemoryKiB || time < 1 || time > maxPasses || par < 1 || par > maxThreads {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err := enc.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := enc.DecodeString(parts[5])
	if err != nil || len(want) < 16 || len(want) > 64 {
		return false
	}
	got := argon2.IDKey([]byte(text), salt, time, memory, par, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// Read returns the hash kept at path, or ErrNotSet if there is no such
// file. Unless allowUnsafe is set, which is for development, the file must
// be root's and closed to everyone else: a hash that others can read can
// be guessed at without limit, and one that others can write is no
// password at all.
func Read(path string, allowUnsafe bool) (string, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", ErrNotSet
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFile {
		return "", fmt.Errorf("%s: not a password file", path)
	}
	if !allowUnsafe {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return "", fmt.Errorf("%s: must be owned by root", path)
		}
		if info.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("%s: must be readable by root alone (mode is %04o)", path, info.Mode().Perm())
		}
	}
	data := make([]byte, maxFile)
	n, _ := f.Read(data)
	hash := string(bytes.TrimSpace(data[:n]))
	if hash == "" {
		return "", fmt.Errorf("%s: empty", path)
	}
	return hash, nil
}

// Write keeps hash at path, readable by its owner alone, replacing what
// was there in one step.
func Write(path, hash string) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".password-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(hash + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Clear removes the password. It is not an error if none was set.
func Clear(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
