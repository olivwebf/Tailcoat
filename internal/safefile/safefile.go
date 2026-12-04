// Package safefile reads files that decide what the agent may do: the
// config.
//
// The agent runs unprivileged. If it could write such a file, a compromise
// of the agent could widen its own permissions, so it must be owned by root
// and not writable by anyone else.
package safefile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// Options adjusts Read.
type Options struct {
	// MaxSize is the largest file accepted, in bytes.
	MaxSize int64
	// AllowUnsafe skips the ownership and permission checks. It is for
	// development, where the files sit in a home directory.
	AllowUnsafe bool
}

// Read returns the content of the regular file at path.
//
// Unless opts.AllowUnsafe is set, the file and its directory must be owned
// by root and not writable by group or others. The checks are made on the
// open file, so the file that was checked is the file that is read.
func Read(path string, opts Options) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if info.Size() > opts.MaxSize {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, opts.MaxSize)
	}
	if !opts.AllowUnsafe {
		if err := checkRootOwned(info, path); err != nil {
			return nil, err
		}
		dir := filepath.Dir(path)
		dirInfo, err := os.Stat(dir)
		if err != nil {
			return nil, err
		}
		if err := checkRootOwned(dirInfo, dir); err != nil {
			return nil, err
		}
	}

	data, err := io.ReadAll(io.LimitReader(f, opts.MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if int64(len(data)) > opts.MaxSize {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, opts.MaxSize)
	}
	return data, nil
}

// checkRootOwned requires owner root and no write permission for group or
// others.
func checkRootOwned(info fs.FileInfo, path string) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: cannot determine the owner", path)
	}
	if st.Uid != 0 {
		return fmt.Errorf("%s: must be owned by root, so the agent cannot change it", path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s: must not be writable by group or others (mode is %04o)", path, info.Mode().Perm())
	}
	return nil
}

// IsNotExist reports whether err means the file is missing.
func IsNotExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist)
}
