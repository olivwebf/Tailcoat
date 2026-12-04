// Package statefile reads and writes the small files in which the agent
// keeps its own state between runs: history, events, alert states.
//
// These files are the agent's own, in a directory only it can write. They
// are still handled defensively, because a damaged or unexpected file must
// cost the agent that state and nothing more.
package statefile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// ErrNotExist means there is no file, which is normal on first run.
var ErrNotExist = errors.New("no saved state")

// Write replaces the file at path with data. The data goes to a temporary
// file beside it, which is then renamed over the old one, so the file on
// disk is always complete: the previous content or the new.
func Write(path string, data []byte) error {
	tmp := path + ".tmp"
	// O_NOFOLLOW: if something has put a symbolic link where the
	// temporary file goes, fail rather than write through it.
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// Read returns the content of the regular file at path, refusing a symbolic
// link, anything that is not a regular file, and anything over max bytes.
// Its errors do not name the path.
func Read(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotExist
		}
		return nil, errors.New("cannot be opened")
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, errors.New("cannot be read")
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("is larger than %d bytes", max)
	}
	return data, nil
}
