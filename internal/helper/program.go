package helper

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
)

// RunsAsRoot reports whether a command's user is root, by name or by number.
// A name that cannot be looked up is not root; systemd will refuse it.
func RunsAsRoot(name string) bool {
	if name == "root" {
		return true
	}
	u, err := user.Lookup(name)
	return err == nil && u.Uid == "0"
}

// CheckRootProgram decides whether a program is safe to run as root.
//
// A command that runs as root is only as safe as the file it names. If any
// other user can replace that file, or rename a directory on the way to it,
// then that user can run anything as root by waiting for someone to press
// the button. So the program, and every directory and every link the kernel
// will pass through to reach it, must be owned by root and writable by
// nobody else.
//
// The path is walked here the way the kernel walks it, one name at a time.
// Resolving the links first and checking only where they lead would not do:
// systemd is given the path as the config has it, so a link in a directory
// someone else can write could be pointed at a different file between the
// check and the run.
//
// Nothing is tidied before it is walked, neither the path nor a link's
// target. "a/link/../b" is not "a/b": the kernel follows the link first and
// takes ".." from wherever that leads. Tidying the text would check one
// file while another ran.
//
// The check is made when the action runs, not when the config is loaded,
// because the file can change in between. A moment still passes between the
// check and systemd starting the program, but only root could use it, since
// the check has just shown that nobody else can write anywhere on the way.
func CheckRootProgram(program string) error {
	return checkProgramChain("/", program, 0)
}

// maxProgramLinks is how many symlinks a program's path may pass through,
// the same number the kernel allows.
const maxProgramLinks = 40

// checkProgramChain is CheckRootProgram with the top directory and the
// trusted owner as parameters, so that it can be tested without being root.
func checkProgramChain(top, program string, owner uint32) error {
	top = filepath.Clean(top)
	under := func(p string) (string, bool) {
		if p == top {
			return "", true
		}
		prefix := strings.TrimSuffix(top, "/") + "/"
		if !strings.HasPrefix(p, prefix) {
			return "", false
		}
		return strings.TrimPrefix(p, prefix), true
	}
	if !filepath.IsAbs(program) {
		return errors.New("the program is not an absolute path")
	}
	rel, ok := under(program)
	if !ok {
		return fmt.Errorf("the program is outside %s", top)
	}

	// trusted checks one thing on the way: its owner, and for anything
	// but a link, that nobody else can write to it. A link's own mode
	// means nothing; what protects it is the directory it sits in, which
	// has been checked by the time the link is reached.
	trusted := func(path string, info os.FileInfo) error {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("cannot determine the owner of %s", path)
		}
		if st.Uid != owner {
			return fmt.Errorf("%s is not owned by root, so its owner could change what runs as root", path)
		}
		if info.Mode()&os.ModeSymlink == 0 && info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s is writable by group or others (mode %04o), so they could change what runs as root", path, info.Mode().Perm())
		}
		return nil
	}
	missing := errors.New("the program does not exist or cannot be examined")

	info, err := os.Lstat(top)
	if err != nil {
		return missing
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", top)
	}
	if err := trusted(top, info); err != nil {
		return err
	}

	dir := top
	rest := strings.Split(rel, "/")
	links := 0
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			// dir is a real directory reached with every link
			// followed, so its parent is the directory above it, and
			// that was checked on the way down. Above the root there
			// is only the root. Above any other top is outside it.
			if dir != top {
				dir = filepath.Dir(dir)
			} else if top != "/" {
				return fmt.Errorf("the program's path leads outside %s", top)
			}
			continue
		}
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		if err != nil {
			return missing
		}
		if err := trusted(path, info); err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			if links++; links > maxProgramLinks {
				return errors.New("the program's path passes through too many links")
			}
			target, err := os.Readlink(path)
			if err != nil || target == "" {
				return missing
			}
			if filepath.IsAbs(target) {
				// Start again from the top, checking all the way.
				// The target is walked as written; see above.
				inside, ok := under(target)
				if !ok {
					return fmt.Errorf("%s leads outside %s", path, top)
				}
				dir, target = top, inside
			}
			rest = append(strings.Split(target, "/"), rest...)
		case info.IsDir():
			dir = path
		case info.Mode().IsRegular():
			if len(rest) != 0 {
				return fmt.Errorf("%s is not a directory", path)
			}
			return nil
		default:
			return fmt.Errorf("%s is not a regular file", path)
		}
	}
	return fmt.Errorf("%s is not a regular file", dir)
}
