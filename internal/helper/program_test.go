package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckProgramChain(t *testing.T) {
	me := uint32(os.Getuid())
	// A top directory that passes the check itself.
	top := filepath.Join(t.TempDir(), "top")
	mk := func(mode os.FileMode, parts ...string) string {
		t.Helper()
		p := filepath.Join(append([]string{top}, parts...)...)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	file := func(mode os.FileMode, parts ...string) string {
		t.Helper()
		p := filepath.Join(append([]string{top}, parts...)...)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mk(0o755)
	mk(0o755, "bin")
	good := file(0o755, "bin", "deploy.sh")
	if err := checkProgramChain(top, good, me); err != nil {
		t.Fatalf("a well-kept program was refused: %v", err)
	}

	// Another owner anywhere on the path is refused. Without a second
	// user to create files as, pretend the trusted owner is someone else.
	if err := checkProgramChain(top, good, me+1); err == nil || !strings.Contains(err.Error(), "not owned by root") {
		t.Errorf("a program owned by another user: %v", err)
	}

	cases := map[string]func() string{
		"world-writable file": func() string { return file(0o757, "bin", "ww.sh") },
		"group-writable file": func() string { return file(0o775, "bin", "gw.sh") },
		"world-writable directory": func() string {
			mk(0o777, "open")
			return file(0o755, "open", "x.sh")
		},
		// A sticky directory such as /tmp stops users deleting each
		// other's files, but anyone can still create them there.
		"sticky world-writable directory": func() string {
			mk(0o777|os.ModeSticky, "tmp")
			return file(0o755, "tmp", "x.sh")
		},
		"group-writable directory higher up": func() string {
			mk(0o775, "shared")
			mk(0o755, "shared", "bin")
			return file(0o755, "shared", "bin", "x.sh")
		},
		"missing":     func() string { return filepath.Join(top, "bin", "nope.sh") },
		"a directory": func() string { return mk(0o755, "bin", "dir") },
		// The link sits in a good directory; where it leads does not.
		"symlink into a writable directory": func() string {
			mk(0o777, "drop")
			target := file(0o755, "drop", "real.sh")
			link := filepath.Join(top, "bin", "link.sh")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			return link
		},
		"symlink out of the tree": func() string {
			outside := filepath.Join(t.TempDir(), "outside.sh")
			if err := os.WriteFile(outside, nil, 0o755); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(top, "bin", "out.sh")
			if err := os.Symlink(outside, link); err != nil {
				t.Fatal(err)
			}
			return link
		},
	}
	for name, build := range cases {
		if err := checkProgramChain(top, build(), me); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// The review's case. The link sits in a directory someone else can
	// write, and at the moment of the check it points at a good program.
	// Whoever can write that directory can point it elsewhere before
	// systemd follows it, so where it leads now is no comfort.
	mk(0o777, "home")
	flip := filepath.Join(top, "home", "deploy")
	if err := os.Symlink(good, flip); err != nil {
		t.Fatal(err)
	}
	if err := checkProgramChain(top, flip, me); err == nil || !strings.Contains(err.Error(), "home") {
		t.Errorf("a link in a writable directory to a good program: %v", err)
	}
	// The same through a directory link: bin2 -> home, in a good place,
	// but what it leads through is not.
	if err := os.Symlink("home", filepath.Join(top, "bin2")); err != nil {
		t.Fatal(err)
	}
	if err := checkProgramChain(top, filepath.Join(top, "bin2", "deploy"), me); err == nil {
		t.Error("a path through a writable directory, reached by a link, was accepted")
	}
	// A link owned by someone else is refused wherever it is.
	if err := checkProgramChain(top, filepath.Join(top, "bin", "deploy.sh"), me); err != nil {
		t.Fatal(err)
	}
	// Links that go round in a circle end in a refusal, not a hang.
	if err := os.Symlink("loop-b", filepath.Join(top, "bin", "loop-a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop-a", filepath.Join(top, "bin", "loop-b")); err != nil {
		t.Fatal(err)
	}
	if err := checkProgramChain(top, filepath.Join(top, "bin", "loop-a"), me); err == nil {
		t.Error("a circle of links was accepted")
	}
	// Dots are walked, not tidied away. Through good directories they
	// are fine; through a bad one they are refused like any other step;
	// and they do not lead out of the tree.
	mk(0o755, "lib")
	if err := checkProgramChain(top, top+"/bin/../lib/../bin/deploy.sh", me); err != nil {
		t.Errorf("a path with dots through good directories: %v", err)
	}
	if err := checkProgramChain(top, top+"/bin/../home/../bin/deploy.sh", me); err == nil {
		t.Error("a path that steps through a writable directory was accepted")
	}
	if err := checkProgramChain(top, top+"/../"+filepath.Base(top)+"/bin/deploy.sh", me); err == nil {
		t.Error("a path that leaves the tree and comes back was accepted")
	}

	// The second review's case. Every link here is in a good directory.
	//   bin/tool   -> <top>/opt/app/current/../shared/tool
	//   opt/app/current -> <top>/home/rel/v5      (home is writable)
	// Tidied as text, the first target is opt/app/shared/tool, a good
	// file. The kernel follows "current" first, so ".." is taken from
	// home/rel/v5 and what runs is home/rel/shared/tool, which anyone
	// can replace.
	mk(0o755, "opt", "app", "shared")
	file(0o755, "opt", "app", "shared", "tool")
	mk(0o777, "home", "rel", "v5")
	mk(0o777, "home", "rel", "shared")
	file(0o755, "home", "rel", "shared", "tool")
	if err := os.Symlink(filepath.Join(top, "home", "rel", "v5"), filepath.Join(top, "opt", "app", "current")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(top+"/opt/app/current/../shared/tool", filepath.Join(top, "bin", "tool")); err != nil {
		t.Fatal(err)
	}
	if resolved, err := filepath.EvalSymlinks(filepath.Join(top, "bin", "tool")); err != nil || !strings.Contains(resolved, "/home/rel/shared/") {
		t.Fatalf("the test's layout is not what it means to be: %s, %v", resolved, err)
	}
	if err := checkProgramChain(top, filepath.Join(top, "bin", "tool"), me); err == nil {
		t.Error("a link whose target passes through another link and then .. was judged by its tidied text")
	}
	// The same shape with a relative target.
	if err := os.Symlink("../opt/app/current/../shared/tool", filepath.Join(top, "bin", "tool2")); err != nil {
		t.Fatal(err)
	}
	if err := checkProgramChain(top, filepath.Join(top, "bin", "tool2"), me); err == nil {
		t.Error("the same through a relative target was accepted")
	}
	if err := checkProgramChain(top, "bin/deploy.sh", me); err == nil {
		t.Error("a relative path was accepted")
	}
	// A relative link with dots that stays among good directories.
	mk(0o755, "opt", "app")
	if err := os.Symlink("../../bin/deploy.sh", filepath.Join(top, "opt", "app", "run")); err != nil {
		t.Fatal(err)
	}
	if err := checkProgramChain(top, filepath.Join(top, "opt", "app", "run"), me); err != nil {
		t.Errorf("a relative link to a good program: %v", err)
	}

	// A symlink that stays inside well-kept directories is fine.
	link := filepath.Join(top, "bin", "current.sh")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if err := checkProgramChain(top, link, me); err != nil {
		t.Errorf("a symlink to a well-kept program was refused: %v", err)
	}
}

func TestRunsAsRoot(t *testing.T) {
	if !RunsAsRoot("root") {
		t.Error("root is not root")
	}
	if RunsAsRoot("nobody") || RunsAsRoot("no-such-user-here") {
		t.Error("a user that is not root was taken for root")
	}
}
