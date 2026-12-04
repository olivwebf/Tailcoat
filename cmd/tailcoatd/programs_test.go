package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/olivwebf/tailcoat/internal/config"
)

func TestProgramWarnings(t *testing.T) {
	isRoot := func(u string) bool { return u == "root" }
	checked := map[string]bool{}
	checkProgram := func(p string) error {
		checked[p] = true
		if p == "/opt/app/run.sh" {
			return errors.New("/opt/app is not owned by root, so its owner could change what runs as root")
		}
		return nil
	}
	cmd := func(id, user, program string) config.Action {
		return config.Action{ID: id, Label: id, Kind: config.KindCommand, User: user, Run: []string{program}}
	}
	acts := []config.Action{
		{ID: "restart", Label: "Restart", Kind: config.KindRestart, Unit: "web.service"},
		cmd("safe", "root", "/usr/local/sbin/ok.sh"),
		cmd("unsafe", "root", "/opt/app/run.sh"),
		cmd("in-home", "root", "/home/alice/fix.sh"),
		cmd("in-root", "root", "/root/fix.sh"),
		cmd("in-run-user", "root", "/run/user/1000/x"),
		cmd("not-home", "root", "/homestead/x.sh"),
		// Not root: the helper does not check these, and a command unit
		// can see /home.
		cmd("as-user", "deploy", "/home/deploy/deploy.sh"),
	}

	got := programWarnings(acts, isRoot, checkProgram)
	want := []string{"actions[2] (unsafe)", "actions[3] (in-home)", "actions[4] (in-root)", "actions[5] (in-run-user)"}
	if len(got) != len(want) {
		t.Fatalf("got %d warnings, want %d:\n%s", len(got), len(want), strings.Join(got, "\n"))
	}
	for i, w := range want {
		if !strings.HasPrefix(got[i], w+": ") {
			t.Errorf("warning %d = %q, want it to start with %q", i, got[i], w)
		}
	}
	if !strings.Contains(got[0], "/opt/app is not owned by root") {
		t.Errorf("the helper's reason is not passed on: %q", got[0])
	}
	if !strings.Contains(got[1], "under /home, which the helper cannot see") {
		t.Errorf("hidden directory warning: %q", got[1])
	}
	// A path the helper cannot see is not checked for ownership: from
	// outside its sandbox, a root-owned file in /root would pass.
	if checked["/root/fix.sh"] || checked["/home/alice/fix.sh"] {
		t.Error("a hidden path was checked for ownership")
	}
	if !checked["/homestead/x.sh"] || checked["/home/deploy/deploy.sh"] {
		t.Errorf("checked = %v", checked)
	}
}
