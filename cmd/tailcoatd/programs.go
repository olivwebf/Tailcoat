package main

import (
	"fmt"
	"strings"

	"github.com/olivwebf/tailcoat/internal/config"
)

// helperHidden are the directories tailcoat-helper's sandbox
// (ProtectHome=yes) hides from it. The helper checks a root command's
// program from inside that sandbox, so a program in one of them is always
// refused.
var helperHidden = []string{"/home", "/root", "/run/user"}

// programWarnings says which command actions that run as root will be
// refused when they are pressed. The helper makes the same check at that
// moment, and the file can change before then, so these are warnings and
// the config still loads: they tell the owner now instead of the first
// time someone presses the button.
//
// isRoot and checkProgram are helper.RunsAsRoot and helper.CheckRootProgram,
// passed in so that the decision can be tested without being root.
func programWarnings(acts []config.Action, isRoot func(string) bool, checkProgram func(string) error) []string {
	var out []string
	for i, a := range acts {
		if a.Kind != config.KindCommand || len(a.Run) == 0 || !isRoot(a.User) {
			continue
		}
		program := a.Run[0]
		field := fmt.Sprintf("actions[%d] (%s)", i, a.ID)
		if dir, hidden := underHidden(program); hidden {
			out = append(out, fmt.Sprintf("%s: runs as root but %s is under %s, which the helper cannot see; it will always be refused. Move it to a directory only root can write, such as /usr/local/sbin.", field, program, dir))
			continue
		}
		if err := checkProgram(program); err != nil {
			out = append(out, fmt.Sprintf("%s: runs as root but will be refused: %v", field, err))
		}
	}
	return out
}

func underHidden(path string) (string, bool) {
	for _, dir := range helperHidden {
		if path == dir || strings.HasPrefix(path, dir+"/") {
			return dir, true
		}
	}
	return "", false
}
