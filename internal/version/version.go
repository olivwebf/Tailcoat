// Package version holds the agent and protocol versions.
package version

import "runtime/debug"

// Base is the version the code in this tree is working towards. A build
// that is not a release names itself after it.
const Base = "0.3.0-dev"

// Agent is the version the programs report. A release sets it at build
// time, which "make build" does when HEAD is a tag vX.Y.Z:
//
//	go build -ldflags "-X github.com/olivwebf/tailcoat/internal/version.Agent=1.2.3"
//
// Otherwise it is Base with the commit the build was made from, such as
// "0.1.0-dev+895b840", and ".dirty" if the tree had uncommitted changes, so
// that two different builds never report the same version.
var Agent = ""

// Protocol is the major version of the API the web page uses.
const Protocol = 1

func init() {
	if Agent != "" {
		return
	}
	var settings []debug.BuildSetting
	if info, ok := debug.ReadBuildInfo(); ok {
		settings = info.Settings
	}
	Agent = devVersion(Base, settings)
}

// devVersion names a build that is not a release from the version control
// settings Go records in every binary built inside a checkout. Without
// them, as when built from a source archive, it is Base alone.
func devVersion(base string, settings []debug.BuildSetting) string {
	revision, modified := "", false
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if revision == "" {
		return base
	}
	if len(revision) > 7 {
		revision = revision[:7]
	}
	v := base + "+" + revision
	if modified {
		v += ".dirty"
	}
	return v
}
