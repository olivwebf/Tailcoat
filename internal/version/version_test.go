package version

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestDevVersion(t *testing.T) {
	rev := debug.BuildSetting{Key: "vcs.revision", Value: "895b8401f346b771f23107d5562789551b5a123e"}
	clean := debug.BuildSetting{Key: "vcs.modified", Value: "false"}
	dirty := debug.BuildSetting{Key: "vcs.modified", Value: "true"}
	cases := []struct {
		settings []debug.BuildSetting
		want     string
	}{
		{nil, "0.1.0-dev"},
		{[]debug.BuildSetting{{Key: "GOOS", Value: "linux"}}, "0.1.0-dev"},
		{[]debug.BuildSetting{rev, clean}, "0.1.0-dev+895b840"},
		{[]debug.BuildSetting{rev, dirty}, "0.1.0-dev+895b840.dirty"},
		{[]debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}}, "0.1.0-dev+abc"},
	}
	for _, c := range cases {
		if got := devVersion("0.1.0-dev", c.settings); got != c.want {
			t.Errorf("devVersion(%v) = %q, want %q", c.settings, got, c.want)
		}
	}
}

// The version is never empty, and a build that is not a release says so.
func TestAgentIsSet(t *testing.T) {
	if Agent == "" {
		t.Fatal("Agent is empty")
	}
	if !strings.HasPrefix(Agent, Base) {
		t.Errorf("Agent = %q, want it to start with %q in a test build", Agent, Base)
	}
}
