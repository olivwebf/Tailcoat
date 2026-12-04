// Package actions defines what an action is, shared by the agent, which
// lists them, and the helper, which runs them.
//
// An action is identified by an ID from the server's config. A request to
// run one carries no command, no unit name and no arguments, only that ID.
package actions

import (
	"github.com/olivwebf/tailcoat/internal/config"
)

// Statuses of a run.
const (
	StatusSucceeded = "succeeded"
	StatusFailed    = "failed"
	StatusTimeout   = "timeout"
	// StatusRunning means the action was started and had not finished
	// when the response was sent. Its result can be read later from the
	// action list.
	StatusRunning = "running"
	// StatusScheduled means a power action was accepted and will happen
	// when its delay has passed, unless it is cancelled first.
	StatusScheduled = "scheduled"
	// StatusCancelled means a scheduled power action was called off.
	StatusCancelled = "cancelled"
)

// Info describes an action to a client.
type Info struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
	// Unit is the systemd unit a systemd.* action acts on. A command
	// action has none.
	Unit string `json:"unit,omitempty"`
	// Container is the container a container.* action acts on.
	Container string `json:"container,omitempty"`
	// DelaySeconds is, for a power action, how long after it is asked
	// for the machine goes down. It can be cancelled in that time.
	DelaySeconds int `json:"delay_seconds,omitempty"`
}

// List converts the config's actions for a client. A command action's
// command line is left out: the client has no use for it, and arguments
// sometimes hold things that should stay on the server.
func List(cfg []config.Action) []Info {
	out := make([]Info, 0, len(cfg))
	for _, a := range cfg {
		info := Info{ID: a.ID, Label: a.Label, Kind: a.Kind, Unit: a.Unit, Container: a.Container}
		if config.IsPowerKind(a.Kind) {
			info.DelaySeconds = a.PowerDelay()
		}
		out = append(out, info)
	}
	return out
}

// CommandUnit is the name of the transient systemd unit a command action
// runs in. The owner can read the command's output with
// "journalctl -u <this name>".
func CommandUnit(actionID string) string {
	return "tailcoat-cmd-" + actionID + ".service"
}

// Verb returns the systemctl verb for an action kind.
func Verb(kind string) (string, bool) {
	switch kind {
	case config.KindRestart:
		return "restart", true
	case config.KindStart:
		return "start", true
	case config.KindStop:
		return "stop", true
	case config.KindReload:
		return "reload", true
	}
	return "", false
}

// PowerVerb returns what a power action does to the machine: "reboot" or
// "poweroff".
func PowerVerb(kind string) (string, bool) {
	switch kind {
	case config.KindReboot:
		return "reboot", true
	case config.KindShutdown:
		return "poweroff", true
	}
	return "", false
}

// ContainerVerb returns what a container action kind asks of the container.
func ContainerVerb(kind string) (string, bool) {
	switch kind {
	case config.KindContainerStart:
		return "start", true
	case config.KindContainerStop:
		return "stop", true
	case config.KindContainerRestart:
		return "restart", true
	}
	return "", false
}
