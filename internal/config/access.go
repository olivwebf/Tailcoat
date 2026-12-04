package config

import "strings"

// Access narrows who may use the page. Without it, every device on the
// tailnet can see everything that is enabled and run every action.
//
// A list names Tailscale accounts, as tailscaled reports them for a
// connection. A tagged device belongs to no account, so once a list is
// set it is never on it.
type Access struct {
	// View, if not empty, are the only accounts whose devices may open
	// the page at all. Everyone else is refused before anything is
	// served.
	View []string `toml:"view"`
	// Actions, if not empty, are the only accounts that may run an
	// action. Everyone else who may open the page sees the actions and
	// how they last went, and can still cancel a reboot or shutdown that
	// is waiting, which only ever stops something.
	Actions []string `toml:"actions"`
}

// MayView reports whether a device of the Tailscale account login may open
// the page.
func (a Access) MayView(login string) bool { return loginAllowed(a.View, login) }

// MayAct reports whether a device of the Tailscale account login may run
// actions.
func (a Access) MayAct(login string) bool {
	return a.MayView(login) && loginAllowed(a.Actions, login)
}

// validateAccess checks [access].
func (c Config) validateAccess(add func(format string, args ...any)) {
	checkLogins("access.view", c.Access.View, add)
	checkLogins("access.actions", c.Access.Actions, add)
	if len(c.Access.View) == 0 {
		return
	}
	// Someone who may act but not look could never do either: that is a
	// mistake in the file, and better said than left to be found out.
	for i, l := range c.Access.Actions {
		listed := false
		for _, v := range c.Access.View {
			listed = listed || strings.EqualFold(v, l)
		}
		if !listed && l != "" {
			add("access.actions[%d]: %s is not in access.view, and so could not open the page", i, clip(l))
		}
	}
}
