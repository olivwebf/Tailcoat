package config

import "strings"

// Notifications controls whether browsers may ask to be sent a
// notification when an alert fires or resolves.
type Notifications struct {
	// Enabled lets a device on the tailnet turn notifications on for its
	// browser, from the Settings page. Off by default: with it on, the
	// agent connects to that browser's push service (Apple's, Google's,
	// Mozilla's or Microsoft's) each time an alert fires or resolves. The
	// message is encrypted to the browser, and the push service cannot
	// read it.
	Enabled bool `toml:"enabled"`
	// Logins, if not empty, are the only Tailscale accounts whose devices
	// may turn notifications on, and may see and remove the devices that
	// have. A tagged device belongs to no account and is then never let
	// in.
	Logins []string `toml:"logins"`
}

// MayUse reports whether a device of the Tailscale account login may turn
// notifications on for itself and manage the devices that have.
func (n Notifications) MayUse(login string) bool {
	return n.Enabled && loginAllowed(n.Logins, login)
}

// loginAllowed reports whether a list of Tailscale logins lets login in.
// An empty list lets every device in.
func loginAllowed(logins []string, login string) bool {
	if len(logins) == 0 {
		return true
	}
	for _, l := range logins {
		if login != "" && strings.EqualFold(l, login) {
			return true
		}
	}
	return false
}

// checkLogins checks a list of Tailscale logins.
func checkLogins(field string, logins []string, add func(format string, args ...any)) {
	if len(logins) > MaxEditLogins {
		add("%s: at most %d entries", field, MaxEditLogins)
	}
	for i, l := range logins {
		ok := l != "" && len(l) <= MaxEditLoginLen
		for _, r := range l {
			ok = ok && r > 0x20 && r < 0x7f
		}
		if !ok {
			add("%s[%d]: must be a Tailscale login such as alice@example.com", field, i)
		}
	}
}

// validateNotifications checks [notifications].
func (c Config) validateNotifications(add func(format string, args ...any)) {
	checkLogins("notifications.logins", c.Notifications.Logins, add)
}
