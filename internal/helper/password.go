package helper

import (
	"errors"
	"time"

	"github.com/olivwebf/tailcoat/internal/password"
)

const (
	// No more than this many wrong passwords are taken in any window of
	// wrongPasswordWindow, whoever gives them. After that every request
	// that needs the password is refused, the right one included, until
	// the window has moved on: letting the right one through would turn
	// the limit into no limit at all.
	maxWrongPasswords   = 5
	wrongPasswordWindow = 5 * time.Minute

	// reasonWrongPassword is the audit log's reason for a password that
	// was checked and did not match.
	reasonWrongPassword = "wrong password"
)

func (h *Helper) passwordPath() string {
	if h.opts.PasswordPath != "" {
		return h.opts.PasswordPath
	}
	return password.DefaultPath
}

// passwordHash reads the hash afresh, so that a password set, changed or
// cleared on the server takes effect at once. The error is
// password.ErrNotSet if there is none.
func (h *Helper) passwordHash() (string, error) {
	return password.Read(h.passwordPath(), h.opts.AllowUnsafeFiles)
}

// needPassword decides whether a request that is protected by the server's
// password may go on, given the password it carried. It returns nil if it
// may.
//
// If no password has been set, the answer depends on must: a request that
// is protected only once a password exists goes on, and one that must have
// a password is refused.
//
// The password itself is never recorded, right or wrong.
func (h *Helper) needPassword(given string, must bool) *refusal {
	hash, err := h.passwordHash()
	if errors.Is(err, password.ErrNotSet) {
		if must {
			return refuse(CodeForbidden, "set a password on the server first, with: sudo tailcoat password set", "no password is set")
		}
		return nil
	}
	if err != nil {
		h.opts.Log.Error("the password file cannot be used; refusing what needs the password", "err", err)
		return refuse(CodeInternal, "the server's password file cannot be used", "password file unusable: "+err.Error())
	}
	if given == "" {
		return refuse(CodePasswordRequired, "the server's password is required", "no password given")
	}

	h.passwordMu.Lock()
	defer h.passwordMu.Unlock()
	now := h.opts.Now()
	recent := h.wrong[:0]
	for _, t := range h.wrong {
		if now.Sub(t) < wrongPasswordWindow && !t.After(now) {
			recent = append(recent, t)
		}
	}
	h.wrong = recent
	if len(h.wrong) >= maxWrongPasswords {
		return refuse(CodeRateLimited, "too many incorrect passwords; try again in a few minutes", "wrong password limit")
	}
	if !password.Matches(hash, given) {
		h.wrong = append(h.wrong, now)
		return refuse(CodePasswordWrong, "incorrect password", reasonWrongPassword)
	}
	return nil
}
