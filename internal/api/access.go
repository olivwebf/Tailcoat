package api

import (
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/olivwebf/tailcoat/internal/tailnet"
)

const (
	// refusedLogEvery is how often the same account and device being
	// turned away is mentioned in the log.
	refusedLogEvery = 10 * time.Minute
	// maxRefusedLogged bounds how many are remembered for that.
	maxRefusedLogged = 256
)

// Access wraps the whole page, files and API alike, so that only devices of
// the accounts the config names are served anything. It sits inside the
// tailnet gate, which has said who the request came from.
//
// mayView is asked with the account's Tailscale login, which is empty for
// a tagged device.
func Access(mayView func(login string) bool, log *slog.Logger, next http.Handler) http.Handler {
	var mu sync.Mutex
	logged := map[string]time.Time{}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := tailnet.PeerFrom(r.Context())
		if ok && mayView(p.Login) {
			next.ServeHTTP(w, r)
			return
		}
		now := time.Now()
		mu.Lock()
		key := p.Login + "\x00" + p.Node
		say := now.Sub(logged[key]) >= refusedLogEvery
		if say {
			if len(logged) >= maxRefusedLogged {
				clear(logged)
			}
			logged[key] = now
		}
		mu.Unlock()
		if say {
			log.Info("turned away a device whose account the config does not let open the page", "login", p.Login, "node", p.Node)
		}
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("This Tailscale account may not use this page.\n"))
	})
}
