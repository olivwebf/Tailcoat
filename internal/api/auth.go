package api

import (
	"context"
	"net/http"

	"github.com/olivwebf/tailcoat/internal/helper"
	"github.com/olivwebf/tailcoat/internal/tailnet"
)

// Limit wraps the API so that each device's request rate and request body
// size are bounded before any handler runs. It sits inside the tailnet
// gate, which has already decided the request may be served and said who
// it came from.
func Limit(next http.Handler) http.Handler {
	limiter := newRateLimiter(requestRate, requestBurst)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !limiter.allow(deviceKey(r.Context())) {
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests; slow down")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
		next.ServeHTTP(w, r)
	})
}

// deviceKey names the device a request came from, for counting:
// tailscaled's own name for it, which is the same over IPv4 and IPv6, so
// that a device does not get each limit twice. Failing that, its Tailscale
// address. A request with no peer only comes from a test.
func deviceKey(ctx context.Context) string {
	if p, ok := tailnet.PeerFrom(ctx); ok {
		if p.ID != "" {
			return "id:" + p.ID
		}
		return p.IP.String()
	}
	return ""
}

// whoFrom is who asked, as the helper records it.
func whoFrom(ctx context.Context) helper.Who {
	p, _ := tailnet.PeerFrom(ctx)
	return helper.Who{Login: p.Login, Node: p.Node}
}

// stillAllowed reports whether a long-lived request's device is still on
// the tailnet.
func stillAllowed(ctx context.Context) bool { return tailnet.StillAllowed(ctx) }
