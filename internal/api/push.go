package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/push"
	"github.com/olivwebf/tailcoat/internal/tailnet"
)

// PushSender delivers one message to one browser. *push.Sender implements
// it.
type PushSender interface {
	Send(ctx context.Context, sub push.Subscription, m push.Message) error
}

// Push is what the page needs to turn notifications on for a browser. It
// is nil in Sources unless the config has [notifications] on.
type Push struct {
	Config config.Notifications
	Store  *push.Store
	Sender PushSender
	// Hostname names the server in a test message.
	Hostname func() string
}

// PushDevice is one browser that receives notifications. Its address at
// the push service and its keys are never served.
type PushDevice struct {
	// ID is the start of a hash of the browser's address at its push
	// service. A browser works out its own, to find itself in the list.
	ID    string    `json:"id"`
	Login string    `json:"login,omitempty"`
	Node  string    `json:"node,omitempty"`
	Added time.Time `json:"added"`
}

// PushStatus is the body of GET /v1/push.
type PushStatus struct {
	// MayUse is whether the device asking may turn notifications on for
	// itself and manage the devices that have. The rest is empty if not.
	MayUse bool `json:"may_use"`
	// PublicKey is the server's key, which a browser subscribes with.
	PublicKey string       `json:"public_key,omitempty"`
	Devices   []PushDevice `json:"devices"`
}

// PushRequest is the body of a request to subscribe a browser: what the
// browser's own subscription holds. Endpoint must be an address at one of
// the push services the agent sends to; see push.CheckEndpoint.
type PushRequest struct {
	Endpoint string `json:"endpoint"`
	P256DH   string `json:"p256dh"`
	Auth     string `json:"auth"`
}

// PushChanged is the body of a change that was made.
type PushChanged struct {
	Status string `json:"status"`
	ID     string `json:"id,omitempty"`
}

const (
	// A device turns notifications on once, and tries them out a few
	// times at most.
	pushChangeRate  = 0.2
	pushChangeBurst = 8
	// pushTestTimeout bounds a test message, inside what the server
	// allows a response to take.
	pushTestTimeout = 10 * time.Second
)

var pushID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// registerPush adds the notification endpoints to mux.
func registerPush(mux *http.ServeMux, p *Push, log *slog.Logger) {
	limiter := newRateLimiter(pushChangeRate, pushChangeBurst)
	// allowed checks who is asking and how often. If it says no, it has
	// written the error.
	allowed := func(w http.ResponseWriter, r *http.Request) (tailnet.Peer, bool) {
		peer, _ := tailnet.PeerFrom(r.Context())
		if !p.Config.MayUse(peer.Login) {
			writeError(w, http.StatusForbidden, "forbidden", "this account may not manage notifications on this server")
			return peer, false
		}
		if !limiter.allow(deviceKey(r.Context())) {
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many changes to notifications; wait a moment")
			return peer, false
		}
		return peer, true
	}

	mux.HandleFunc("GET /v1/push", func(w http.ResponseWriter, r *http.Request) {
		peer, _ := tailnet.PeerFrom(r.Context())
		out := PushStatus{MayUse: p.Config.MayUse(peer.Login), Devices: []PushDevice{}}
		if out.MayUse {
			out.PublicKey = p.Store.PublicKey()
			for _, sub := range p.Store.List() {
				out.Devices = append(out.Devices, PushDevice{ID: sub.ID(), Login: sub.Login, Node: sub.Node, Added: sub.Added})
			}
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("POST /v1/push/subscribe", func(w http.ResponseWriter, r *http.Request) {
		var req PushRequest
		if !readBody(w, r, &req) {
			return
		}
		peer, ok := allowed(w, r)
		if !ok {
			return
		}
		sub := push.Subscription{Endpoint: req.Endpoint, P256DH: req.P256DH, Auth: req.Auth,
			Login: peer.Login, Node: peer.Node, Device: deviceKey(r.Context()), Added: time.Now()}
		if err := p.Store.Add(sub); err != nil {
			if errors.Is(err, push.ErrFull) {
				writeError(w, http.StatusConflict, "full", err.Error())
				return
			}
			if errors.Is(err, push.ErrNotSaved) {
				log.Error("cannot keep a notification subscription", "err", err)
				writeError(w, http.StatusInternalServerError, "internal", "the subscription could not be saved")
				return
			}
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
			return
		}
		log.Info("a device will receive notifications", "login", peer.Login, "node", peer.Node)
		writeJSON(w, http.StatusOK, PushChanged{Status: "subscribed", ID: sub.ID()})
	})

	// find answers for the device a path names, or writes why not.
	find := func(w http.ResponseWriter, r *http.Request) (push.Subscription, tailnet.Peer, bool) {
		id := r.PathValue("id")
		if !pushID.MatchString(id) {
			writeError(w, http.StatusNotFound, "not_found", "no such device")
			return push.Subscription{}, tailnet.Peer{}, false
		}
		if !emptyBody(w, r) {
			return push.Subscription{}, tailnet.Peer{}, false
		}
		peer, ok := allowed(w, r)
		if !ok {
			return push.Subscription{}, peer, false
		}
		sub, ok := p.Store.Get(id)
		if !ok {
			writeError(w, http.StatusNotFound, "not_found", "no such device")
		}
		return sub, peer, ok
	}

	mux.HandleFunc("POST /v1/push/devices/{id}/remove", func(w http.ResponseWriter, r *http.Request) {
		sub, peer, ok := find(w, r)
		if !ok {
			return
		}
		p.Store.Remove(sub.ID())
		log.Info("a device no longer receives notifications: removed from the page", "login", sub.Login, "node", sub.Node,
			"by_login", peer.Login, "by_node", peer.Node)
		writeJSON(w, http.StatusOK, PushChanged{Status: "removed"})
	})

	mux.HandleFunc("POST /v1/push/devices/{id}/test", func(w http.ResponseWriter, r *http.Request) {
		sub, _, ok := find(w, r)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), pushTestTimeout)
		defer cancel()
		host := "Tailcoat"
		if p.Hostname != nil && p.Hostname() != "" {
			host = p.Hostname()
		}
		err := p.Sender.Send(ctx, sub, push.Message{Title: host + ": test notification",
			Body: "Notifications from Tailcoat reach this device.", Tag: "test"})
		switch {
		case errors.Is(err, push.ErrGone):
			p.Store.Remove(sub.ID())
			writeError(w, http.StatusGone, "gone", "that browser is no longer subscribed; turn notifications on in it again")
		case err != nil:
			log.Warn("a test notification could not be sent", "login", sub.Login, "node", sub.Node, "err", err)
			writeError(w, http.StatusBadGateway, "push_failed", "the test could not be sent: "+err.Error())
		default:
			writeJSON(w, http.StatusOK, PushChanged{Status: "sent"})
		}
	})
}
