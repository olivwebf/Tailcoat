package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/olivwebf/tailcoat/internal/actions"
	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/helper"
)

const (
	// maxRunBody bounds the body of a run request. A real one is about
	// 200 bytes.
	maxRunBody = 4 << 10

	// runResponseTimeout is how long a run request may take to answer. It
	// is longer than the helper's own limit on an action.
	runResponseTimeout = 45 * time.Second
)

// ActionRunner passes a request to the helper. *helper.Client implements it.
type ActionRunner interface {
	Do(req helper.Request) (helper.Response, error)
}

// ActionItem is one action in the list, with its state.
type ActionItem struct {
	actions.Info
	// Running is true while a run of the action is in progress.
	Running bool `json:"running"`
	// LastRun is how the most recent run ended, if there has been one
	// since the helper started.
	LastRun *helper.LastRun `json:"last_run,omitempty"`
	// PendingUntil is set while a power action is scheduled: it is when
	// the machine will go down unless the action is cancelled.
	PendingUntil *time.Time `json:"pending_until,omitempty"`
	// NeedsPassword is true if the helper will run the action only with
	// the server's password: it is a command, and a password is set.
	NeedsPassword bool `json:"needs_password,omitempty"`
}

// ActionList is the body of GET /v1/actions.
type ActionList struct {
	Actions []ActionItem `json:"actions"`
	// StateKnown is false when the helper could not be asked, in which
	// case running and last_run say nothing.
	StateKnown bool `json:"state_known"`
	// MayRun is whether the account asking may run actions. If not, it
	// can still see them, and cancel a reboot or shutdown that is waiting.
	MayRun bool `json:"may_run"`
}

const (
	// actionStateTTL is how long the helper's answer about the actions'
	// state is reused. It keeps a client that reloads the list in a loop
	// from doing the same to the helper.
	actionStateTTL = time.Second

	// actionStateLogEvery limits how often a helper that cannot be asked
	// is mentioned in the log.
	actionStateLogEvery = time.Minute
)

// actionState remembers the helper's last answer for a moment.
type actionState struct {
	runner ActionRunner
	log    *slog.Logger

	mu       sync.Mutex
	at       time.Time
	known    bool
	byID     map[string]helper.ActionStatus
	password bool
	loggedAt time.Time
}

// get returns each action's state, asking the helper if the last answer is
// stale. The state is the same whichever device asks, so one answer serves
// all of them.
//
// password is whether a password is set on the server. Only the helper can
// tell, so when it cannot be asked the answer is no, and the page finds out
// from the helper's refusal instead.
func (s *actionState) get(who helper.Who) (byID map[string]helper.ActionStatus, password, known bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !s.at.IsZero() && now.Sub(s.at) < actionStateTTL {
		return s.byID, s.password, s.known
	}
	resp, err := s.runner.Do(helper.Request{Op: helper.OpStatus, Who: who})
	s.at, s.known, s.byID, s.password = now, false, nil, false
	if err != nil || !resp.OK {
		if now.Sub(s.loggedAt) >= actionStateLogEvery {
			s.loggedAt = now
			s.log.Warn("cannot read the actions' state from the helper; is tailcoat-helper running?")
		}
		return nil, false, false
	}
	s.known, s.password = true, resp.PasswordSet
	s.byID = make(map[string]helper.ActionStatus, len(resp.Actions))
	for _, a := range resp.Actions {
		s.byID[a.ID] = a
	}
	return s.byID, s.password, true
}

// forget drops the remembered answer, so the next list shows a run that has
// just been started or has just ended.
func (s *actionState) forget() {
	s.mu.Lock()
	s.at = time.Time{}
	s.mu.Unlock()
}

// RunResponse is the body of a run that was started. Status is "running" if
// the action had not finished when the response was sent; its result then
// appears in the action list.
type RunResponse struct {
	Status     string `json:"status"`
	DurationMS int64  `json:"duration_ms"`
	UnitState  string `json:"unit_state,omitempty"`
	// RunsAt is set when Status is "scheduled", which is how a power
	// action answers: it is when the machine will go down.
	RunsAt *time.Time `json:"runs_at,omitempty"`
}

// RunRequest is the body of a run request. It may be left out altogether.
type RunRequest struct {
	Password string `json:"password"`
}

// CancelResponse is the body of a cancelled power action.
type CancelResponse struct {
	Status string `json:"status"`
}

// registerActions adds the action endpoints to mux.
//
// Anyone the tailnet gate lets in may run any action the config allows,
// unless the config names the accounts that may. The agent passes each
// request to the helper with who asked, as tailscaled told the gate; the
// helper checks the allowlist, the accounts and its limits against the
// root-owned config, records the request and does the work. mayRun is the
// same question asked here, only so that the page can say so beforehand:
// a request from an account that may not is still passed on, and it is the
// helper that refuses and records it.
func registerActions(mux *http.ServeMux, list []actions.Info, runner ActionRunner, mayRun func(login string) bool, log *slog.Logger) {
	known := map[string]bool{}
	for _, a := range list {
		known[a.ID] = true
	}

	state := &actionState{runner: runner, log: log}

	// The list comes from the agent's config. Whether each action is
	// running, and how it last ended, only the helper knows. If the
	// helper cannot be asked the list is still served, marked as such.
	mux.HandleFunc("GET /v1/actions", func(w http.ResponseWriter, r *http.Request) {
		byID, password, known := state.get(whoFrom(r.Context()))
		out := ActionList{Actions: make([]ActionItem, 0, len(list)), StateKnown: known, MayRun: mayRun == nil || mayRun(whoFrom(r.Context()).Login)}
		for _, a := range list {
			item := ActionItem{Info: a, NeedsPassword: password && a.Kind == config.KindCommand}
			if st, ok := byID[a.ID]; ok {
				item.Running, item.LastRun, item.PendingUntil = st.Running, st.Last, st.PendingUntil
			}
			out.Actions = append(out.Actions, item)
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("POST /v1/actions/{id}/run", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !known[id] {
			writeError(w, http.StatusNotFound, "not_found", "no such action")
			return
		}
		// The body is empty, or carries the server's password for an
		// action that needs it. The agent passes it to the helper and
		// neither checks nor keeps it.
		var body RunRequest
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRunBody))
		if err == nil && strings.TrimSpace(string(data)) != "" {
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.DisallowUnknownFields()
			err = dec.Decode(&body)
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "this request takes only a password")
			return
		}
		// An action can take longer than the server's general write
		// timeout allows a response to wait.
		http.NewResponseController(w).SetWriteDeadline(time.Now().Add(runResponseTimeout))

		resp, err := runner.Do(helper.Request{Op: helper.OpRun, Who: whoFrom(r.Context()), ActionID: id, Password: body.Password})
		state.forget()
		if !helperOK(w, log, resp, err) {
			return
		}
		writeJSON(w, http.StatusOK, RunResponse{Status: resp.Status, DurationMS: resp.DurationMS, UnitState: resp.UnitState, RunsAt: resp.RunsAt})
	})

	// Calling off a scheduled reboot or shutdown.
	mux.HandleFunc("POST /v1/actions/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !known[id] {
			writeError(w, http.StatusNotFound, "not_found", "no such action")
			return
		}
		if !emptyBody(w, r) {
			return
		}
		resp, err := runner.Do(helper.Request{Op: helper.OpCancel, Who: whoFrom(r.Context()), ActionID: id})
		state.forget()
		if !helperOK(w, log, resp, err) {
			return
		}
		writeJSON(w, http.StatusOK, CancelResponse{Status: resp.Status})
	})
}

// emptyBody checks that a request that should carry nothing, or an empty
// JSON object, does. If not, it writes the error.
func emptyBody(w http.ResponseWriter, r *http.Request) bool {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRunBody))
	if t := strings.TrimSpace(string(data)); err != nil || (t != "" && t != "{}") {
		writeError(w, http.StatusBadRequest, "bad_request", "this request takes no body")
		return false
	}
	return true
}

// helperOK reports whether the helper granted the request. If it did not,
// helperOK writes the error response.
func helperOK(w http.ResponseWriter, log *slog.Logger, resp helper.Response, err error) bool {
	if err != nil {
		if errors.Is(err, helper.ErrUnreachable) {
			log.Error("the action helper is not reachable; is tailcoat-helper running?")
		} else {
			log.Error("action helper call failed", "err", err)
		}
		writeError(w, http.StatusServiceUnavailable, "unavailable", "actions are unavailable right now")
		return false
	}
	if resp.OK {
		return true
	}
	status, ok := map[string]int{
		helper.CodeBadRequest:  http.StatusBadRequest,
		helper.CodeForbidden:   http.StatusForbidden,
		helper.CodeNotFound:    http.StatusNotFound,
		helper.CodeConflict:    http.StatusConflict,
		helper.CodeRateLimited: http.StatusTooManyRequests,
		helper.CodeInternal:    http.StatusInternalServerError,
		// Not 401: that is for a server that asks the browser itself
		// to sign in, which this one never does.
		helper.CodePasswordRequired: http.StatusForbidden,
		helper.CodePasswordWrong:    http.StatusForbidden,
	}[resp.Code]
	if !ok {
		// An unknown code from the helper is not passed on.
		writeError(w, http.StatusInternalServerError, "internal", "actions are unavailable")
		return false
	}
	writeError(w, status, resp.Code, resp.Message)
	return false
}
