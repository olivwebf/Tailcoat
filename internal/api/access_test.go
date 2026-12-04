package api

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/olivwebf/tailcoat/internal/actions"
	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/helper"
	"github.com/olivwebf/tailcoat/internal/tailnet"
)

func TestAccessTurnsAwayEveryoneNotNamed(t *testing.T) {
	var logged bytes.Buffer
	served := 0
	a := config.Access{View: []string{"alice@example.com"}}
	h := Access(a.MayView, slog.New(slog.NewTextHandler(&logged, nil)), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served++
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, path := range []string{"/", "/static/app.js", "/sw.js", "/v1/info", "/v1/actions/reboot/run", "/v1/logs/x/download"} {
		for _, method := range []string{"GET", "POST"} {
			if rec := doAs(t, h, "alice@example.com", method, path, ""); rec.Code != http.StatusNoContent {
				t.Errorf("the named account, %s %s: %d", method, path, rec.Code)
			}
			for _, login := range []string{"bob@example.com", "", "alice@example.com.evil.example"} {
				rec := doAs(t, h, login, method, path, "")
				if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "may not use this page") ||
					rec.Header().Get("Cache-Control") != "no-store" {
					t.Errorf("%q, %s %s: %d %s", login, method, path, rec.Code, rec.Body)
				}
			}
		}
	}
	if served != 12 {
		t.Errorf("served %d requests, want the named account's 12", served)
	}
	// A request the gate did not identify is not served either.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusForbidden {
		t.Errorf("a request from nobody: %d", rec.Code)
	}
	// The log says who was turned away, once each, not once a request.
	if n := strings.Count(logged.String(), "turned away"); n != 4 {
		t.Errorf("%d log lines for 4 strangers:\n%s", n, logged.String())
	}
	if !strings.Contains(logged.String(), "login=bob@example.com") {
		t.Errorf("the log does not say who: %s", logged.String())
	}
}

// The log of those turned away stays a fixed size however many there are.
func TestAccessLogIsBounded(t *testing.T) {
	var logged bytes.Buffer
	h := Access(func(string) bool { return false }, slog.New(slog.NewTextHandler(&logged, nil)), http.NotFoundHandler())
	for i := 0; i < 3*maxRefusedLogged; i++ {
		req := httptest.NewRequest("GET", "/", nil)
		req = req.WithContext(tailnet.WithPeer(req.Context(), tailnet.Peer{Login: "x@example.com", Node: strings.Repeat("n", i)}))
		h.ServeHTTP(httptest.NewRecorder(), req)
	}
	if n := strings.Count(logged.String(), "turned away"); n != 3*maxRefusedLogged {
		t.Errorf("%d lines for %d different devices", n, 3*maxRefusedLogged)
	}
}

// The page is told whether its account may run actions. A run by one that
// may not still goes to the helper, which refuses and records it.
func TestActionsSayWhoMayRun(t *testing.T) {
	runner := &recordingHelper{resp: helper.Response{Code: helper.CodeForbidden, Message: "this account may not run actions on this server"}}
	a := config.Access{Actions: []string{"alice@example.com"}}
	h := NewHandler(Sources{System: goodSystem(), Helper: runner, MayRun: a.MayAct,
		Actions: []actions.Info{{ID: "restart-web", Label: "Restart web", Kind: config.KindRestart}}}, quietLogger())
	for login, want := range map[string]bool{"alice@example.com": true, "bob@example.com": false, "": false} {
		var list ActionList
		rec := doAs(t, h, login, "GET", "/v1/actions", "")
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || list.MayRun != want || len(list.Actions) != 1 {
			t.Errorf("%q: %s", login, rec.Body)
		}
	}
	runner.got = nil
	rec := doAs(t, h, "bob@example.com", "POST", "/v1/actions/restart-web/run", "")
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "may not run actions") {
		t.Errorf("a run by another account: %d %s", rec.Code, rec.Body)
	}
	if len(runner.got) != 1 || runner.got[0].Op != helper.OpRun || runner.got[0].Who.Login != "bob@example.com" {
		t.Errorf("the helper was asked %+v", runner.got)
	}

	// With no list, everyone may, as before.
	open := NewHandler(Sources{System: goodSystem(), Helper: runner,
		Actions: []actions.Info{{ID: "restart-web", Label: "Restart web", Kind: config.KindRestart}}}, quietLogger())
	var list ActionList
	json.Unmarshal(doAs(t, open, "", "GET", "/v1/actions", "").Body.Bytes(), &list)
	if !list.MayRun {
		t.Error("with no list, a device was told it may not run actions")
	}
}
