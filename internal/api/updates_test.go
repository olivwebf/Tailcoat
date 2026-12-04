package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/updates"
)

type fakeUpdates struct {
	st updates.Status
	ok bool
}

func (f fakeUpdates) Current() (updates.Status, bool) { return f.st, f.ok }

func TestUpdates(t *testing.T) {
	at := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	src := fakeUpdates{ok: true, st: updates.Status{Manager: "apt", Pending: 2, Security: 1,
		Packages:       []updates.Package{{Name: "libssl3", Security: true}, {Name: "base-files"}},
		RebootRequired: true, RebootPackages: []string{"linux-base"}, CheckedAt: at, ListsUpdatedAt: &at}}
	h := NewHandler(Sources{System: goodSystem(), Updates: src}, quietLogger())
	var info Info
	json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "updates"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}
	body := strings.TrimSpace(do(t, h, "GET", "/v1/updates").Body.String())
	want := `{"manager":"apt","pending":2,"security":1,"packages":[{"name":"libssl3","security":true},{"name":"base-files","security":false}],"truncated":false,"reboot_required":true,"reboot_packages":["linux-base"],"checked_at":"2026-11-24T12:00:00Z","lists_updated_at":"2026-11-24T12:00:00Z"}`
	if body != want {
		t.Errorf("body = %s", body)
	}
	// Before the first reading: not an empty list, which would read as
	// "nothing to install".
	rec := do(t, NewHandler(Sources{System: goodSystem(), Updates: fakeUpdates{}}, quietLogger()), "GET", "/v1/updates")
	var e errorBody
	json.Unmarshal(rec.Body.Bytes(), &e)
	if rec.Code != http.StatusServiceUnavailable || e.Error.Code != "unavailable" {
		t.Errorf("before the first reading: %d %s", rec.Code, rec.Body)
	}
	if rec := do(t, NewHandler(Sources{System: goodSystem()}, quietLogger()), "GET", "/v1/updates"); rec.Code != http.StatusNotFound {
		t.Errorf("with updates off: %d", rec.Code)
	}
}
