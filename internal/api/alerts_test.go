package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/alerts"
)

type fakeAlerts struct {
	list []alerts.Status
}

func (f fakeAlerts) Current() []alerts.Status { return f.list }

func TestAlerts(t *testing.T) {
	since := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	above, value := 90.0, 93.42
	src := fakeAlerts{
		list: []alerts.Status{
			{ID: "disk", Label: "Disk nearly full", Kind: "disk.used_percent", Above: &above, State: alerts.StateFiring, Since: &since, Value: &value, Subject: "/data"},
			{ID: "web", Label: "Web is down", Kind: "service.not_active", Unit: "web.service", ForSeconds: 60, State: alerts.StateOK, Since: &since, Subject: "web.service"},
			{ID: "backup", Label: "Backup disk", Kind: "disk.used_percent", Above: &above, Mount: "/backup", State: alerts.StateOK, NoData: true},
		},
	}
	h := NewHandler(Sources{System: goodSystem(), Alerts: src}, quietLogger())

	var info Info
	json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "alerts"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}
	rec := do(t, h, "GET", "/v1/alerts")
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		`{"id":"disk","label":"Disk nearly full","kind":"disk.used_percent","above":90,"for_seconds":0,"state":"firing","since":"2026-11-24T12:00:00Z","value":93.42,"subject":"/data","no_data":false}`,
		`{"id":"web","label":"Web is down","kind":"service.not_active","unit":"web.service","for_seconds":60,"state":"ok","since":"2026-11-24T12:00:00Z","subject":"web.service","no_data":false}`,
		`{"id":"backup","label":"Backup disk","kind":"disk.used_percent","above":90,"mount":"/backup","for_seconds":0,"state":"ok","no_data":true}`,
		`"firing_count":1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %s\n%s", want, body)
		}
	}
	// Alerts are sent nowhere, and the response says nothing of it.
	if strings.Contains(body, "notify") {
		t.Errorf("the response mentions notify: %s", body)
	}
	bare := NewHandler(Sources{System: goodSystem()}, quietLogger())
	if rec := do(t, bare, "GET", "/v1/alerts"); rec.Code != http.StatusNotFound {
		t.Errorf("with no rules: %d", rec.Code)
	}
}
