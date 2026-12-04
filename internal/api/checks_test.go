package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/checks"
)

type fakeChecks []checks.Status

func (f fakeChecks) Current() []checks.Status { return f }

func TestChecks(t *testing.T) {
	at := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	yes, no, days := true, false, 9
	src := fakeChecks{
		{ID: "blog", Label: "Blog answers", Kind: "http", OK: &yes, Detail: "status 200", CheckedAt: &at, DurationMS: 12, Since: &at},
		{ID: "cert", Label: "Site certificate", Kind: "tls", OK: &no, Detail: "the certificate expires in 9 days", CheckedAt: &at, Since: &at, ConsecutiveFailures: 3, DaysLeft: &days},
		{ID: "db", Label: "Postgres", Kind: "tcp"},
	}
	h := NewHandler(Sources{System: goodSystem(), Checks: src}, quietLogger())
	var info Info
	json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "checks"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}
	body := do(t, h, "GET", "/v1/checks").Body.String()
	for _, want := range []string{
		`{"id":"blog","label":"Blog answers","kind":"http","ok":true,"detail":"status 200","checked_at":"2026-11-24T12:00:00Z","duration_ms":12,"since":"2026-11-24T12:00:00Z","consecutive_failures":0}`,
		`{"id":"cert","label":"Site certificate","kind":"tls","ok":false,"detail":"the certificate expires in 9 days","checked_at":"2026-11-24T12:00:00Z","since":"2026-11-24T12:00:00Z","consecutive_failures":3,"days_left":9}`,
		`{"id":"db","label":"Postgres","kind":"tcp","consecutive_failures":0}`,
		`"failing_count":1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %s\n%s", want, body)
		}
	}
	if rec := do(t, NewHandler(Sources{System: goodSystem()}, quietLogger()), "GET", "/v1/checks"); rec.Code != http.StatusNotFound {
		t.Errorf("with no checks: %d", rec.Code)
	}
}
