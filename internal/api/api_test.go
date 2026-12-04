package api

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	stdlog "log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/services"
	"github.com/olivwebf/tailcoat/internal/sysinfo"
)

type fakeSystem struct {
	snap sysinfo.Snapshot
	err  error
}

func (f fakeSystem) Snapshot() (sysinfo.Snapshot, error) { return f.snap, f.err }
func (f fakeSystem) Host() (sysinfo.Host, error)         { return f.snap.Host, f.err }

type fakeServices struct {
	statuses []services.Status
	err      error
}

func (f fakeServices) Statuses(context.Context) ([]services.Status, error) {
	return f.statuses, f.err
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func goodSystem() fakeSystem {
	return fakeSystem{snap: sysinfo.Snapshot{
		Time:          time.Date(2026, 11, 24, 12, 30, 0, 0, time.UTC),
		Host:          sysinfo.Host{Hostname: "example-host", OS: "Ubuntu 24.04 LTS", Kernel: "6.8.0-generic", Arch: "amd64"},
		UptimeSeconds: 3600,
		Load:          [3]float64{1, 0.5, 0.25},
		Memory:        sysinfo.Memory{TotalBytes: 1000, AvailableBytes: 400},
		CPU:           &sysinfo.CPU{Cores: 4, UsagePercent: 7.5},
		Disks:         []sysinfo.Disk{{Mount: "/", Device: "/dev/sda2", FS: "ext4", TotalBytes: 100, UsedBytes: 60, AvailableBytes: 35}},
		Network:       []sysinfo.NetIface{{Iface: "eth0", RxBytesPerSec: 10, TxBytesPerSec: 20}},
	}}
}

// systemOnly is a handler with no service source configured.
func systemOnly(sys SystemSource) http.Handler {
	return NewHandler(Sources{System: sys}, quietLogger())
}

func do(t *testing.T, h http.Handler, method, path string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	return rec
}

func TestInfo(t *testing.T) {
	rec := do(t, systemOnly(goodSystem()), "GET", "/v1/info")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q", ct)
	}
	var got Info
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Protocol != 1 || got.Hostname != "example-host" || !reflect.DeepEqual(got.Capabilities, []string{"system"}) {
		t.Errorf("info = %+v", got)
	}
}

// The page reloads when the code it was loaded from is no longer what the
// agent serves, so the agent reports which code that is.
func TestInfoReportsPage(t *testing.T) {
	h := NewHandler(Sources{Page: "abc123", System: goodSystem()}, quietLogger())
	var got map[string]any
	if err := json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["page"] != "abc123" {
		t.Errorf("page = %v", got["page"])
	}
}

func TestSystemFieldNames(t *testing.T) {
	rec := do(t, systemOnly(goodSystem()), "GET", "/v1/system")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	// These names are the API's contract with the page.
	for _, key := range []string{"time", "host", "uptime_seconds", "load", "memory", "cpu", "disks", "network"} {
		if _, ok := got[key]; !ok {
			t.Errorf("missing field %q", key)
		}
	}
	requireKeys(t, "memory", got["memory"], "total_bytes", "available_bytes", "swap_total_bytes", "swap_free_bytes")
	requireKeys(t, "cpu", got["cpu"], "cores", "usage_percent")
	requireKeys(t, "disks[0]", first(got["disks"]), "mount", "device", "fs", "total_bytes", "used_bytes", "available_bytes")
	requireKeys(t, "network[0]", first(got["network"]), "iface", "rx_bytes_per_sec", "tx_bytes_per_sec")
	if got["time"] != "2026-11-24T12:30:00Z" {
		t.Errorf("time = %v", got["time"])
	}
}

func TestSystemOmitsSectionsWithoutReadings(t *testing.T) {
	sys := goodSystem()
	sys.snap.CPU, sys.snap.Disks, sys.snap.Network = nil, nil, nil
	rec := do(t, systemOnly(sys), "GET", "/v1/system")
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"cpu", "disks", "network"} {
		if _, ok := got[key]; ok {
			t.Errorf("field %q should be omitted when there is no reading", key)
		}
	}
}

func TestServices(t *testing.T) {
	since := time.Date(2026, 11, 24, 12, 19, 21, 0, time.UTC)
	svc := fakeServices{statuses: []services.Status{
		{Unit: "apache2.service", Description: "The Apache HTTP Server", LoadState: "loaded", ActiveState: "active", SubState: "running", Since: &since},
		{Unit: "nope.service", LoadState: "not-found", ActiveState: "inactive", SubState: "dead"},
	}}
	h := NewHandler(Sources{System: goodSystem(), Services: svc}, quietLogger())

	rec := do(t, h, "GET", "/v1/services")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var got struct {
		Services []map[string]any `json:"services"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Services) != 2 {
		t.Fatalf("services = %v", got.Services)
	}
	requireKeys(t, "services[0]", got.Services[0], "unit", "description", "load_state", "active_state", "sub_state", "since")
	if got.Services[0]["since"] != "2026-11-24T12:19:21Z" {
		t.Errorf("since = %v", got.Services[0]["since"])
	}
	if _, ok := got.Services[1]["since"]; ok {
		t.Error("since should be omitted for a unit with no state change")
	}

	var info Info
	if err := json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &info); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "services"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}
}

func TestServicesAbsentWhenNotConfigured(t *testing.T) {
	rec := do(t, systemOnly(goodSystem()), "GET", "/v1/services")
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404 when no units are watched", rec.Code)
	}
}

func TestServicesEmptyListIsAnArray(t *testing.T) {
	h := NewHandler(Sources{System: goodSystem(), Services: fakeServices{statuses: []services.Status{}}}, quietLogger())
	rec := do(t, h, "GET", "/v1/services")
	if got := strings.TrimSpace(rec.Body.String()); got != `{"services":[]}` {
		t.Errorf("body = %s", got)
	}
}

func TestUnknownPathAndMethodAreJSONNotFound(t *testing.T) {
	h := NewHandler(Sources{System: goodSystem(), Services: fakeServices{}}, quietLogger())
	cases := []struct{ method, path string }{
		{"GET", "/"},
		{"GET", "/v1/nope"},
		{"POST", "/v1/system"},
		{"DELETE", "/v1/info"},
		{"POST", "/v1/services"},
		{"GET", "/v1/services/apache2.service"},
		{"GET", "/v1/system/../../etc/passwd"},
	}
	for _, c := range cases {
		rec := do(t, h, c.method, c.path)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s: status = %d, want 404", c.method, c.path, rec.Code)
			continue
		}
		var body errorBody
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Errorf("%s %s: body is not JSON: %v", c.method, c.path, err)
			continue
		}
		if body.Error.Code != "not_found" {
			t.Errorf("%s %s: code = %q", c.method, c.path, body.Error.Code)
		}
	}
}

func TestInternalErrorHidesDetail(t *testing.T) {
	detail := "open /proc/meminfo: permission denied"
	h := NewHandler(Sources{
		System:   fakeSystem{err: errors.New(detail)},
		Services: fakeServices{err: errors.New("systemctl show: exit status 1: Failed to connect to bus")},
	}, quietLogger())
	for _, path := range []string{"/v1/info", "/v1/system", "/v1/services"} {
		rec := do(t, h, "GET", path)
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("%s: status = %d", path, rec.Code)
		}
		body := rec.Body.String()
		for _, leak := range []string{"/proc", "permission", "systemctl", "bus", "exit status"} {
			if strings.Contains(body, leak) {
				t.Errorf("%s: response leaks %q: %s", path, leak, body)
			}
		}
	}
}

func requireKeys(t *testing.T, name string, v any, keys ...string) {
	t.Helper()
	m, ok := v.(map[string]any)
	if !ok {
		t.Errorf("%s is not an object: %v", name, v)
		return
	}
	for _, key := range keys {
		if _, ok := m[key]; !ok {
			t.Errorf("%s: missing field %q", name, key)
		}
	}
}

func first(v any) any {
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return nil
	}
	return list[0]
}

// quietStdLogger discards the http.Server's own log lines, which report each
// rejected handshake.
func quietStdLogger() *stdlog.Logger {
	return stdlog.New(io.Discard, "", 0)
}

// encodeCertPEM wraps a DER certificate in PEM.
func encodeCertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// The other servers the page links to come from the config, as they are.
func TestInfoListsOtherServers(t *testing.T) {
	var info map[string]any
	h := NewHandler(Sources{System: goodSystem()}, quietLogger())
	json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &info)
	if _, ok := info["servers"]; ok {
		t.Errorf("with none configured, info has servers: %v", info["servers"])
	}
	h = NewHandler(Sources{System: goodSystem(), Servers: []ServerLink{{Label: "nas", URL: "https://nas.example-name.ts.net:7443"}}}, quietLogger())
	var got Info
	json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &got)
	if len(got.Servers) != 1 || got.Servers[0].Label != "nas" || got.Servers[0].URL != "https://nas.example-name.ts.net:7443" {
		t.Errorf("servers = %+v", got.Servers)
	}
}
