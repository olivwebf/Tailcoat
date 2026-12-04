package api

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/processes"
)

type fakeProcesses struct {
	list  processes.List
	calls int
}

func (f *fakeProcesses) Current(context.Context) processes.List { f.calls++; return f.list }

func TestProcesses(t *testing.T) {
	at := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	p := processes.Process{PID: 812, Name: "mysqld", User: "mysql", Unit: "mysql.service", CPUPercent: 143.2, MemoryBytes: 860160000, StartedAt: &at}
	src := &fakeProcesses{list: processes.List{ByCPU: []processes.Process{p}, ByMemory: []processes.Process{p}, Total: 187, IntervalMS: 2000, Known: true}}
	h := NewHandler(Sources{System: goodSystem(), Processes: src}, quietLogger())

	var info Info
	json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "processes"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}
	entry := `{"pid":812,"name":"mysqld","user":"mysql","unit":"mysql.service","cpu_percent":143.2,"memory_bytes":860160000,"started_at":"2026-11-20T08:00:00Z"}`
	want := `{"by_cpu":[` + entry + `],"by_memory":[` + entry + `],"total":187,"interval_ms":2000,"processes_known":true,"truncated":false}`
	// A query changes nothing: there is nothing to ask for.
	for _, path := range []string{"/v1/processes", "/v1/processes?limit=100000&sort=pid&pid=1&signal=9&cmdline=1"} {
		if body := strings.TrimSpace(do(t, h, "GET", path).Body.String()); body != want {
			t.Errorf("%s: %s", path, body)
		}
	}
	// It is a view. Nothing under it does anything to a process.
	calls := src.calls
	for _, try := range [][2]string{{"POST", "/v1/processes"}, {"DELETE", "/v1/processes"}, {"DELETE", "/v1/processes/812"},
		{"POST", "/v1/processes/812/kill"}, {"POST", "/v1/processes/812/signal"}, {"GET", "/v1/processes/812"}, {"GET", "/v1/processes/812/cmdline"}} {
		rec := do(t, h, try[0], try[1])
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: %d", try[0], try[1], rec.Code)
		}
	}
	if src.calls != calls {
		t.Error("a refused request reached the reader")
	}
	if rec := do(t, NewHandler(Sources{System: goodSystem()}, quietLogger()), "GET", "/v1/processes"); rec.Code != http.StatusNotFound {
		t.Errorf("with processes off: %d", rec.Code)
	}
}
