package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/events"
)

func recordedEvents(n int) *events.Log {
	l := events.NewLog()
	at := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	for i := 1; i <= n; i++ {
		l.Add(events.Event{Time: at.Add(time.Duration(i) * time.Minute), Kind: events.KindServiceChanged, Severity: events.Error,
			Unit: fmt.Sprintf("unit%d.service", i), From: "active", To: "failed"})
	}
	return l
}

func getEvents(t *testing.T, h http.Handler, path string) EventList {
	t.Helper()
	rec := do(t, h, "GET", path)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s: status %d: %s", path, rec.Code, rec.Body)
	}
	var list EventList
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	return list
}

func TestEvents(t *testing.T) {
	h := NewHandler(Sources{System: goodSystem(), Events: recordedEvents(120)}, quietLogger())

	var info Info
	json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "events"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}

	// With no cursor: the newest fifty, oldest first.
	list := getEvents(t, h, "/v1/events")
	if len(list.Events) != 50 || list.Events[0].Seq != 71 || list.Events[49].Seq != 120 || list.LatestSeq != 120 || list.OldestSeq != 1 || list.More || len(list.LogID) != 16 {
		t.Errorf("default: %d events, %d to %d, latest %d, more %v", len(list.Events), list.Events[0].Seq, list.Events[len(list.Events)-1].Seq, list.LatestSeq, list.More)
	}
	// Catching up from a cursor, a page at a time.
	seen, after := 0, uint64(100)
	for {
		page := getEvents(t, h, fmt.Sprintf("/v1/events?after=%d&limit=8", after))
		for _, e := range page.Events {
			if e.Seq != after+1 {
				t.Fatalf("event %d came after %d", e.Seq, after)
			}
			after = e.Seq
			seen++
		}
		if !page.More {
			break
		}
	}
	if seen != 20 {
		t.Errorf("paged through %d events, want 20", seen)
	}
	if page := getEvents(t, h, "/v1/events?after=120"); len(page.Events) != 0 || page.LatestSeq != 120 {
		t.Errorf("up to date: %+v", page)
	}

	body := do(t, h, "GET", "/v1/events?limit=1").Body.String()
	for _, want := range []string{`"log_id":"`, `"events":[{"seq":120,"time":"2026-11-24T14:00:00Z","kind":"service.changed","severity":"error","unit":"unit120.service","from":"active","to":"failed"}]`, `"latest_seq":120`, `"oldest_seq":1`, `"more":false`} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %s: %s", want, body)
		}
	}

	// An empty record is an empty array, not null.
	empty := NewHandler(Sources{System: goodSystem(), Events: events.NewLog()}, quietLogger())
	if body := do(t, empty, "GET", "/v1/events").Body.String(); !strings.Contains(body, `"events":[]`) {
		t.Errorf("empty record: %s", body)
	}
}

func TestEventsRejectsBadNumbers(t *testing.T) {
	h := NewHandler(Sources{System: goodSystem(), Events: recordedEvents(3)}, quietLogger())
	for _, path := range []string{
		"/v1/events?after=-1", "/v1/events?after=abc", "/v1/events?after=1.5", "/v1/events?after=99999999999999999999999",
		"/v1/events?limit=0", "/v1/events?limit=201", "/v1/events?limit=-5", "/v1/events?limit=many", "/v1/events?after=1&limit=1e3",
	} {
		rec := do(t, h, "GET", path)
		var e errorBody
		json.Unmarshal(rec.Body.Bytes(), &e)
		if rec.Code != http.StatusBadRequest || e.Error.Code != "bad_request" {
			t.Errorf("%s: %d %q", path, rec.Code, e.Error.Code)
		}
	}
	bare := NewHandler(Sources{System: goodSystem()}, quietLogger())
	if rec := do(t, bare, "GET", "/v1/events"); rec.Code != http.StatusNotFound {
		t.Errorf("with no record kept: %d", rec.Code)
	}
}
