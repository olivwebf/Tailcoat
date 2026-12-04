package api

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/logs"
)

// logFixture is a log file on disk and the sources built from it.
type logFixture struct {
	t    *testing.T
	path string
	set  *logs.Set
}

func newLogFixture(t *testing.T, content string) *logFixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.log")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	set := logs.NewSet([]config.Log{
		{ID: "app", Label: "App log", Path: path},
		{ID: "myapp", Label: "My app", JournalUnit: "myapp.service"},
	}, nil)
	return &logFixture{t: t, path: path, set: set}
}

func (f *logFixture) handler() http.Handler {
	return NewHandler(Sources{System: goodSystem(), Logs: f.set}, quietLogger())
}

func (f *logFixture) append(s string) {
	f.t.Helper()
	file, err := os.OpenFile(f.path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteString(s); err != nil {
		f.t.Fatal(err)
	}
}

func decodePage(t *testing.T, rec *httptest.ResponseRecorder) logs.Page {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	var page logs.Page
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	return page
}

func lineTexts(page logs.Page) string {
	var out []string
	for _, l := range page.Lines {
		out = append(out, l.Text)
	}
	return strings.Join(out, "|")
}

func TestLogListAndCapability(t *testing.T) {
	f := newLogFixture(t, "a\n")
	h := f.handler()

	var list LogList
	rec := do(t, h, "GET", "/v1/logs")
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("status %d, %v", rec.Code, err)
	}
	want := []logs.Info{{ID: "app", Label: "App log", Kind: "file"}, {ID: "myapp", Label: "My app", Kind: "journal"}}
	if !reflect.DeepEqual(list.Logs, want) {
		t.Errorf("logs = %+v", list.Logs)
	}
	// The list must not reveal where a log lives.
	if body := rec.Body.String(); strings.Contains(body, f.path) || strings.Contains(body, "myapp.service") {
		t.Errorf("the list leaks a path or unit name: %s", body)
	}

	var info Info
	json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "logs"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}

	// With no logs configured the endpoints do not exist.
	bare := systemOnly(goodSystem())
	for _, path := range []string{"/v1/logs", "/v1/logs/app", "/v1/logs/app/stream"} {
		if rec := do(t, bare, "GET", path); rec.Code != http.StatusNotFound {
			t.Errorf("%s with no logs configured: %d", path, rec.Code)
		}
	}
}

func TestLogPage(t *testing.T) {
	var content strings.Builder
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&content, "line %d\n", i)
	}
	f := newLogFixture(t, content.String())
	h := f.handler()

	page := decodePage(t, do(t, h, "GET", "/v1/logs/app?limit=3"))
	if got := lineTexts(page); got != "line 8|line 9|line 10" {
		t.Errorf("lines = %s", got)
	}
	if page.Tail == "" || page.NextBefore == "" {
		t.Errorf("page = %+v", page)
	}
	older := decodePage(t, do(t, h, "GET", "/v1/logs/app?limit=3&before="+page.NextBefore))
	if got := lineTexts(older); got != "line 5|line 6|line 7" {
		t.Errorf("older lines = %s", got)
	}

	// The JSON field names are the API's contract with the page.
	var raw map[string]any
	json.Unmarshal(do(t, h, "GET", "/v1/logs/app?limit=1").Body.Bytes(), &raw)
	requireKeys(t, "page", raw, "lines", "next_before", "tail")
	requireKeys(t, "line", first(raw["lines"]), "cursor", "text")
}

func TestLogPageErrors(t *testing.T) {
	f := newLogFixture(t, "a\nb\nc\n")
	h := f.handler()
	page := decodePage(t, do(t, h, "GET", "/v1/logs/app?limit=1"))

	cases := []struct {
		name, path string
		status     int
		code       string
	}{
		{"unknown id", "/v1/logs/nope", 404, "not_found"},
		{"id is a path", "/v1/logs/..%2F..%2Fetc%2Fpasswd", 404, "not_found"},
		{"id is the file path", "/v1/logs/" + strings.ReplaceAll(f.path, "/", "%2F"), 404, "not_found"},
		{"limit not a number", "/v1/logs/app?limit=ten", 400, "bad_request"},
		{"limit zero", "/v1/logs/app?limit=0", 400, "bad_request"},
		{"limit negative", "/v1/logs/app?limit=-1", 400, "bad_request"},
		{"cursor garbage", "/v1/logs/app?before=xyz", 400, "bad_request"},
		{"cursor is a path", "/v1/logs/app?before=%2Fetc%2Fpasswd", 400, "bad_request"},
		{"cursor huge", "/v1/logs/app?before=" + strings.Repeat("a", maxCursorLen+1), 400, "bad_request"},
		{"journal cursor on a file", "/v1/logs/app?before=j_aGVsbG8", 400, "bad_request"},
	}
	for _, c := range cases {
		rec := do(t, h, "GET", c.path)
		var body errorBody
		json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != c.status || body.Error.Code != c.code {
			t.Errorf("%s: %d %q, want %d %q", c.name, rec.Code, body.Error.Code, c.status, c.code)
		}
		if strings.Contains(rec.Body.String(), f.path) {
			t.Errorf("%s: the error leaks the log's path", c.name)
		}
	}

	// A huge limit is not an error: it is capped.
	if rec := do(t, h, "GET", "/v1/logs/app?limit=999999999"); rec.Code != http.StatusOK {
		t.Errorf("huge limit: %d", rec.Code)
	}

	// Rotated: an old cursor is a conflict, so the client knows to start over.
	os.Rename(f.path, f.path+".1")
	os.WriteFile(f.path, []byte("new\n"), 0o644)
	rec := do(t, h, "GET", "/v1/logs/app?before="+page.Lines[0].Cursor)
	if rec.Code != http.StatusConflict {
		t.Errorf("stale cursor: %d %s", rec.Code, rec.Body.String())
	}

	// Gone: unavailable, with no detail.
	os.Remove(f.path)
	rec = do(t, h, "GET", "/v1/logs/app")
	var body errorBody
	json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusServiceUnavailable || body.Error.Code != "unavailable" {
		t.Errorf("missing file: %d %s", rec.Code, rec.Body.String())
	}
	if s := rec.Body.String(); strings.Contains(s, f.path) || strings.Contains(s, "no such file") {
		t.Errorf("the error leaks detail: %s", s)
	}
}

// sseEvent is one parsed Server-Sent Event.
type sseEvent struct {
	Kind, ID, Data string
}

// readSSE parses a stream in the background.
func readSSE(body io.Reader) <-chan sseEvent {
	out := make(chan sseEvent, 100)
	go func() {
		defer close(out)
		var ev sseEvent
		sc := bufio.NewScanner(body)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				if ev.Kind != "" {
					out <- ev
				}
				ev = sseEvent{}
			case strings.HasPrefix(line, ":"):
				out <- sseEvent{Kind: "comment", Data: strings.TrimSpace(line[1:])}
			case strings.HasPrefix(line, "event: "):
				ev.Kind = line[len("event: "):]
			case strings.HasPrefix(line, "id: "):
				ev.ID = line[len("id: "):]
			case strings.HasPrefix(line, "data: "):
				ev.Data = line[len("data: "):]
			}
		}
	}()
	return out
}

// next returns the next event that is not a comment.
func nextEvent(t *testing.T, events <-chan sseEvent) sseEvent {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatal("the stream ended")
			}
			if ev.Kind != "comment" {
				return ev
			}
		case <-deadline:
			t.Fatal("no event arrived")
		}
	}
}

func openStream(t *testing.T, client *http.Client, url string) (*http.Response, <-chan sseEvent) {
	t.Helper()
	resp, err := client.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp, readSSE(resp.Body)
}

func TestLogStream(t *testing.T) {
	f := newLogFixture(t, "old 1\nold 2\n")
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)

	page := decodePage(t, do(t, f.handler(), "GET", "/v1/logs/app"))
	// Written after the page was read and before the stream opens: the
	// tail cursor must carry it over.
	f.append("between\n")

	resp, events := openStream(t, srv.Client(), srv.URL+"/v1/logs/app/stream?after="+page.Tail)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("status %d, content type %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	ev := nextEvent(t, events)
	var line logs.Line
	if err := json.Unmarshal([]byte(ev.Data), &line); err != nil || ev.Kind != "line" || line.Text != "between" {
		t.Fatalf("first event = %+v", ev)
	}
	if ev.ID == "" || line.Cursor == "" {
		t.Errorf("event has no resume id or cursor: %+v", ev)
	}

	f.append("live with \"quotes\" and a tab\there\n")
	ev = nextEvent(t, events)
	json.Unmarshal([]byte(ev.Data), &line)
	if line.Text != "live with \"quotes\" and a tab\there" {
		t.Errorf("text = %q", line.Text)
	}
	if strings.ContainsAny(ev.Data, "\n\r") {
		t.Error("event data spans more than one line")
	}
	resumeFrom := ev.ID

	// Rotation shows up as a reset, then lines from the new file.
	os.Rename(f.path, f.path+".1")
	os.WriteFile(f.path, []byte("after rotation\n"), 0o644)
	if ev = nextEvent(t, events); ev.Kind != "reset" {
		t.Fatalf("event = %+v, want reset", ev)
	}
	ev = nextEvent(t, events)
	json.Unmarshal([]byte(ev.Data), &line)
	if ev.Kind != "line" || line.Text != "after rotation" {
		t.Errorf("event = %+v", ev)
	}

	// Reconnecting with Last-Event-ID from before the rotation: the cursor
	// is stale, so the stream resets and starts the new file from the top.
	req, _ := http.NewRequest("GET", srv.URL+"/v1/logs/app/stream", nil)
	req.Header.Set("Last-Event-ID", resumeFrom)
	resp2, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	events2 := readSSE(resp2.Body)
	if ev = nextEvent(t, events2); ev.Kind != "reset" {
		t.Errorf("reconnect: first event = %+v, want reset", ev)
	}
}

func TestLogStreamErrors(t *testing.T) {
	f := newLogFixture(t, "a\n")
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)

	if resp, _ := openStream(t, srv.Client(), srv.URL+"/v1/logs/nope/stream"); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown log: %d", resp.StatusCode)
	}

	// A bad cursor is only discovered once the stream has started, so it
	// arrives as a final error event.
	_, events := openStream(t, srv.Client(), srv.URL+"/v1/logs/app/stream?after=garbage")
	ev := nextEvent(t, events)
	if ev.Kind != "error" || !strings.Contains(ev.Data, "bad_request") {
		t.Errorf("event = %+v", ev)
	}
	if _, open := <-events; open {
		t.Error("the stream stayed open after an error event")
	}

	os.Remove(f.path)
	_, events = openStream(t, srv.Client(), srv.URL+"/v1/logs/app/stream")
	ev = nextEvent(t, events)
	if ev.Kind != "error" || !strings.Contains(ev.Data, "unavailable") || strings.Contains(ev.Data, f.path) {
		t.Errorf("event = %+v", ev)
	}
}

func TestLogStreamHeartbeat(t *testing.T) {
	// Restored by a cleanup, not a defer: cleanups run last-registered
	// first, so this one runs after the server below has shut down and
	// its handlers, which read the setting, have returned.
	old := streamHeartbeat
	streamHeartbeat = 30 * time.Millisecond
	t.Cleanup(func() { streamHeartbeat = old })

	f := newLogFixture(t, "a\n")
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	_, events := openStream(t, srv.Client(), srv.URL+"/v1/logs/app/stream")

	seen := 0
	deadline := time.After(3 * time.Second)
	for seen < 2 {
		select {
		case ev := <-events:
			if ev.Kind == "comment" && ev.Data == "keep-alive" {
				seen++
			}
		case <-deadline:
			t.Fatalf("saw %d keep-alive comments on an idle stream", seen)
		}
	}
}

func TestLogStreamLimit(t *testing.T) {
	f := newLogFixture(t, "a\n")
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)

	for i := 0; i < maxStreamsPerDevice; i++ {
		resp, events := openStream(t, srv.Client(), srv.URL+"/v1/logs/app/stream")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("stream %d: %d", i+1, resp.StatusCode)
		}
		<-events // the "stream open" comment: the stream is established
	}
	resp, err := srv.Client().Get(srv.URL + "/v1/logs/app/stream")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("stream beyond the limit: %d", resp.StatusCode)
	}
	// Ordinary requests are unaffected.
	if rec := do(t, f.handler(), "GET", "/v1/logs/app"); rec.Code != http.StatusOK {
		t.Errorf("page while streams are open: %d", rec.Code)
	}
}

func TestStreamLimiterReleases(t *testing.T) {
	l := &streamLimiter{}
	for i := 0; i < maxStreamsPerDevice; i++ {
		if !l.acquire("d_a") {
			t.Fatalf("acquire %d refused", i+1)
		}
	}
	if l.acquire("d_a") {
		t.Error("per-device limit not enforced")
	}
	if !l.acquire("d_b") {
		t.Error("one device's streams blocked another device")
	}
	l.release("d_a")
	if !l.acquire("d_a") {
		t.Error("a released slot could not be reused")
	}
	for i := 0; l.acquire(fmt.Sprintf("d_%d", i)); i++ {
		if i > maxStreamsTotal {
			t.Fatal("total limit not enforced")
		}
	}
	if l.total != maxStreamsTotal {
		t.Errorf("total = %d, want %d", l.total, maxStreamsTotal)
	}
}

// The agent's server has a write timeout, which suits ordinary requests and
// would kill a stream. A stream must outlive it, including across a quiet
// spell much longer than the timeout, over both HTTP versions.
func TestStreamOutlivesTheServerWriteTimeout(t *testing.T) {
	oldHB, oldWT := streamHeartbeat, streamWriteTimeout
	streamHeartbeat, streamWriteTimeout = 100*time.Millisecond, 100*time.Millisecond
	fixtureWriteTimeout = 300 * time.Millisecond
	t.Cleanup(func() { // after the servers have shut down; see TestLogStreamHeartbeat
		streamHeartbeat, streamWriteTimeout = oldHB, oldWT
		fixtureWriteTimeout = 0
	})

	lf := newLogFixture(t, "a\n")
	for _, http2 := range []bool{false, true} {
		f := newServer(t, Sources{System: goodSystem(), Logs: lf.set})
		client := f.client(http2)
		client.Timeout = 0
		tail := decodePage(t, do(t, lf.handler(), "GET", "/v1/logs/app")).Tail

		resp, err := client.Get("https://" + f.addr + "/v1/logs/app/stream?after=" + tail)
		if err != nil {
			t.Fatalf("http2=%v: %v", http2, err)
		}
		defer resp.Body.Close()
		events := readSSE(resp.Body)

		// Quiet for five times the server's write timeout.
		time.Sleep(1500 * time.Millisecond)
		marker := fmt.Sprintf("after the quiet spell, http2=%v", http2)
		lf.append(marker + "\n")

		deadline := time.After(4 * time.Second)
		for got := false; !got; {
			select {
			case ev, ok := <-events:
				if !ok {
					t.Fatalf("http2=%v: the stream was cut off during a quiet spell", http2)
				}
				got = ev.Kind == "line" && strings.Contains(ev.Data, marker)
			case <-deadline:
				t.Fatalf("http2=%v: the line written after the quiet spell never arrived", http2)
			}
		}
	}
}

// A stream is one long request. Revoking its device must end it.
func TestRevocationEndsAnOpenStream(t *testing.T) {
	old := streamRecheck
	streamRecheck = 30 * time.Millisecond
	t.Cleanup(func() { streamRecheck = old }) // after the servers have shut down

	lf := newLogFixture(t, "a\n")
	for _, http2 := range []bool{false, true} {
		f := newServer(t, Sources{System: goodSystem(), Logs: lf.set})
		client := f.client(http2)
		client.Timeout = 0

		// Follow from a known position. Without one the stream starts
		// at the end of the file as it finds it, which may already be
		// past the line written below.
		tail := decodePage(t, do(t, lf.handler(), "GET", "/v1/logs/app")).Tail

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+f.addr+"/v1/logs/app/stream?after="+tail, nil)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("http2=%v: %v", http2, err)
		}
		defer resp.Body.Close()
		events := readSSE(resp.Body)

		lf.append("while on the tailnet\n")
		ev := nextEvent(t, events)
		if ev.Kind != "line" || !strings.Contains(ev.Data, "while on the tailnet") {
			t.Fatalf("http2=%v: event = %+v", http2, ev)
		}

		f.left.Store(true)

		ended := make(chan struct{})
		go func() {
			for range events {
			}
			close(ended)
		}()
		select {
		case <-ended:
		case <-time.After(3 * time.Second):
			t.Fatalf("http2=%v: the stream stayed open after its device left the tailnet", http2)
		}
	}
}

func TestLogDownload(t *testing.T) {
	var content strings.Builder
	for i := 1; i <= 2500; i++ {
		fmt.Fprintf(&content, "line %d\n", i)
	}
	f := newLogFixture(t, content.String())
	h := f.handler()

	rec := do(t, h, "GET", "/v1/logs/app/download")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", rec.Code, rec.Body.String())
	}
	// Every line, oldest first, across more pages than one.
	if rec.Body.String() != content.String() {
		got := strings.Split(rec.Body.String(), "\n")
		t.Errorf("%d lines, first %q, last %q", len(got)-1, got[0], got[len(got)-2])
	}
	head := rec.Header()
	if ct := head.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q", ct)
	}
	if !regexp.MustCompile(`^attachment; filename="app-\d{8}-\d{6}\.log"$`).MatchString(head.Get("Content-Disposition")) {
		t.Errorf("Content-Disposition = %q", head.Get("Content-Disposition"))
	}
	if head.Get("X-Content-Type-Options") != "nosniff" || head.Get("Cache-Control") != "no-store" {
		t.Errorf("headers = %v", head)
	}

	// A log is named by its ID and nothing else.
	for _, path := range []string{"/v1/logs/nope/download", "/v1/logs/..%2Fapp.log/download", "/v1/logs/%2Fetc%2Fpasswd/download"} {
		if rec := do(t, h, "GET", path); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
	if rec := do(t, h, "POST", "/v1/logs/app/download"); rec.Code == http.StatusOK {
		t.Errorf("POST: %d", rec.Code)
	}
	// A log that cannot be read is an error, not an empty file.
	os.Remove(f.path)
	if rec := do(t, h, "GET", "/v1/logs/app/download"); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Content-Disposition") != "" {
		t.Errorf("unreadable: %d %v", rec.Code, rec.Header())
	}
}

// Another site can send a browser to an address, but not make it save a log.
func TestLogDownloadOnlyFromThePage(t *testing.T) {
	f := newLogFixture(t, "one\ntwo\n")
	h := f.handler()
	for site, want := range map[string]int{"": 200, "same-origin": 200, "none": 200, "cross-site": 403, "same-site": 403} {
		req := httptest.NewRequest("GET", "/v1/logs/app/download", nil)
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
			req.Header.Set("Sec-Fetch-Mode", "navigate")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("Sec-Fetch-Site %q: %d, want %d", site, rec.Code, want)
		}
	}
}

// A download stops at its limits and keeps the newest lines. One line of
// the log is one line of the file, whatever the line holds.
func TestLogDownloadIsBounded(t *testing.T) {
	var content strings.Builder
	for i := 1; i <= maxDownloadLines+500; i++ {
		fmt.Fprintf(&content, "line %d\n", i)
	}
	f := newLogFixture(t, content.String())
	rec := do(t, f.handler(), "GET", "/v1/logs/app/download")
	got := strings.Split(strings.TrimSuffix(rec.Body.String(), "\n"), "\n")
	if len(got) != maxDownloadLines || got[0] != "line 501" || got[len(got)-1] != fmt.Sprintf("line %d", maxDownloadLines+500) {
		t.Errorf("%d lines, first %q, last %q", len(got), got[0], got[len(got)-1])
	}

	when := time.Date(2026, 12, 4, 13, 0, 0, 0, time.UTC)
	text, err := downloadText(context.Background(), onePage{{Time: &when, Text: "a\rb\nc"}, {Text: "plain"}})
	if err != nil || string(text) != "2026-12-04T13:00:00.000Z a b c\nplain\n" {
		t.Errorf("text = %q, %v", text, err)
	}
}

// onePage is a log that is a single page of lines.
type onePage []logs.Line

func (p onePage) Info() logs.Info { return logs.Info{ID: "x"} }
func (p onePage) Page(context.Context, int, string) (logs.Page, error) {
	return logs.Page{Lines: p}, nil
}
func (p onePage) Follow(context.Context, string, func(logs.Event) error) error { return nil }
