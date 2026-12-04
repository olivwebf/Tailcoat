package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/helper"
	"github.com/olivwebf/tailcoat/internal/tailnet"
)

// These tests hold the fixes that came out of the security review.

// stuckWriter is a client that has stopped reading: its first write does
// not return until it is released.
type stuckWriter struct {
	header  http.Header
	writing chan struct{}
	release chan struct{}
}

func (s *stuckWriter) Header() http.Header { return s.header }
func (s *stuckWriter) WriteHeader(int)     {}
func (s *stuckWriter) Write(p []byte) (int, error) {
	select {
	case s.writing <- struct{}{}:
	default:
	}
	<-s.release
	return len(p), nil
}

// One device that will not read its answer does not hold the container
// list's lock, and so does not keep every other device waiting.
func TestASlowReaderDoesNotBlockTheContainerList(t *testing.T) {
	h := &containerHelper{resp: helper.Response{OK: true, Containers: []helper.Container{{ID: "0123456789ab", Name: "web", State: "running"}}}}
	mux := http.NewServeMux()
	registerContainers(mux, h, slog.New(slog.NewTextHandler(io.Discard, nil)))
	request := func() *http.Request {
		r := httptest.NewRequest("GET", "/v1/containers", nil)
		return r.WithContext(tailnet.WithPeer(r.Context(), testPeer))
	}

	stuck := &stuckWriter{header: http.Header{}, writing: make(chan struct{}, 1), release: make(chan struct{})}
	stuckDone := make(chan struct{})
	go func() {
		mux.ServeHTTP(stuck, request())
		close(stuckDone)
	}()
	select {
	case <-stuck.writing:
	case <-time.After(3 * time.Second):
		t.Fatal("the first request never began to write")
	}

	// With the first client stuck in its write, a second is served.
	served := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, request())
		served <- rec.Code
	}()
	select {
	case code := <-served:
		if code != http.StatusOK {
			t.Errorf("second request = %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Error("a second device waited behind one that was not reading")
	}
	close(stuck.release)
	<-stuckDone
}

// Only a few log pages are in progress at once, for one device and in all.
func TestLogPagesInProgressAreBounded(t *testing.T) {
	l := &pageLimiter{}
	for i := 0; i < maxPagesPerDevice; i++ {
		if !l.acquire("d_one") {
			t.Fatalf("page %d for one device was refused", i+1)
		}
	}
	if l.acquire("d_one") {
		t.Error("one device was given more pages than its share")
	}
	if !l.acquire("d_two") {
		t.Error("another device was refused because of the first")
	}
	l.release("d_one")
	if !l.acquire("d_one") {
		t.Error("a finished page did not make room")
	}
	// The total, across many devices.
	m := &pageLimiter{}
	got := 0
	for i := 0; i < 100; i++ {
		if m.acquire(string(rune('a'+i%26)) + string(rune('a'+i/26))) {
			got++
		}
	}
	if got != maxPagesTotal {
		t.Errorf("%d pages in progress at once, want %d", got, maxPagesTotal)
	}
	if len(m.perDevice) != maxPagesTotal {
		t.Errorf("the limiter remembers %d devices", len(m.perDevice))
	}
}
