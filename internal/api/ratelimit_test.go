package api

import (
	"net/netip"

	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/tailnet"
)

func TestRateLimiterBucket(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	l := newRateLimiter(10, 40)
	l.now = func() time.Time { return now }

	// A full burst, then nothing.
	for i := 0; i < 40; i++ {
		if !l.allow("a") {
			t.Fatalf("request %d of the burst was refused", i+1)
		}
	}
	if l.allow("a") {
		t.Fatal("request 41 was allowed")
	}
	// Another device is unaffected.
	if !l.allow("b") {
		t.Error("one device's burst used up another's allowance")
	}
	// Half a second buys five requests.
	now = now.Add(500 * time.Millisecond)
	for i := 0; i < 5; i++ {
		if !l.allow("a") {
			t.Fatalf("request %d after half a second was refused", i+1)
		}
	}
	if l.allow("a") {
		t.Error("a sixth request after half a second was allowed")
	}
	// A long rest refills to the burst and no further.
	now = now.Add(time.Hour)
	n := 0
	for l.allow("a") {
		n++
	}
	if n != 40 {
		t.Errorf("after an hour's rest %d requests were allowed, want 40", n)
	}
	// A clock that goes backwards neither refills nor breaks anything.
	now = now.Add(-time.Hour)
	if l.allow("a") {
		t.Error("a request was allowed after the clock went back")
	}
}

func TestRateLimiterForgetsQuietDevices(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	l := newRateLimiter(10, 40)
	l.now = func() time.Time { return now }
	for i := 0; i < 500; i++ {
		l.allow(fmt.Sprintf("d_%d", i))
	}
	now = now.Add(2 * rateLimiterIdle)
	l.allow("d_new")
	if n := len(l.buckets); n != 1 {
		t.Errorf("%d devices remembered after they went quiet, want 1", n)
	}
}

// One device hammering the agent is refused with 429 and does not slow
// another device down.
func TestOneDeviceCannotCrowdOutAnother(t *testing.T) {
	f := newServer(t, Sources{System: goodSystem()})
	greedy := f.client(true)

	limited := 0
	for i := 0; i < requestBurst+20; i++ {
		resp, body, err := f.get(greedy, "/v1/info")
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			limited++
			var e errorBody
			json.Unmarshal(body, &e)
			if e.Error.Code != "rate_limited" || resp.Header.Get("Retry-After") == "" {
				t.Fatalf("429 body %s, Retry-After %q", body, resp.Header.Get("Retry-After"))
			}
		}
	}
	// The burst is 40; a few more may be earned while the loop runs.
	if limited < 10 || limited > 20 {
		t.Errorf("%d of %d requests were limited", limited, requestBurst+20)
	}
	if n := f.reached.Load(); n > int64(requestBurst+10) {
		t.Errorf("%d requests reached the API, more than the burst allows", n)
	}

	// A second device on the tailnet is served at once.
	f.as(tailnet.Peer{IP: netip.MustParseAddr("100.64.0.8"), Login: "bob@example.com", Node: "phone"})
	if resp, _, err := f.get(greedy, "/v1/info"); err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("the second device: %v %v", resp, err)
	}
}

// A body far larger than anything in the protocol is not read.
func TestOversizedBodyIsRefused(t *testing.T) {
	af := newActionFixture(t)
	c := af.client(false)
	big := bytes.Repeat([]byte("a"), maxRequestBody*4)
	resp, _, err := af.post(c, "/v1/actions/restart-web/run", big)
	if err == nil && resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d", resp.StatusCode)
	}
	if len(af.runner.ran()) != 0 || af.helper.called() != 0 {
		t.Error("an oversized request reached the helper")
	}
}
