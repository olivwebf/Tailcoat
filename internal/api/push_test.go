package api

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/push"
	"github.com/olivwebf/tailcoat/internal/tailnet"
)

type fakePushSender struct {
	err  error
	sent []push.Message
	to   []push.Subscription
}

func (f *fakePushSender) Send(_ context.Context, sub push.Subscription, m push.Message) error {
	f.sent, f.to = append(f.sent, m), append(f.to, sub)
	return f.err
}

func pushHandler(t *testing.T, cfg config.Notifications) (http.Handler, *push.Store, *fakePushSender) {
	t.Helper()
	store, err := push.Open("", quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	sender := &fakePushSender{}
	h := NewHandler(Sources{System: goodSystem(), Push: &Push{Config: cfg, Store: store, Sender: sender, Hostname: func() string { return "atlas" }}}, quietLogger())
	return h, store, sender
}

// doFresh is doAs from a device that has made no request before, so that
// a test of many requests is not held to one device's allowance.
var freshDevice int

func doFresh(t *testing.T, h http.Handler, login, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	freshDevice++
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = req.WithContext(tailnet.WithPeer(req.Context(), tailnet.Peer{Login: login, Node: "laptop", ID: fmt.Sprint("n", freshDevice)}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// subscription is the body a browser would send to subscribe.
func subscription(t *testing.T, endpoint string) string {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(PushRequest{Endpoint: endpoint, P256DH: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
		Auth: base64.RawURLEncoding.EncodeToString(make([]byte, 16))})
	return string(body)
}

func TestPushIsAbsentUnlessConfigured(t *testing.T) {
	h := NewHandler(Sources{System: goodSystem()}, quietLogger())
	for _, path := range []string{"/v1/push", "/v1/push/subscribe"} {
		for _, m := range []string{"GET", "POST"} {
			if rec := doAs(t, h, "alice@example.com", m, path, "{}"); rec.Code != http.StatusNotFound {
				t.Errorf("%s %s: %d", m, path, rec.Code)
			}
		}
	}
	var info Info
	json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}
}

func TestPushSubscribeListTestRemove(t *testing.T) {
	h, store, sender := pushHandler(t, config.Notifications{Enabled: true})
	var info Info
	json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "push"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}

	const endpoint = "https://fcm.googleapis.com/fcm/send/abc"
	rec := doAs(t, h, "alice@example.com", "POST", "/v1/push/subscribe", subscription(t, endpoint))
	var changed PushChanged
	if err := json.Unmarshal(rec.Body.Bytes(), &changed); err != nil || rec.Code != http.StatusOK || changed.Status != "subscribed" || changed.ID != push.EndpointID(endpoint) {
		t.Fatalf("subscribe: %d %s", rec.Code, rec.Body)
	}
	if subs := store.List(); len(subs) != 1 || subs[0].Login != "alice@example.com" || subs[0].Node != "laptop" || subs[0].Added.IsZero() {
		t.Fatalf("kept: %+v", subs)
	}

	rec = doAs(t, h, "alice@example.com", "GET", "/v1/push", "")
	var status PushStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil || !status.MayUse || status.PublicKey != store.PublicKey() || len(status.Devices) != 1 ||
		status.Devices[0].ID != changed.ID || status.Devices[0].Login != "alice@example.com" || status.Devices[0].Node != "laptop" {
		t.Fatalf("status: %s", rec.Body)
	}
	// The address to post to and the browser's keys stay on the server.
	for _, secret := range []string{"fcm.googleapis.com", "endpoint", "p256dh", "auth", store.List()[0].P256DH} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Errorf("the list gives away %q: %s", secret, rec.Body)
		}
	}

	rec = doAs(t, h, "alice@example.com", "POST", "/v1/push/devices/"+changed.ID+"/test", "")
	if rec.Code != http.StatusOK || len(sender.sent) != 1 || sender.to[0].Endpoint != endpoint || !strings.HasPrefix(sender.sent[0].Title, "atlas: ") {
		t.Fatalf("test: %d %s, sent %+v", rec.Code, rec.Body, sender.sent)
	}
	// A push service's refusal is passed on, and one that says the
	// browser is gone takes the device off the list.
	sender.err = errors.New("the push service refused the message (403)")
	if rec = doAs(t, h, "alice@example.com", "POST", "/v1/push/devices/"+changed.ID+"/test", "{}"); rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "403") {
		t.Errorf("a refused test: %d %s", rec.Code, rec.Body)
	}
	if len(store.List()) != 1 {
		t.Error("a refused test removed the device")
	}
	sender.err = push.ErrGone
	if rec = doAs(t, h, "alice@example.com", "POST", "/v1/push/devices/"+changed.ID+"/test", ""); rec.Code != http.StatusGone || len(store.List()) != 0 {
		t.Errorf("a test to a browser that is gone: %d, %d left", rec.Code, len(store.List()))
	}

	doAs(t, h, "alice@example.com", "POST", "/v1/push/subscribe", subscription(t, endpoint))
	if rec = doAs(t, h, "alice@example.com", "POST", "/v1/push/devices/"+changed.ID+"/remove", ""); rec.Code != http.StatusOK || len(store.List()) != 0 {
		t.Errorf("remove: %d %s", rec.Code, rec.Body)
	}
	if rec = doAs(t, h, "alice@example.com", "POST", "/v1/push/devices/"+changed.ID+"/remove", ""); rec.Code != http.StatusNotFound {
		t.Errorf("remove again: %d", rec.Code)
	}
}

func TestPushRefusesWhatItShould(t *testing.T) {
	h, store, sender := pushHandler(t, config.Notifications{Enabled: true})
	good := subscription(t, "https://fcm.googleapis.com/fcm/send/abc")
	var req PushRequest
	json.Unmarshal([]byte(good), &req)
	with := func(change func(*PushRequest)) string {
		r := req
		change(&r)
		out, _ := json.Marshal(r)
		return string(out)
	}
	for name, body := range map[string]string{
		"nothing":                      "",
		"not JSON":                     "{",
		"an empty object":              "{}",
		"an extra field":               strings.Replace(good, "{", `{"url":"https://example.com",`, 1),
		"two objects":                  good + good,
		"an array":                     "[" + good + "]",
		"an address elsewhere":         with(func(r *PushRequest) { r.Endpoint = "https://example.com/hook" }),
		"this server":                  with(func(r *PushRequest) { r.Endpoint = "https://127.0.0.1:7443/v1/actions/reboot/run" }),
		"the tailnet":                  with(func(r *PushRequest) { r.Endpoint = "https://100.64.0.5/x" }),
		"plain HTTP":                   with(func(r *PushRequest) { r.Endpoint = "http://fcm.googleapis.com/fcm/send/abc" }),
		"a file":                       with(func(r *PushRequest) { r.Endpoint = "file:///etc/shadow" }),
		"a look-alike host":            with(func(r *PushRequest) { r.Endpoint = "https://fcm.googleapis.com.example.com/x" }),
		"a host behind an @":           with(func(r *PushRequest) { r.Endpoint = "https://fcm.googleapis.com@example.com/x" }),
		"a line break in the address":  with(func(r *PushRequest) { r.Endpoint = "https://fcm.googleapis.com/x\r\nX-Injected: 1" }),
		"no address":                   with(func(r *PushRequest) { r.Endpoint = "" }),
		"a key that is not a key":      with(func(r *PushRequest) { r.P256DH = "AAAA" }),
		"a secret of the wrong length": with(func(r *PushRequest) { r.Auth = "AAAA" }),
		"a very long address":          with(func(r *PushRequest) { r.Endpoint = "https://fcm.googleapis.com/" + strings.Repeat("a", 4000) }),
	} {
		if rec := doFresh(t, h, "alice@example.com", "POST", "/v1/push/subscribe", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if len(store.List()) != 0 {
		t.Errorf("%d subscriptions kept", len(store.List()))
	}

	// A device is named by a fixed form of ID and nothing else.
	for _, id := range []string{"x", "..", "0123456789ABCDEF", "0123456789abcdef0", "0123456789abcde", "%2e%2e", "0123456789abcdeg"} {
		for _, op := range []string{"test", "remove"} {
			if rec := doFresh(t, h, "alice@example.com", "POST", "/v1/push/devices/"+id+"/"+op, ""); rec.Code != http.StatusNotFound {
				t.Errorf("%s %q: %d", op, id, rec.Code)
			}
		}
	}
	// A body where none belongs.
	doFresh(t, h, "alice@example.com", "POST", "/v1/push/subscribe", good)
	id := store.List()[0].ID()
	if rec := doFresh(t, h, "alice@example.com", "POST", "/v1/push/devices/"+id+"/test", `{"title":"hello"}`); rec.Code != http.StatusBadRequest || len(sender.sent) != 0 {
		t.Errorf("a test with a message of the caller's: %d", rec.Code)
	}
	// Reading with the wrong method, or changing with GET.
	for _, c := range [][2]string{{"POST", "/v1/push"}, {"GET", "/v1/push/subscribe"}, {"GET", "/v1/push/devices/" + id + "/remove"}, {"DELETE", "/v1/push/devices/" + id}} {
		if rec := doFresh(t, h, "alice@example.com", c[0], c[1], ""); rec.Code != http.StatusNotFound {
			t.Errorf("%s %s: %d", c[0], c[1], rec.Code)
		}
	}
	if len(store.List()) != 1 {
		t.Error("the device was removed")
	}
}

func TestPushLogins(t *testing.T) {
	h, store, sender := pushHandler(t, config.Notifications{Enabled: true, Logins: []string{"alice@example.com"}})
	body := subscription(t, "https://fcm.googleapis.com/fcm/send/abc")
	doFresh(t, h, "alice@example.com", "POST", "/v1/push/subscribe", body)
	id := store.List()[0].ID()

	// Someone not listed, and a tagged device, learn nothing and change
	// nothing.
	for _, login := range []string{"bob@example.com", ""} {
		rec := doFresh(t, h, login, "GET", "/v1/push", "")
		var status PushStatus
		if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil || status.MayUse || status.PublicKey != "" || len(status.Devices) != 0 {
			t.Errorf("%q sees %s", login, rec.Body)
		}
		for _, c := range [][2]string{{"/v1/push/subscribe", subscription(t, "https://fcm.googleapis.com/fcm/send/bob")},
			{"/v1/push/devices/" + id + "/test", ""}, {"/v1/push/devices/" + id + "/remove", ""}} {
			if rec := doFresh(t, h, login, "POST", c[0], c[1]); rec.Code != http.StatusForbidden {
				t.Errorf("%q %s: %d", login, c[0], rec.Code)
			}
		}
	}
	if len(store.List()) != 1 || len(sender.sent) != 0 {
		t.Errorf("%d devices, %d sent", len(store.List()), len(sender.sent))
	}
}

// One device cannot keep the agent posting to a push service.
func TestPushChangesAreLimited(t *testing.T) {
	h, store, sender := pushHandler(t, config.Notifications{Enabled: true})
	doAs(t, h, "alice@example.com", "POST", "/v1/push/subscribe", subscription(t, "https://fcm.googleapis.com/fcm/send/abc"))
	id := store.List()[0].ID()
	limited := 0
	for i := 0; i < 50; i++ {
		if rec := doAs(t, h, "alice@example.com", "POST", "/v1/push/devices/"+id+"/test", ""); rec.Code == http.StatusTooManyRequests {
			limited++
		}
	}
	if len(sender.sent) > pushChangeBurst || limited < 50-pushChangeBurst {
		t.Errorf("%d tests sent in a burst, %d refused", len(sender.sent), limited)
	}
}
