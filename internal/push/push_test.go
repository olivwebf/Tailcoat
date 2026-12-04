package push

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func dec(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The worked example in RFC 8291, section 5 and appendix A.
func TestEncryptMatchesTheStandardsExample(t *testing.T) {
	priv, err := ecdh.P256().NewPrivateKey(dec(t, "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := encrypt([]byte("When I grow up, I want to be a watermelon"),
		dec(t, "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"),
		dec(t, "BTBZMqHH6r4Tts7J_aSIgg"), priv, dec(t, "DGv6ra1nlYgDCS1FRnbzlw"))
	if err != nil {
		t.Fatal(err)
	}
	want := "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27ml" +
		"mlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPT" +
		"pK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
	if b64.EncodeToString(got) != want {
		t.Errorf("got  %s\nwant %s", b64.EncodeToString(got), want)
	}
}

func TestEncryptRefusesWhatItCannotUse(t *testing.T) {
	ua, _ := ecdh.P256().GenerateKey(rand.Reader)
	pub, auth := ua.PublicKey().Bytes(), make([]byte, authLen)
	if _, err := Encrypt(make([]byte, MaxPayload), pub, auth); err != nil {
		t.Errorf("the longest message: %v", err)
	}
	if _, err := Encrypt(make([]byte, MaxPayload+1), pub, auth); err == nil {
		t.Error("a message that does not fit in one record was encrypted")
	}
	notOnCurve := append([]byte{4}, make([]byte, 64)...)
	for name, key := range map[string][]byte{"empty": nil, "short": pub[:64], "compressed": append([]byte{2}, pub[1:33]...), "not on the curve": notOnCurve} {
		if _, err := Encrypt([]byte("x"), key, auth); err == nil {
			t.Errorf("%s public key: accepted", name)
		}
	}
	if _, err := Encrypt([]byte("x"), pub, auth[:15]); err == nil {
		t.Error("a short authentication secret was accepted")
	}
	a, _ := Encrypt([]byte("x"), pub, auth)
	b, _ := Encrypt([]byte("x"), pub, auth)
	if bytes.Equal(a, b) {
		t.Error("the same message was encrypted the same way twice")
	}
}

func TestAuthorization(t *testing.T) {
	store, err := Open("", quiet())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	got, err := authorization(store.key, "https://fcm.googleapis.com", Subject, now)
	if err != nil {
		t.Fatal(err)
	}
	rest, ok := strings.CutPrefix(got, "vapid t=")
	token, key, ok2 := strings.Cut(rest, ", k=")
	if !ok || !ok2 || key != store.PublicKey() {
		t.Fatalf("header = %q", got)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	var head struct{ Typ, Alg string }
	var claims struct {
		Aud, Sub string
		Exp      int64
	}
	if json.Unmarshal(dec(t, parts[0]), &head) != nil || head.Typ != "JWT" || head.Alg != "ES256" {
		t.Errorf("header = %s", dec(t, parts[0]))
	}
	if json.Unmarshal(dec(t, parts[1]), &claims) != nil || claims.Aud != "https://fcm.googleapis.com" || claims.Sub != Subject {
		t.Errorf("claims = %s", dec(t, parts[1]))
	}
	// Push services refuse a statement good for more than a day.
	if d := time.Unix(claims.Exp, 0).Sub(now); d <= 0 || d > 24*time.Hour {
		t.Errorf("good for %v", d)
	}
	sig := dec(t, parts[2])
	if len(sig) != 64 {
		t.Fatalf("signature is %d bytes", len(sig))
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(&store.key.PublicKey, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Error("the signature does not verify")
	}
	if pub := dec(t, key); len(pub) != keyLen || pub[0] != 4 {
		t.Errorf("public key is %d bytes", len(pub))
	}
}

func TestCheckEndpoint(t *testing.T) {
	good := map[string]string{
		"https://fcm.googleapis.com/fcm/send/abc:DEF_ghi-123":                  "https://fcm.googleapis.com",
		"https://fcm.googleapis.com:443/wp/abc":                                "https://fcm.googleapis.com",
		"https://updates.push.services.mozilla.com/wpush/v2/gAAAA":             "https://updates.push.services.mozilla.com",
		"https://web.push.apple.com/QOabc":                                     "https://web.push.apple.com",
		"https://api.push.apple.com/3/device/x":                                "https://api.push.apple.com",
		"https://wns2-by3p.notify.windows.com/w/?token=BQYAAAD%2f":             "https://wns2-by3p.notify.windows.com",
		"https://updates-autopush.stage.push.services.mozilla.com/x":           "https://updates-autopush.stage.push.services.mozilla.com",
		"https://fcm.googleapis.com/" + strings.Repeat("a", MaxEndpointLen-27): "https://fcm.googleapis.com",
	}
	for in, want := range good {
		if got, err := CheckEndpoint(in); err != nil || got != want {
			t.Errorf("%.60s: %q, %v", in, got, err)
		}
	}
	bad := []string{
		"",
		"http://fcm.googleapis.com/fcm/send/x",
		"https://fcm.googleapis.com:8443/x",
		"https://fcm.googleapis.com:80/x",
		"https://127.0.0.1/x",
		"https://localhost/x",
		"https://100.64.0.5:7443/v1/actions/reboot/run",
		"https://[::1]/x",
		"https://example.com/x",
		"https://fcm.googleapis.com.example.com/x",
		"https://evilfcm.googleapis.com/x",
		"https://googleapis.com/x",
		"https://push.apple.com/x",
		"https://.push.apple.com/x",
		"https://notify.windows.com/x",
		"https://xnotify.windows.com/x",
		"https://user:pw@fcm.googleapis.com/x",
		"https://fcm.googleapis.com@example.com/x",
		"https://example.com#@fcm.googleapis.com/x",
		"https://example.com/?x=https://fcm.googleapis.com/",
		"https://fcm.googleapis.com./x",
		"https://FCM.googleapis.com/x",
		"https://fcm.googleapis.com/x#frag",
		"https://fcm.googleapis.com/x y",
		"https://fcm.googleapis.com/x\r\nHost: example.com",
		"https://fcm.googleapis.com/x\x00",
		"https://fcm.googleapis.com/‮x",
		"https://fcm.googleapis.com\\@example.com/x",
		"https://fcm.googleapis.com%2f@example.com/x",
		"//fcm.googleapis.com/x",
		"fcm.googleapis.com/x",
		"file:///etc/passwd",
		"unix:///run/tailcoat-helper/helper.sock",
		"https:fcm.googleapis.com/x",
		"https://fcm.googleapis.com/" + strings.Repeat("a", MaxEndpointLen),
	}
	for _, in := range bad {
		if got, err := CheckEndpoint(in); err == nil {
			t.Errorf("%.70q was accepted, as %q", in, got)
		}
	}
	// Whatever is accepted is posted to as it is: the host Go's client
	// will connect to must be the host that was checked.
	for in, want := range good {
		u, err := url.Parse(in)
		if err != nil || "https://"+u.Hostname() != want {
			t.Errorf("%.60s: the client would connect to %q", in, u.Host)
		}
	}
}

func TestPublicAddr(t *testing.T) {
	for _, a := range []string{"142.250.80.10", "17.57.144.1", "2607:f8b0:4004:800::200a", "64:ff9b::8efa:500a", "::ffff:142.250.80.10"} {
		if !publicAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s is public", a)
		}
	}
	for _, a := range []string{"127.0.0.1", "10.0.0.20", "172.16.0.1", "192.168.1.1", "100.64.0.5", "100.127.255.254", "169.254.169.254",
		"0.0.0.0", "224.0.0.1", "255.255.255.255", "::1", "::", "fe80::1", "fd7a:115c:a1e0::5", "fc00::1", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.20", "::ffff:100.64.0.5", "64:ff9b::7f00:1", "64:ff9b::a00:14", "64:ff9b:1::1",
		"2002:7f00:1::", "2001:db8::1", "192.0.2.1", "198.18.0.1", "240.0.0.1"} {
		if publicAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s is not public", a)
		}
	}
	if publicAddr(netip.Addr{}) {
		t.Error("no address is not public")
	}
}

// The client the agent sends with connects to nothing on this machine,
// whatever name it is given.
func TestTheClientConnectsOnlyToPublicAddresses(t *testing.T) {
	hit := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()
	client := newClient()
	for _, target := range []string{srv.URL, "https://localhost" + srv.URL[strings.LastIndex(srv.URL, ":"):], "https://127.0.0.1:443/", "https://[::1]:443/"} {
		req, _ := http.NewRequest("POST", target, nil)
		if resp, err := client.Do(req); err == nil {
			resp.Body.Close()
			t.Errorf("%s was reached", target)
		}
	}
	if hit {
		t.Error("a local server was reached")
	}
}

// browser is a made-up browser's subscription, with the key to read what
// is sent to it.
func browser(t *testing.T, endpoint string) Subscription {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Subscription{Endpoint: endpoint, P256DH: b64.EncodeToString(key.PublicKey().Bytes()), Auth: b64.EncodeToString(make([]byte, authLen)),
		Login: "alice@example.com", Node: "phone", Device: "n1", Added: time.Unix(1_800_000_000, 0)}
}

func TestStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), FileName)
	s, err := Open(path, quiet())
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the file holding the key: %v, %v", info, err)
	}
	a := browser(t, "https://fcm.googleapis.com/fcm/send/a")
	if err := s.Add(a); err != nil {
		t.Fatal(err)
	}
	// The same address again takes the first one's place.
	again := browser(t, a.Endpoint)
	if err := s.Add(again); err != nil || len(s.List()) != 1 || s.List()[0].P256DH != again.P256DH {
		t.Fatalf("subscribing twice: %v, %d held", err, len(s.List()))
	}
	if _, ok := s.Get(a.ID()); !ok || len(a.ID()) != 16 {
		t.Errorf("ID %q not found", a.ID())
	}

	// What comes back after a restart is the same key and subscription.
	back, err := Open(path, quiet())
	if err != nil || back.PublicKey() != s.PublicKey() || len(back.List()) != 1 || back.List()[0].Endpoint != a.Endpoint {
		t.Fatalf("reopened: %v", err)
	}

	for name, sub := range map[string]Subscription{
		"an address elsewhere":  browser(t, "https://example.com/push"),
		"a local address":       browser(t, "https://127.0.0.1/push"),
		"a bad key":             {Endpoint: a.Endpoint, P256DH: "AAAA", Auth: a.Auth},
		"a point off the curve": {Endpoint: a.Endpoint, P256DH: b64.EncodeToString(append([]byte{4}, make([]byte, 64)...)), Auth: a.Auth},
		"a padded key":          {Endpoint: a.Endpoint, P256DH: a.P256DH + "=", Auth: a.Auth},
		"a short secret":        {Endpoint: a.Endpoint, P256DH: a.P256DH, Auth: "AAAA"},
		"a huge key":            {Endpoint: a.Endpoint, P256DH: strings.Repeat("A", 4096), Auth: a.Auth},
		"no keys":               {Endpoint: a.Endpoint},
	} {
		if err := s.Add(sub); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if len(s.List()) != 1 {
		t.Errorf("%d held after refusals", len(s.List()))
	}

	if !s.Remove(a.ID()) || s.Remove(a.ID()) || len(s.List()) != 0 {
		t.Error("removing")
	}
	if back, _ := Open(path, quiet()); len(back.List()) != 0 {
		t.Error("a removed subscription came back")
	}
}

func TestStoreLimits(t *testing.T) {
	s, _ := Open("", quiet())
	at := time.Unix(1_800_000_000, 0)
	// One device keeps its newest few.
	for i := 0; i < maxPerDevice+3; i++ {
		sub := browser(t, "https://fcm.googleapis.com/fcm/send/mine"+string(rune('a'+i)))
		sub.Added = at.Add(time.Duration(i) * time.Minute)
		if err := s.Add(sub); err != nil {
			t.Fatal(err)
		}
	}
	list := s.List()
	if len(list) != maxPerDevice || list[0].Endpoint != "https://fcm.googleapis.com/fcm/send/mined" {
		t.Fatalf("one device holds %d, the oldest %s", len(list), list[0].Endpoint)
	}
	// Every device together holds no more than the limit, and one more
	// is told so and does not push another out.
	for i := 0; len(s.List()) < MaxSubscriptions; i++ {
		sub := browser(t, "https://fcm.googleapis.com/fcm/send/other"+strings.Repeat("x", i))
		sub.Device = "d" + strings.Repeat("x", i)
		if err := s.Add(sub); err != nil {
			t.Fatal(err)
		}
	}
	extra := browser(t, "https://fcm.googleapis.com/fcm/send/extra")
	extra.Device = "new"
	if err := s.Add(extra); err != ErrFull || len(s.List()) != MaxSubscriptions {
		t.Errorf("one too many: %v, %d held", err, len(s.List()))
	}
	// Names are bounded, and cut between characters.
	long := browser(t, list[0].Endpoint)
	long.Login, long.Node = strings.Repeat("é", 200), strings.Repeat("n", 500)
	if err := s.Add(long); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Get(long.ID())
	if len(got.Login) > 128 || len(got.Node) != 128 || !strings.HasSuffix(got.Login, "é") {
		t.Errorf("kept a login of %d bytes and a node of %d", len(got.Login), len(got.Node))
	}
}

// The file is the agent's own, but what is in it is posted to. A file that
// has been tampered with or damaged costs the subscriptions and no more.
func TestStoreReadsItsFileWarily(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	s, _ := Open(path, quiet())
	good := browser(t, "https://fcm.googleapis.com/fcm/send/a")
	_ = s.Add(good)
	data, _ := os.ReadFile(path)
	var f fileFormat
	_ = json.Unmarshal(data, &f)

	// Entries that would not be accepted today are left out.
	f.Subscriptions = append(f.Subscriptions,
		Subscription{Endpoint: "https://127.0.0.1:7443/v1/actions/reboot/run", P256DH: good.P256DH, Auth: good.Auth},
		Subscription{Endpoint: "http://fcm.googleapis.com/x", P256DH: good.P256DH, Auth: good.Auth},
		Subscription{Endpoint: "https://fcm.googleapis.com/b", P256DH: "!", Auth: good.Auth})
	for i := 0; i < 3*MaxSubscriptions; i++ {
		f.Subscriptions = append(f.Subscriptions, Subscription{Endpoint: "https://fcm.googleapis.com/n" + strings.Repeat("x", i), P256DH: good.P256DH, Auth: good.Auth})
	}
	out, _ := json.Marshal(f)
	_ = os.WriteFile(path, out, 0o600)
	back, err := Open(path, quiet())
	if err != nil || back.PublicKey() != s.PublicKey() || len(back.List()) != MaxSubscriptions {
		t.Fatalf("reopened with %d: %v", len(back.List()), err)
	}
	for _, sub := range back.List() {
		if !strings.HasPrefix(sub.Endpoint, "https://fcm.googleapis.com/") {
			t.Errorf("kept %s", sub.Endpoint)
		}
	}

	// A file that cannot be read at all is replaced, with a new key.
	for name, content := range map[string]string{
		"not JSON":        "{",
		"another version": `{"version":99,"key":"` + f.Key + `"}`,
		"no key":          `{"version":1}`,
		"a bad key":       `{"version":1,"key":"AAAA"}`,
		"empty":           "",
	} {
		_ = os.WriteFile(path, []byte(content), 0o600)
		fresh, err := Open(path, quiet())
		if err != nil || fresh.PublicKey() == s.PublicKey() || len(fresh.List()) != 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A link where the file should be is not followed.
	target := filepath.Join(dir, "elsewhere")
	_ = os.WriteFile(target, out, 0o600)
	_ = os.Remove(path)
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	if linked, err := Open(path, quiet()); err != nil || linked.PublicKey() == s.PublicKey() {
		t.Errorf("a link was read: %v", err)
	}
	if after, _ := os.ReadFile(target); !bytes.Equal(after, out) {
		t.Error("a link was written through")
	}
}

// service is a made-up push service.
type service struct {
	*httptest.Server
	mu       sync.Mutex
	requests []*http.Request
	bodies   [][]byte
	status   map[string]int
}

func newService(t *testing.T) *service {
	sv := &service{status: map[string]int{}}
	sv.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sv.mu.Lock()
		sv.requests = append(sv.requests, r)
		sv.bodies = append(sv.bodies, body)
		status := sv.status[r.URL.Path]
		sv.mu.Unlock()
		if status == 0 {
			status = http.StatusCreated
		}
		if status == http.StatusFound {
			w.Header().Set("Location", "https://example.com/elsewhere")
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(sv.Close)
	return sv
}

func (sv *service) count() int {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	return len(sv.requests)
}

// sender returns a sender whose store takes the made-up service for a push
// service, and whose client trusts it.
func sender(t *testing.T, sv *service) *Sender {
	t.Helper()
	store, err := Open("", quiet())
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(sv.URL, "https://")
	store.known = func(h string) bool { return h == host[:strings.LastIndex(host, ":")] }
	client := sv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Sender{Store: store, Log: quiet(), Client: client}
}

func TestSendAndBroadcast(t *testing.T) {
	sv := newService(t)
	s := sender(t, sv)
	// Let the made-up service's port through; everything else about an
	// address is still checked.
	port := sv.URL[strings.LastIndex(sv.URL, ":"):]
	rewrite := &rewritePort{next: s.Client.Transport, port: port}
	s.Client.Transport = rewrite

	key, _ := ecdh.P256().GenerateKey(rand.Reader)
	auth := []byte("0123456789abcdef")
	one := Subscription{Endpoint: "https://127.0.0.1/push/one", P256DH: b64.EncodeToString(key.PublicKey().Bytes()), Auth: b64.EncodeToString(auth), Device: "a", Node: "phone"}
	gone := browser(t, "https://127.0.0.1/push/gone")
	gone.Device = "b"
	refused := browser(t, "https://127.0.0.1/push/refused")
	refused.Device = "c"
	moved := browser(t, "https://127.0.0.1/push/moved")
	moved.Device = "d"
	for _, sub := range []Subscription{one, gone, refused, moved} {
		if err := s.Store.Add(sub); err != nil {
			t.Fatal(err)
		}
	}
	sv.status["/push/gone"] = http.StatusGone
	sv.status["/push/refused"] = http.StatusForbidden
	sv.status["/push/moved"] = http.StatusFound

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx) }()
	s.Notify(Message{Title: "atlas: Disk nearly full", Body: "Firing", Tag: "alert-disk", Urgent: true})
	deadline := time.Now().Add(5 * time.Second)
	for sv.count() < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	if sv.count() != 4 {
		t.Fatalf("%d requests, want one to each subscription", sv.count())
	}

	// The one the service says is gone has been forgotten; one that was
	// refused for another reason, or answered with a redirect, has not,
	// and the redirect was not followed.
	left := map[string]bool{}
	for _, sub := range s.Store.List() {
		left[sub.Endpoint] = true
	}
	if left[gone.Endpoint] || !left[one.Endpoint] || !left[refused.Endpoint] || !left[moved.Endpoint] || len(left) != 3 {
		t.Errorf("left: %v", left)
	}

	sv.mu.Lock()
	defer sv.mu.Unlock()
	for i, r := range sv.requests {
		if r.URL.Path != "/push/one" {
			continue
		}
		if r.Method != "POST" || r.Header.Get("Content-Encoding") != "aes128gcm" || r.Header.Get("TTL") != "86400" ||
			r.Header.Get("Urgency") != "high" || len(r.Header.Get("Topic")) == 0 || len(r.Header.Get("Topic")) > 32 ||
			!strings.HasPrefix(r.Header.Get("Authorization"), "vapid t=") {
			t.Errorf("headers: %v", r.Header)
		}
		// Nothing readable is sent, and the browser's key reads it.
		body := sv.bodies[i]
		if bytes.Contains(body, []byte("atlas")) || bytes.Contains(body, []byte("Disk")) {
			t.Error("the message was sent in the clear")
		}
		plain := decrypt(t, body, key, auth)
		var m map[string]any
		if err := json.Unmarshal(plain, &m); err != nil || m["title"] != "atlas: Disk nearly full" || m["body"] != "Firing" || m["tag"] != "alert-disk" || len(m) != 3 {
			t.Errorf("the browser would read %s", plain)
		}
	}
}

// rewritePort sends a request for the default port to the made-up
// service's.
type rewritePort struct {
	next http.RoundTripper
	port string
}

func (rw *rewritePort) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Host += rw.port
	return rw.next.RoundTrip(r)
}

func TestSendTriesAgainOnce(t *testing.T) {
	sv := newService(t)
	s := sender(t, sv)
	s.Client.Transport = &rewritePort{next: s.Client.Transport, port: sv.URL[strings.LastIndex(sv.URL, ":"):]}
	sub := browser(t, "https://127.0.0.1/push/busy")
	sv.status["/push/busy"] = http.StatusServiceUnavailable
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	// The wait between tries is cut short here by the context.
	if err := s.Send(ctx, sub, Message{Title: "x"}); err == nil {
		t.Error("a failure was reported as sent")
	}
	if sv.count() != 1 {
		t.Errorf("%d requests before the wait was over", sv.count())
	}
	// A subscription whose address is no longer acceptable is not posted
	// to at all.
	if err := s.Send(context.Background(), browser(t, "https://10.0.0.20/push"), Message{Title: "x"}); err == nil || sv.count() != 1 {
		t.Errorf("an address elsewhere: %v, %d requests", err, sv.count())
	}
}

func TestNotifyNeverWaits(t *testing.T) {
	s := &Sender{Store: &Store{}, Log: quiet()}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 10*queueLen; i++ {
			s.Notify(Message{Title: "x"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Notify waited with nothing sending")
	}
}

// decrypt reads a message as the browser would (RFC 8291, section 4).
func decrypt(t *testing.T, body []byte, ua *ecdh.PrivateKey, auth []byte) []byte {
	t.Helper()
	if len(body) < 86 || body[20] != keyLen {
		t.Fatalf("the body's header is not right: %d bytes", len(body))
	}
	salt, asPublic := body[:16], body[21:86]
	as, err := ecdh.P256().NewPublicKey(asPublic)
	if err != nil {
		t.Fatal(err)
	}
	// Encrypting towards the sender's key with the same salt gives the
	// same key and nonce, which is all decrypting needs: do it with the
	// browser's key in the sender's place and compare the derivation by
	// opening the record.
	shared, _ := ua.ECDH(as)
	return open(t, shared, auth, salt, ua.PublicKey().Bytes(), asPublic, body[86:])
}
