package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/actions"
	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/helper"
	"github.com/olivwebf/tailcoat/internal/password"
	"github.com/olivwebf/tailcoat/internal/tailnet"
)

var testActions = []config.Action{
	{ID: "restart-web", Label: "Restart web", Kind: config.KindRestart, Unit: "web.service"},
	{ID: "stop-worker", Label: "Stop worker", Kind: config.KindStop, Unit: "worker.service"},
	{ID: "redeploy", Label: "Redeploy the site", Kind: config.KindCommand,
		Run: []string{"/usr/local/bin/redeploy.sh", "--token", "s3cret-argument"}, User: "siteuser", TimeoutSeconds: 300},
}

const testActionsTOML = `
[[actions]]
id = "restart-web"
label = "Restart web"
kind = "systemd.restart"
unit = "web.service"

[[actions]]
id = "stop-worker"
label = "Stop worker"
kind = "systemd.stop"
unit = "worker.service"

[[actions]]
id = "redeploy"
label = "Redeploy the site"
kind = "command"
run = ["/usr/local/bin/redeploy.sh", "--token", "s3cret-argument"]
user = "siteuser"
timeout_seconds = 300
`

// countingRunner stands in for systemctl.
type countingRunner struct {
	mu    sync.Mutex
	calls []string
	delay time.Duration
}

func (r *countingRunner) Run(ctx context.Context, verb, unit string) (string, error) {
	r.mu.Lock()
	r.calls = append(r.calls, verb+" "+unit)
	delay := r.delay
	r.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return "active", nil
}

func (r *countingRunner) RunCommand(ctx context.Context, spec helper.CommandSpec) error {
	r.mu.Lock()
	r.calls = append(r.calls, "command "+spec.Unit)
	delay := r.delay
	r.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (r *countingRunner) Power(ctx context.Context, verb string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, "power "+verb)
	return nil
}

func (r *countingRunner) ran() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.calls...)
}

// inProcessHelper calls a real Helper directly, in place of its socket.
type inProcessHelper struct {
	h     *helper.Helper
	calls int
	last  helper.Request
	mu    sync.Mutex
}

func (p *inProcessHelper) Do(req helper.Request) (helper.Response, error) {
	p.mu.Lock()
	p.calls++
	p.last = req
	p.mu.Unlock()
	return p.h.Handle(context.Background(), req), nil
}

func (p *inProcessHelper) called() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

// lockedBuffer is the audit log, written by the helper while a test reads.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// actionFixture is the whole chain: the agent's API over TLS, a real helper
// reading a real config file, and a stand-in for systemctl.
type actionFixture struct {
	*testServer
	t      *testing.T
	runner *countingRunner
	helper *inProcessHelper
	audit  *lockedBuffer
	// passwordPath is where the helper looks for the server's password.
	passwordPath string
}

func newActionFixture(t *testing.T) *actionFixture {
	t.Helper()
	return newActionFixtureWith(t, 0)
}

// newActionFixtureWith also sets how long a run request waits for its
// action. Zero means the helper's default.
func newActionFixtureWith(t *testing.T, foregroundWait time.Duration) *actionFixture {
	t.Helper()
	return newActionFixtureFor(t, foregroundWait, testActionsTOML, testActions, nil)
}

// newActionFixtureFor builds the chain around a config of the caller's
// choosing. after, if not nil, takes the place of the helper's timer.
func newActionFixtureFor(t *testing.T, foregroundWait time.Duration, toml string, list []config.Action,
	after func(time.Duration, func()) func() bool) *actionFixture {
	t.Helper()
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	af := &actionFixture{t: t, runner: &countingRunner{}, audit: &lockedBuffer{}, passwordPath: filepath.Join(dir, "password")}
	configPath := filepath.Join(dir, "tailcoat.toml")
	if err := os.WriteFile(configPath, []byte(toml), 0o644); err != nil {
		t.Fatal(err)
	}
	h := helper.New(helper.Options{
		ConfigPath:       configPath,
		AllowUnsafeFiles: true,
		EditsPath:        filepath.Join(dir, "page-edits.toml"),
		PasswordPath:     filepath.Join(dir, "password"),
		Audit:            helper.NewAudit(af.audit, log),
		Runner:           af.runner,
		ForegroundWait:   foregroundWait,
		After:            after,
		Log:              log,
	})
	af.helper = &inProcessHelper{h: h}
	af.testServer = newServer(t, Sources{System: goodSystem(), Actions: actions.List(list), Helper: af.helper})
	return af
}

func (af *actionFixture) postJSON(c *http.Client, path string, body any) (int, map[string]any) {
	af.t.Helper()
	var data []byte
	if body != nil {
		data, _ = json.Marshal(body)
	}
	resp, out, err := af.post(c, path, data)
	if err != nil {
		af.t.Fatalf("POST %s: %v", path, err)
	}
	var m map[string]any
	json.Unmarshal(out, &m)
	return resp.StatusCode, m
}

func errorCode(m map[string]any) string {
	e, _ := m["error"].(map[string]any)
	code, _ := e["code"].(string)
	return code
}

func TestActionListAndCapability(t *testing.T) {
	af := newActionFixture(t)
	c := af.client(false)

	resp, body, err := af.get(c, "/v1/actions")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %v %v", resp, err)
	}
	var list ActionList
	json.Unmarshal(body, &list)
	want := []ActionItem{
		{Info: actions.Info{ID: "restart-web", Label: "Restart web", Kind: "systemd.restart", Unit: "web.service"}},
		{Info: actions.Info{ID: "stop-worker", Label: "Stop worker", Kind: "systemd.stop", Unit: "worker.service"}},
		{Info: actions.Info{ID: "redeploy", Label: "Redeploy the site", Kind: "command"}},
	}
	if !reflect.DeepEqual(list.Actions, want) || !list.StateKnown {
		t.Errorf("list = %+v", list)
	}
	// A command's program, arguments and user stay on the server.
	for _, secret := range []string{"redeploy.sh", "s3cret", "--token", "siteuser", "tailcoat-cmd"} {
		if strings.Contains(string(body), secret) {
			t.Errorf("the action list reveals %q: %s", secret, body)
		}
	}
	_, body, _ = af.get(c, "/v1/info")
	var info Info
	json.Unmarshal(body, &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "actions"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}

	// With none configured the endpoints do not exist.
	bare := newServer(t, Sources{System: goodSystem()})
	bc := bare.client(false)
	if resp, _, _ := bare.get(bc, "/v1/actions"); resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("list with no actions configured: %v", resp)
	}
	if resp, _, _ := bare.post(bc, "/v1/actions/restart-web/run", nil); resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("run with no actions configured: %v", resp)
	}
}

// listActions fetches the action list and returns it by ID.
func (af *actionFixture) listActions(c *http.Client) (map[string]ActionItem, bool) {
	af.t.Helper()
	resp, body, err := af.get(c, "/v1/actions")
	if err != nil || resp.StatusCode != http.StatusOK {
		af.t.Fatalf("list: %v %v", resp, err)
	}
	var list ActionList
	if err := json.Unmarshal(body, &list); err != nil {
		af.t.Fatal(err)
	}
	out := map[string]ActionItem{}
	for _, a := range list.Actions {
		out[a.ID] = a
	}
	return out, list.StateKnown
}

// A command that outlasts the request is reported as running, shows as
// running in the list, and shows its result there once it ends.
func TestLongCommandIsReportedThenShownInTheList(t *testing.T) {
	af := newActionFixtureWith(t, 100*time.Millisecond)
	af.runner.delay = 600 * time.Millisecond
	c := af.client(true)

	status, m := af.postJSON(c, "/v1/actions/redeploy/run", nil)
	if status != http.StatusOK || m["status"] != "running" {
		t.Fatalf("run: %d %v", status, m)
	}
	list, known := af.listActions(c)
	if !known || !list["redeploy"].Running || list["redeploy"].LastRun != nil {
		t.Errorf("list while running = %+v (known=%v)", list["redeploy"], known)
	}
	if list["restart-web"].Running {
		t.Error("another action is shown as running")
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if list, _ = af.listActions(c); !list["redeploy"].Running {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	got := list["redeploy"]
	if got.Running || got.LastRun == nil || got.LastRun.Status != "succeeded" || got.LastRun.DurationMS < 500 {
		t.Fatalf("list after it finished = %+v", got)
	}
	if ran := af.runner.ran(); len(ran) != 1 || ran[0] != "command tailcoat-cmd-redeploy.service" {
		t.Errorf("ran %v", ran)
	}
}

// The list is still served when the helper cannot be asked, and says that
// the state is unknown instead of claiming nothing is running.
func TestActionListWithoutTheHelper(t *testing.T) {
	f := newServer(t, Sources{System: goodSystem(), Actions: actions.List(testActions), Helper: failingHelper{err: helper.ErrUnreachable}})
	resp, body, err := f.get(f.client(false), "/v1/actions")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %v %v", resp, err)
	}
	var list ActionList
	json.Unmarshal(body, &list)
	if len(list.Actions) != len(testActions) || list.StateKnown {
		t.Errorf("list = %+v", list)
	}
	if !strings.Contains(string(body), `"state_known":false`) {
		t.Errorf("body = %s", body)
	}
}

// A page reloading the list in a loop does not do the same to the helper.
func TestActionListDoesNotHammerTheHelper(t *testing.T) {
	af := newActionFixture(t)
	c := af.client(false)
	for i := 0; i < 20; i++ {
		af.listActions(c)
	}
	if n := af.helper.called(); n > 3 {
		t.Errorf("20 lists made %d helper calls", n)
	}
}

func TestRunAnActionEndToEnd(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		af := newActionFixture(t)
		c := af.client(http2)
		status, m := af.postJSON(c, "/v1/actions/restart-web/run", nil)
		if status != http.StatusOK || m["status"] != "succeeded" || m["unit_state"] != "active" {
			t.Fatalf("http2=%v: run: %d %v", http2, status, m)
		}
		if _, ok := m["duration_ms"]; !ok {
			t.Error("run response has no duration_ms")
		}
		if got := af.runner.ran(); len(got) != 1 || got[0] != "restart web.service" {
			t.Errorf("http2=%v: ran %v", http2, got)
		}
		// The helper is told who asked, and records it.
		af.helper.mu.Lock()
		who := af.helper.last.Who
		af.helper.mu.Unlock()
		if who.Login != "alice@example.com" || who.Node != "laptop" {
			t.Errorf("who = %+v", who)
		}
		log := af.audit.String()
		if !strings.Contains(log, `"outcome":"succeeded"`) || !strings.Contains(log, `"login":"alice@example.com"`) || !strings.Contains(log, `"node":"laptop"`) {
			t.Errorf("audit log = %s", log)
		}
	}
	// An empty JSON object is accepted as no body.
	af := newActionFixture(t)
	if status, m := af.postJSON(af.client(false), "/v1/actions/stop-worker/run", map[string]any{}); status != http.StatusOK {
		t.Errorf("run with {}: %d %v", status, m)
	}
	// A tagged device, which belongs to no one, is recorded by its name.
	af.as(tailnet.Peer{IP: testPeer.IP, Node: "ci-runner", Tagged: true})
	af.postJSON(af.client(false), "/v1/actions/redeploy/run", nil)
	if log := af.audit.String(); !strings.Contains(log, `"node":"ci-runner"`) {
		t.Errorf("audit log = %s", log)
	}
}

func TestActionRequestsThatMustBeRefused(t *testing.T) {
	af := newActionFixture(t)
	c := af.client(false)

	// Unknown action: answered by the agent without troubling the helper.
	before := af.helper.called()
	if status, m := af.postJSON(c, "/v1/actions/format-disk/run", nil); status != http.StatusNotFound {
		t.Errorf("unknown action: %d %v", status, m)
	}
	if status, _ := af.postJSON(c, "/v1/actions/..%2F..%2Fbin%2Fsh/run", nil); status != http.StatusNotFound {
		t.Errorf("path-like action id: %d", status)
	}
	if status, _ := af.postJSON(c, "/v1/actions/restart-web/challenge", nil); status != http.StatusNotFound {
		t.Errorf("the old challenge endpoint: %d", status)
	}
	if af.helper.called() != before {
		t.Error("a request for an unknown action reached the helper")
	}

	// A body is refused: nothing a request carries can change what runs.
	for name, body := range map[string]any{
		"a command":   map[string]any{"command": "reboot"},
		"a unit":      map[string]any{"unit": "sshd.service"},
		"an argument": map[string]any{"args": []string{"--force"}},
		"a list":      []string{"x"},
		"a string":    "restart",
	} {
		if status, m := af.postJSON(c, "/v1/actions/restart-web/run", body); status != http.StatusBadRequest || errorCode(m) != "bad_request" {
			t.Errorf("%s: %d %v", name, status, m)
		}
	}
	if resp, _, _ := af.post(c, "/v1/actions/restart-web/run", bytes.Repeat([]byte("x"), maxRunBody*2)); resp == nil || resp.StatusCode != http.StatusBadRequest {
		t.Errorf("oversize body: %v", resp)
	}
	if got := af.runner.ran(); len(got) != 0 {
		t.Errorf("something ran: %v", got)
	}
	// GET on the action endpoints is not_found, like any wrong method.
	if resp, _, _ := af.get(c, "/v1/actions/restart-web/run"); resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET run: %v", resp)
	}
}

// failingHelper stands in for a helper that is down or misbehaving.
type failingHelper struct {
	resp helper.Response
	err  error
}

func (f failingHelper) Do(helper.Request) (helper.Response, error) { return f.resp, f.err }

func TestHelperFailuresGiveNoDetail(t *testing.T) {
	cases := map[string]struct {
		h      failingHelper
		status int
		code   string
	}{
		"helper not running":  {failingHelper{err: helper.ErrUnreachable}, http.StatusServiceUnavailable, "unavailable"},
		"helper replies junk": {failingHelper{resp: helper.Response{Code: "kernel_panic", Message: "/run/tailcoat-helper/helper.sock exploded"}}, http.StatusInternalServerError, "internal"},
		"helper internal":     {failingHelper{resp: helper.Response{Code: helper.CodeInternal, Message: "actions are unavailable"}}, http.StatusInternalServerError, "internal"},
		"helper rate limit":   {failingHelper{resp: helper.Response{Code: helper.CodeRateLimited, Message: "too many actions; wait a minute"}}, http.StatusTooManyRequests, "rate_limited"},
	}
	for name, c := range cases {
		f := newServer(t, Sources{System: goodSystem(), Actions: actions.List(testActions), Helper: c.h})
		resp, body, err := f.post(f.client(false), "/v1/actions/restart-web/run", nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var e errorBody
		json.Unmarshal(body, &e)
		if resp.StatusCode != c.status || e.Error.Code != c.code {
			t.Errorf("%s: %d %q, want %d %q", name, resp.StatusCode, e.Error.Code, c.status, c.code)
		}
		for _, leak := range []string{"/run", "sock", "kernel_panic", "exploded"} {
			if strings.Contains(string(body), leak) {
				t.Errorf("%s: response leaks %q: %s", name, leak, body)
			}
		}
	}
}

// An action may take longer than the server's general write timeout. The
// response must still arrive, over both HTTP versions.
func TestRunOutlastsTheServerWriteTimeout(t *testing.T) {
	fixtureWriteTimeout = 200 * time.Millisecond
	defer func() { fixtureWriteTimeout = 0 }()

	for _, http2 := range []bool{false, true} {
		af := newActionFixture(t)
		af.runner.delay = 800 * time.Millisecond
		c := af.client(http2)
		c.Timeout = 10 * time.Second
		status, m := af.postJSON(c, "/v1/actions/restart-web/run", nil)
		if status != http.StatusOK || m["status"] != "succeeded" {
			t.Errorf("http2=%v: slow run: %d %v", http2, status, m)
		}
	}
}

func TestCommandActionsAskForThePassword(t *testing.T) {
	af := newActionFixture(t)
	c := af.client(false)
	needs := func() map[string]bool {
		t.Helper()
		resp, body, err := af.get(c, "/v1/actions")
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("list: %v %v", resp, err)
		}
		var list ActionList
		if err := json.Unmarshal(body, &list); err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, a := range list.Actions {
			out[a.ID] = a.NeedsPassword
		}
		return out
	}
	if got := needs(); got["redeploy"] || got["restart-web"] {
		t.Errorf("with no password set: %v", got)
	}

	hash, err := password.Hash("correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if err := password.Write(af.passwordPath, hash); err != nil {
		t.Fatal(err)
	}
	time.Sleep(actionStateTTL + 50*time.Millisecond)
	if got := needs(); !got["redeploy"] || got["restart-web"] || got["stop-worker"] {
		t.Errorf("with a password set: %v", got)
	}

	if status, m := af.postJSON(c, "/v1/actions/redeploy/run", nil); status != http.StatusForbidden || errorCode(m) != "password_required" {
		t.Errorf("with no password: %d %v", status, m)
	}
	if status, m := af.postJSON(c, "/v1/actions/redeploy/run", map[string]any{"password": "not the password"}); status != http.StatusForbidden || errorCode(m) != "password_wrong" {
		t.Errorf("with the wrong password: %d %v", status, m)
	}
	if got := af.runner.ran(); len(got) != 0 {
		t.Fatalf("something ran: %v", got)
	}
	status, m := af.postJSON(c, "/v1/actions/redeploy/run", map[string]any{"password": "correct horse"})
	if status != http.StatusOK || m["status"] != "succeeded" {
		t.Errorf("with the password: %d %v", status, m)
	}
	if got := af.runner.ran(); len(got) != 1 {
		t.Errorf("ran: %v", got)
	}
	// What is not a command needs none, and takes one without complaint.
	if status, m := af.postJSON(c, "/v1/actions/restart-web/run", nil); status != http.StatusOK {
		t.Errorf("a restart with a password set: %d %v", status, m)
	}
	if log := af.audit.String(); strings.Contains(log, "correct horse") || strings.Contains(log, "not the password") {
		t.Error("a password is in the audit log")
	}
}
