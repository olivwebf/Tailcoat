package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/olivwebf/tailcoat/internal/helper"
)

// containerHelper answers the container question and counts the asking.
type containerHelper struct {
	mu    sync.Mutex
	resp  helper.Response
	err   error
	calls []helper.Request
}

func (c *containerHelper) Do(req helper.Request) (helper.Response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, req)
	return c.resp, c.err
}

func TestContainers(t *testing.T) {
	cpu, mem := 12.5, uint64(200<<20)
	h := &containerHelper{resp: helper.Response{OK: true, Containers: []helper.Container{
		{ID: "0123456789ab", Name: "shop-web-1", Image: "nginx:1.27", State: "running", Health: "healthy", RestartCount: 2,
			CPUPercent: &cpu, MemoryBytes: &mem, Project: "shop", Service: "web"},
		{ID: "ba9876543210", Name: "backup", Image: "restic", State: "exited"},
	}}}
	f := newServer(t, Sources{System: goodSystem(), Containers: true, Helper: h})
	c := f.client(false)

	_, body, _ := f.get(c, "/v1/info")
	var info Info
	json.Unmarshal(body, &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "containers"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}

	resp, body, err := f.get(c, "/v1/containers")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("list: %v %v", resp, err)
	}
	for _, want := range []string{
		`{"id":"0123456789ab","name":"shop-web-1","image":"nginx:1.27","state":"running","health":"healthy","restart_count":2,"cpu_percent":12.5,"memory_bytes":209715200,"project":"shop","service":"web"}`,
		`{"id":"ba9876543210","name":"backup","image":"restic","state":"exited","restart_count":0}`,
		`"truncated":false`,
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("body lacks %s\n%s", want, body)
		}
	}
	// The helper was asked the fixed question and nothing else.
	if len(h.calls) != 1 || h.calls[0].Op != helper.OpContainers || h.calls[0].ActionID != "" || h.calls[0].LogID != "" {
		t.Errorf("helper calls = %+v", h.calls)
	}
	// Reloading in a loop does not do the same to the helper.
	for i := 0; i < 10; i++ {
		f.get(c, "/v1/containers?all=1&name=x")
	}
	if len(h.calls) != 1 {
		t.Errorf("11 requests made %d helper calls", len(h.calls))
	}
}

func TestContainersUnavailable(t *testing.T) {
	cases := map[string]*containerHelper{
		"helper down":    {err: helper.ErrUnreachable},
		"docker down":    {resp: helper.Response{Code: helper.CodeInternal, Message: "containers are unavailable"}},
		"helper refuses": {resp: helper.Response{Code: helper.CodeNotFound, Message: "containers are not enabled on this server at /etc/tailcoat"}},
	}
	for name, h := range cases {
		f := newServer(t, Sources{System: goodSystem(), Containers: true, Helper: h})
		c := f.client(false)
		resp, body, err := f.get(c, "/v1/containers")
		var e errorBody
		json.Unmarshal(body, &e)
		if err != nil || resp.StatusCode != http.StatusServiceUnavailable || e.Error.Code != "unavailable" {
			t.Errorf("%s: %v %s", name, resp, body)
		}
		if strings.Contains(string(body), "/etc") || strings.Contains(string(body), "sock") {
			t.Errorf("%s: the error carries detail: %s", name, body)
		}
		// A second request straight after does not ask again.
		f.get(c, "/v1/containers")
		if len(h.calls) != 1 {
			t.Errorf("%s: %d helper calls for two requests after a failure", name, len(h.calls))
		}
	}
	// An empty server is an empty array.
	h := &containerHelper{resp: helper.Response{OK: true}}
	f := newServer(t, Sources{System: goodSystem(), Containers: true, Helper: h})
	c := f.client(false)
	if _, body, _ := f.get(c, "/v1/containers"); !strings.Contains(string(body), `"containers":[]`) {
		t.Errorf("no containers: %s", body)
	}
	// Not enabled: the endpoint does not exist.
	bare := newServer(t, Sources{System: goodSystem()})
	bc := bare.client(false)
	if resp, _, _ := bare.get(bc, "/v1/containers"); resp == nil || resp.StatusCode != http.StatusNotFound {
		t.Errorf("with containers off: %v", resp)
	}
}
