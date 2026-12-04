package helper

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDaemon is a Docker daemon on a Unix socket, answering from fixtures
// shaped like the real daemon's replies (taken from Docker 29, API 1.41).
type fakeDaemon struct {
	mu         sync.Mutex
	containers []fakeContainer
	requests   []string
	cpuTotal   uint64
	system     uint64
	socket     string
}

type fakeContainer struct {
	id, name, image, state string
	labels                 map[string]string
	health                 string
	restarts, exit         int
	tty                    bool
	logs                   []fakeLog
}

type fakeLog struct {
	ns     int64
	stderr bool
	text   string
}

func hexID(n int) string { return fmt.Sprintf("%064x", n) }

func newFakeDaemon(t *testing.T) *fakeDaemon {
	t.Helper()
	d := &fakeDaemon{socket: filepath.Join(t.TempDir(), "docker.sock"), cpuTotal: 1_000_000_000, system: 100_000_000_000}
	ln, err := net.Listen("unix", d.socket)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(d.serve)}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return d
}

func (d *fakeDaemon) serve(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.requests = append(d.requests, r.Method+" "+r.URL.RequestURI())
	path := strings.TrimPrefix(r.URL.Path, "/v1.41")
	find := func(id string) *fakeContainer {
		for i := range d.containers {
			if d.containers[i].id == id {
				return &d.containers[i]
			}
		}
		return nil
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case path == "/containers/json":
		var out []map[string]any
		for _, c := range d.containers {
			if f := r.URL.Query().Get("filters"); f != "" {
				var filters map[string][]string
				json.Unmarshal([]byte(f), &filters)
				if len(filters["name"]) == 1 && filters["name"][0] != "^/"+strings.ReplaceAll(c.name, ".", `\.`)+"$" {
					continue
				}
			}
			out = append(out, map[string]any{
				"Id": c.id, "Names": []string{"/" + c.name}, "Image": c.image, "State": c.state,
				"Command": "/app --db-password=CMD_SECRET", "Labels": c.labels,
				"Mounts": []map[string]string{{"Source": "/root/MOUNT_SECRET"}},
			})
		}
		if out == nil {
			out = []map[string]any{}
		}
		json.NewEncoder(w).Encode(out)
	case len(parts) == 3 && parts[2] == "json":
		c := find(parts[1])
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		state := map[string]any{"Status": c.state, "ExitCode": c.exit, "StartedAt": "2026-11-24T10:00:00.123456789Z", "FinishedAt": "0001-01-01T00:00:00Z"}
		if c.state == "exited" {
			state["FinishedAt"] = "2026-11-24T11:00:00.5Z"
		}
		if c.health != "" {
			state["Health"] = map[string]any{"Status": c.health, "Log": []map[string]string{{"Output": "HEALTH_SECRET"}}}
		}
		json.NewEncoder(w).Encode(map[string]any{
			"Id": c.id, "RestartCount": c.restarts, "State": state,
			"Config": map[string]any{"Env": []string{"DB_PASSWORD=ENV_SECRET"}, "Cmd": []string{"--token=ARG_SECRET"}, "Tty": c.tty},
		})
	case len(parts) == 3 && parts[2] == "logs":
		c := find(parts[1])
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		q := r.URL.Query()
		lines := c.logs
		// As the real daemon does: the last N lines first, then the
		// time bounds, both of which include the instant itself.
		if n, err := strconv.Atoi(q.Get("tail")); err == nil && n < len(lines) {
			lines = lines[len(lines)-n:]
		}
		bound := func(key string) (int64, bool) {
			v := q.Get(key)
			if v == "" {
				return 0, false
			}
			sec, frac, _ := strings.Cut(v, ".")
			a, _ := strconv.ParseInt(sec, 10, 64)
			b, _ := strconv.ParseInt(frac, 10, 64)
			return a*1e9 + b, true
		}
		since, hasSince := bound("since")
		until, hasUntil := bound("until")
		for _, l := range lines {
			if (hasSince && l.ns < since) || (hasUntil && l.ns > until) {
				continue
			}
			payload := []byte(time.Unix(0, l.ns).UTC().Format(time.RFC3339Nano) + " " + l.text + "\n")
			if c.tty {
				w.Write(bytes.ReplaceAll(payload, []byte("\n"), []byte("\r\n")))
				continue
			}
			header := []byte{1, 0, 0, 0, 0, 0, 0, 0}
			if l.stderr {
				header[0] = 2
			}
			binary.BigEndian.PutUint32(header[4:], uint32(len(payload)))
			w.Write(header)
			w.Write(payload)
		}
	case len(parts) == 3 && parts[2] == "stats":
		d.cpuTotal += 500_000_000  // half a second of CPU...
		d.system += 10_000_000_000 // ...out of ten seconds across all CPUs
		json.NewEncoder(w).Encode(map[string]any{
			"cpu_stats":    map[string]any{"cpu_usage": map[string]any{"total_usage": d.cpuTotal}, "system_cpu_usage": d.system, "online_cpus": 4},
			"memory_stats": map[string]any{"usage": 300 << 20, "limit": 1 << 30, "stats": map[string]any{"inactive_file": 100 << 20}},
		})
	case r.Method == http.MethodPost && len(parts) == 3:
		c := find(parts[1])
		switch {
		case c == nil:
			w.WriteHeader(http.StatusNotFound)
		case parts[2] == "start" && c.state == "running":
			w.WriteHeader(http.StatusNotModified)
		default:
			if parts[2] == "stop" {
				c.state = "exited"
			} else {
				c.state = "running"
			}
			w.WriteHeader(http.StatusNoContent)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (d *fakeDaemon) asked() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string{}, d.requests...)
}

func TestDockerList(t *testing.T) {
	d := newFakeDaemon(t)
	d.containers = []fakeContainer{
		{id: hexID(2), name: "shop-web-1", image: "nginx:1.27", state: "running", health: "healthy", restarts: 3,
			labels: map[string]string{"com.docker.compose.project": "shop", "com.docker.compose.service": "web", "traefik.password": "LABEL_SECRET"}},
		{id: hexID(1), name: "backup", image: "restic:latest", state: "exited", exit: 3},
		{id: "not-an-id", name: "odd", image: "x", state: "running"},
	}
	c := NewDockerClient(d.socket)
	list, truncated, err := c.List(context.Background())
	if err != nil || truncated || len(list) != 2 {
		t.Fatalf("list = %+v, truncated %v, err %v", list, truncated, err)
	}
	// Sorted by name.
	backup, web := list[0], list[1]
	if backup.Name != "backup" || backup.State != "exited" || backup.ExitCode == nil || *backup.ExitCode != 3 || backup.FinishedAt == nil ||
		backup.CPUPercent != nil || backup.MemoryBytes != nil || backup.Project != "" {
		t.Errorf("stopped container = %+v", backup)
	}
	if web.ID != hexID(2)[:12] || web.Name != "shop-web-1" || web.Image != "nginx:1.27" || web.State != "running" || web.Health != "healthy" ||
		web.RestartCount != 3 || web.Project != "shop" || web.Service != "web" || web.ExitCode != nil || web.FinishedAt != nil {
		t.Errorf("running container = %+v", web)
	}
	if web.StartedAt == nil || !web.StartedAt.Equal(time.Date(2026, 11, 24, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("started at %v", web.StartedAt)
	}
	// Memory in use leaves out file cache that can be dropped.
	if web.MemoryBytes == nil || *web.MemoryBytes != 200<<20 || web.MemoryLimitBytes == nil || *web.MemoryLimitBytes != 1<<30 {
		t.Errorf("memory = %v of %v", web.MemoryBytes, web.MemoryLimitBytes)
	}
	// CPU needs two readings.
	if web.CPUPercent != nil {
		t.Errorf("CPU on the first reading: %v", *web.CPUPercent)
	}
	list, _, _ = c.List(context.Background())
	// Half a second of CPU in ten seconds of four CPUs: 5% of the
	// machine, which is 20% of one core.
	if got := list[1].CPUPercent; got == nil || *got != 20 {
		t.Errorf("CPU on the second reading: %v", got)
	}

	// Nothing that could be a secret is in what the helper passes on.
	data, _ := json.Marshal(list)
	for _, secret := range []string{"SECRET", "password", "Env", "Cmd", "traefik", "Mount", "--token"} {
		if strings.Contains(string(data), secret) {
			t.Errorf("the list contains %q: %s", secret, data)
		}
	}
	for _, r := range d.asked() {
		if strings.Contains(r, "not-an-id") {
			t.Errorf("an ID that is not an ID was put in a request: %s", r)
		}
	}
}

func TestDockerListIsBoundedAndCleansText(t *testing.T) {
	d := newFakeDaemon(t)
	for i := 0; i < MaxContainers+20; i++ {
		d.containers = append(d.containers, fakeContainer{id: hexID(i + 1), name: fmt.Sprintf("c%04d", i), image: "img", state: "exited"})
	}
	d.containers[0].image = "evil\x1b[2J\nimage" + strings.Repeat("x", 500)
	list, truncated, err := NewDockerClient(d.socket).List(context.Background())
	if err != nil || !truncated || len(list) != MaxContainers {
		t.Fatalf("%d containers, truncated %v, err %v", len(list), truncated, err)
	}
	if img := list[0].Image; strings.ContainsAny(img, "\x1b\n") || len(img) > maxContainerText {
		t.Errorf("image = %q", img)
	}
}

func TestDockerUnavailable(t *testing.T) {
	c := NewDockerClient(filepath.Join(t.TempDir(), "no-daemon.sock"))
	if _, _, err := c.List(context.Background()); err == nil || strings.Contains(err.Error(), "no-daemon") {
		t.Errorf("err = %v", err)
	}
	if err := c.Act(context.Background(), "restart", "web"); err == nil {
		t.Error("acted with no daemon")
	}
}

func TestDockerAct(t *testing.T) {
	d := newFakeDaemon(t)
	d.containers = []fakeContainer{
		{id: hexID(0xcafe), name: "web", state: "running"},
		// A container whose ID begins with another's name. Docker would
		// accept "cafe" for it.
		{id: "cafe" + hexID(7)[4:], name: "db", state: "running"},
		{id: hexID(9), name: "my.app", state: "exited"},
		{id: hexID(10), name: "myXapp", state: "exited"},
	}
	c := NewDockerClient(d.socket)
	ctx := context.Background()

	if err := c.Act(ctx, "restart", "web"); err != nil {
		t.Fatal(err)
	}
	last := d.asked()[len(d.asked())-1]
	if last != "POST /v1.41/containers/"+hexID(0xcafe)+"/restart?t=10" {
		t.Errorf("request = %s", last)
	}
	// Already running: Docker says "not modified", which is success.
	if err := c.Act(ctx, "start", "web"); err != nil {
		t.Errorf("starting a running container: %v", err)
	}
	if err := c.Act(ctx, "stop", "web"); err != nil {
		t.Error(err)
	}

	// A name that is the start of another container's ID acts on nothing:
	// only an exact name counts.
	before := len(d.asked())
	if err := c.Act(ctx, "stop", "cafe"); err == nil {
		t.Error("a name acted on a container by matching the start of its ID")
	}
	for _, r := range d.asked()[before:] {
		if strings.HasPrefix(r, "POST") {
			t.Errorf("something was sent: %s", r)
		}
	}
	// A dot in a name is a dot, not "any character".
	if err := c.Act(ctx, "start", "my.app"); err != nil {
		t.Error(err)
	}
	if last := d.asked()[len(d.asked())-1]; !strings.Contains(last, hexID(9)) {
		t.Errorf("my.app acted on the wrong container: %s", last)
	}

	bad := map[string][2]string{
		"unknown verb":    {"remove", "web"},
		"exec":            {"exec", "web"},
		"kill":            {"kill", "web"},
		"empty verb":      {"", "web"},
		"name with slash": {"stop", "web/../../x"},
		"name with query": {"stop", "web?force=1"},
		"an ID":           {"stop", "/" + hexID(0xcafe)},
		"empty name":      {"stop", ""},
		"an option":       {"stop", "--all"},
		"no such name":    {"stop", "nothing-here"},
	}
	for name, c2 := range bad {
		before := len(d.asked())
		if err := c.Act(ctx, c2[0], c2[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
		for _, r := range d.asked()[before:] {
			if strings.HasPrefix(r, "POST") {
				t.Errorf("%s: something was sent: %s", name, r)
			}
		}
	}
}

// logBase is a time whose nanoseconds are not whole seconds, as real ones
// are not.
const logBase = int64(1795539015_301483239)

func logLines(n int) []fakeLog {
	out := make([]fakeLog, n)
	for i := range out {
		out[i] = fakeLog{ns: logBase + int64(i)*1_000_000_007, stderr: i%3 == 0, text: fmt.Sprintf("line %d", i+1)}
	}
	return out
}

func texts(lines []LogLine) string {
	var out []string
	for _, l := range lines {
		out = append(out, strings.TrimPrefix(l.Text, "line "))
	}
	return strings.Join(out, ",")
}

func TestDockerLogsFromTheEndAndBackwards(t *testing.T) {
	d := newFakeDaemon(t)
	d.containers = []fakeContainer{{id: hexID(1), name: "web", state: "running", logs: logLines(500)}}
	c := NewDockerClient(d.socket)
	ctx := context.Background()

	res, err := c.Logs(ctx, "web", LogQuery{Limit: 3})
	if err != nil || texts(res.Lines) != "498,499,500" || !res.More || res.NowNS == 0 {
		t.Fatalf("last three: %q more=%v err=%v", texts(res.Lines), res.More, err)
	}
	if res.Lines[2].Depth != 1 || res.Lines[0].Depth != 3 || res.Lines[2].TimeNS != logBase+499*1_000_000_007 {
		t.Errorf("depths %d..%d, time %d", res.Lines[0].Depth, res.Lines[2].Depth, res.Lines[2].TimeNS)
	}

	// Page backwards through the whole log, three hundred lines down, as
	// a client would: each page from the first line of the one before.
	seen := 500
	first := res.Lines[0]
	seen = 498
	for pages := 0; res.More; pages++ {
		res, err = c.Logs(ctx, "web", LogQuery{Limit: 100, BeforeNS: first.TimeNS, Depth: first.Depth})
		if err != nil {
			t.Fatal(err)
		}
		for i := len(res.Lines) - 1; i >= 0; i-- {
			seen--
			if res.Lines[i].Text != fmt.Sprintf("line %d", seen) {
				t.Fatalf("expected line %d, got %q", seen, res.Lines[i].Text)
			}
			if res.Lines[i].Depth != 500-seen+1 {
				t.Fatalf("line %d has depth %d", seen, res.Lines[i].Depth)
			}
		}
		if len(res.Lines) > 0 {
			first = res.Lines[0]
		}
		if pages > 10 {
			t.Fatal("paging did not end")
		}
	}
	if seen != 1 {
		t.Errorf("paging stopped at line %d, not at the start", seen)
	}

	// The log grows a great deal between two pages: the depth the client
	// remembered is far too small, and the page is still right.
	d.mu.Lock()
	grown := logLines(3000)
	d.containers[0].logs = grown
	d.mu.Unlock()
	target := grown[1000] // "line 1001"
	res, err = c.Logs(ctx, "web", LogQuery{Limit: 5, BeforeNS: target.ns, Depth: 2})
	if err != nil || texts(res.Lines) != "996,997,998,999,1000" || !res.More {
		t.Errorf("after the log grew: %q more=%v err=%v", texts(res.Lines), res.More, err)
	}
	// A hostile depth is ignored, not used to size a request.
	res, err = c.Logs(ctx, "web", LogQuery{Limit: 2, BeforeNS: grown[2999].ns, Depth: 1 << 40})
	if err != nil || texts(res.Lines) != "2998,2999" {
		t.Errorf("with an absurd depth: %q err=%v", texts(res.Lines), err)
	}
	// An empty log.
	d.mu.Lock()
	d.containers[0].logs = nil
	d.mu.Unlock()
	if res, err := c.Logs(ctx, "web", LogQuery{Limit: 50}); err != nil || len(res.Lines) != 0 || res.More || res.NowNS == 0 {
		t.Errorf("empty log: %+v %v", res, err)
	}
}

func TestDockerLogsCannotReachPastTheDepthLimit(t *testing.T) {
	d := newFakeDaemon(t)
	lines := logLines(MaxLogDepth + 500)
	d.containers = []fakeContainer{{id: hexID(1), name: "web", state: "running", logs: lines}}
	c := NewDockerClient(d.socket)
	// Ask for the page before a line that is itself beyond the limit.
	res, err := c.Logs(context.Background(), "web", LogQuery{Limit: 50, BeforeNS: lines[100].ns})
	if err != nil || len(res.Lines) != 0 || res.More {
		t.Errorf("beyond the limit: %d lines, more=%v, err=%v", len(res.Lines), res.More, err)
	}
	// And the page that ends at the limit says there is no more.
	edge := lines[len(lines)-MaxLogDepth+10]
	res, err = c.Logs(context.Background(), "web", LogQuery{Limit: 50, BeforeNS: edge.ns})
	if err != nil || len(res.Lines) != 10 || res.More {
		t.Errorf("at the limit: %d lines, more=%v, err=%v", len(res.Lines), res.More, err)
	}
}

func TestDockerLogsFollow(t *testing.T) {
	d := newFakeDaemon(t)
	lines := logLines(40)
	d.containers = []fakeContainer{{id: hexID(1), name: "web", state: "running", logs: lines}}
	c := NewDockerClient(d.socket)
	ctx := context.Background()

	// After line 30: the line itself is not repeated.
	res, err := c.Logs(ctx, "web", LogQuery{Limit: 100, AfterNS: lines[29].ns})
	if err != nil || texts(res.Lines) != "31,32,33,34,35,36,37,38,39,40" {
		t.Fatalf("after line 30: %q %v", texts(res.Lines), err)
	}
	// Nothing new.
	if res, _ := c.Logs(ctx, "web", LogQuery{Limit: 100, AfterNS: lines[39].ns}); len(res.Lines) != 0 {
		t.Errorf("after the last line: %q", texts(res.Lines))
	}
	// A backlog larger than one reply comes oldest first, so that asking
	// again from the last line given loses nothing.
	res, _ = c.Logs(ctx, "web", LogQuery{Limit: 4, AfterNS: lines[9].ns})
	if texts(res.Lines) != "11,12,13,14" {
		t.Errorf("first part of a backlog: %q", texts(res.Lines))
	}
	res, _ = c.Logs(ctx, "web", LogQuery{Limit: 4, AfterNS: res.Lines[3].TimeNS})
	if texts(res.Lines) != "15,16,17,18" {
		t.Errorf("second part of a backlog: %q", texts(res.Lines))
	}
}

func TestDockerLogsFramingAndOddLines(t *testing.T) {
	d := newFakeDaemon(t)
	long := strings.Repeat("x", MaxLogLineBytes+5000)
	odd := []fakeLog{
		{ns: logBase, text: "plain"},
		{ns: logBase + 1, text: ""},
		{ns: logBase + 2, stderr: true, text: "from stderr"},
		{ns: logBase + 3, text: long},
		{ns: logBase + 4, text: "esc \x1b[2J and bad \xff bytes"},
		{ns: logBase + 5, text: "last"},
	}
	d.containers = []fakeContainer{
		{id: hexID(1), name: "web", state: "running", logs: odd},
		{id: hexID(2), name: "term", state: "running", tty: true, logs: odd},
	}
	c := NewDockerClient(d.socket)
	for _, name := range []string{"web", "term"} {
		res, err := c.Logs(context.Background(), name, LogQuery{Limit: 50})
		if err != nil || len(res.Lines) != 6 {
			t.Fatalf("%s: %d lines, %v", name, len(res.Lines), err)
		}
		l := res.Lines
		if l[0].Text != "plain" || l[1].Text != "" || l[2].Text != "from stderr" || l[5].Text != "last" {
			t.Errorf("%s: lines = %q %q %q %q", name, l[0].Text, l[1].Text, l[2].Text, l[5].Text)
		}
		if len(l[3].Text) != MaxLogLineBytes || !l[3].Truncated || l[0].Truncated {
			t.Errorf("%s: the long line is %d bytes, truncated=%v", name, len(l[3].Text), l[3].Truncated)
		}
		for _, line := range l {
			if strings.HasSuffix(line.Text, "\r") {
				t.Errorf("%s: a line keeps its carriage return: %q", name, line.Text)
			}
		}
		if l[5].TimeNS != logBase+5 {
			t.Errorf("%s: time = %d", name, l[5].TimeNS)
		}
	}
	// The limit is enforced whatever is asked.
	d.mu.Lock()
	d.containers[0].logs = logLines(MaxLogLines + 300)
	d.mu.Unlock()
	if res, _ := c.Logs(context.Background(), "web", LogQuery{Limit: 1 << 30}); len(res.Lines) != MaxLogLines {
		t.Errorf("%d lines for an absurd limit", len(res.Lines))
	}
	// A reply never outgrows what a helper response can carry.
	d.mu.Lock()
	big := make([]fakeLog, 200)
	for i := range big {
		big[i] = fakeLog{ns: logBase + int64(i), text: fmt.Sprintf("%04d", i) + strings.Repeat("y", 6000)}
	}
	d.containers[0].logs = big
	d.mu.Unlock()
	res, err := c.Logs(context.Background(), "web", LogQuery{Limit: 200})
	size := 0
	for _, l := range res.Lines {
		size += len(l.Text)
	}
	if err != nil || size > maxLogReplyBytes || len(res.Lines) == 0 || !strings.HasPrefix(res.Lines[len(res.Lines)-1].Text, "0199") || !res.More {
		t.Errorf("large page: %d lines, %d bytes, more=%v, err=%v", len(res.Lines), size, res.More, err)
	}

	for name, bad := range map[string]string{"slash": "a/b", "empty": "", "option": "--tail", "missing": "nope"} {
		if _, err := c.Logs(context.Background(), bad, LogQuery{Limit: 1}); err == nil {
			t.Errorf("%s: read a log", name)
		}
	}
}
