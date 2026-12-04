package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/olivwebf/tailcoat/internal/security"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// DefaultDockerSocket is where the Docker daemon listens.
	DefaultDockerSocket = "/var/run/docker.sock"

	// dockerAPI is the oldest API version that has everything used here.
	// Docker 20.10 and later speak it.
	dockerAPI = "/v1.41"

	// MaxContainers bounds how many containers are reported.
	MaxContainers = 100

	// containerStopSeconds is how long Docker waits for a container to
	// stop by itself before killing it.
	containerStopSeconds = 10

	maxContainerText = 128
)

// containerNamePattern is what Docker accepts as a container name. It has no
// slash, so a name can be placed in a URL path as one segment.
var containerNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

// Container is what the helper reports about one container.
//
// It is deliberately little. A container's environment, command line,
// mounts and labels often hold passwords and tokens. None of them is here,
// and none is ever decoded: the structures Docker's replies are read into
// have no field for them.
type Container struct {
	// ID is the first 12 characters of the container's ID.
	ID    string `json:"id"`
	Name  string `json:"name"`
	Image string `json:"image"`
	// State is Docker's: created, running, paused, restarting, removing,
	// exited or dead.
	State string `json:"state"`
	// Health is healthy, unhealthy or starting, for a container that has
	// a health check. Empty otherwise.
	Health string `json:"health,omitempty"`
	// StartedAt is when the container last started. FinishedAt and
	// ExitCode are set for one that has stopped.
	StartedAt    *time.Time `json:"started_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
	ExitCode     *int       `json:"exit_code,omitempty"`
	RestartCount int        `json:"restart_count"`
	// CPUPercent is CPU in use since the previous reading, where 100 is
	// one whole core. Absent on the first reading and for a container
	// that is not running.
	CPUPercent *float64 `json:"cpu_percent,omitempty"`
	// MemoryBytes is memory in use, not counting file cache that can be
	// dropped. MemoryLimitBytes is absent if the container has no limit.
	MemoryBytes      *uint64 `json:"memory_bytes,omitempty"`
	MemoryLimitBytes *uint64 `json:"memory_limit_bytes,omitempty"`
	// Project and Service are the Compose project and service the
	// container belongs to, if any.
	Project string `json:"project,omitempty"`
	Service string `json:"service,omitempty"`
}

// Docker is what the helper needs from a container runtime.
type Docker interface {
	// List reports every container, running or not. truncated is true if
	// there were more than MaxContainers.
	List(ctx context.Context) (list []Container, truncated bool, err error)
	// Act starts, stops or restarts the container with exactly this
	// name.
	Act(ctx context.Context, verb, name string) error
	// Logs reads part of the log of the container with exactly this
	// name.
	Logs(ctx context.Context, name string, q LogQuery) (LogResult, error)
	// Published lists the host ports Docker forwards to running
	// containers. None, and no error, if Docker is not installed.
	Published(ctx context.Context) ([]security.PublishedPort, error)
}

// DockerClient talks to the Docker daemon over its Unix socket.
type DockerClient struct {
	http   *http.Client
	socket string

	mu   sync.Mutex
	prev map[string]cpuSample
}

// cpuSample is one reading of a container's cumulative CPU time.
type cpuSample struct {
	container uint64
	system    uint64
}

// NewDockerClient returns a client for the daemon listening at socket.
func NewDockerClient(socket string) *DockerClient {
	return &DockerClient{
		socket: socket,
		prev:   map[string]cpuSample{},
		http: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				// Every request goes to the socket, whatever its URL
				// says.
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", socket)
				},
				MaxIdleConns:       2,
				IdleConnTimeout:    30 * time.Second,
				DisableCompression: true,
			},
		},
	}
}

// The structures below name only the fields that are reported. Anything
// else in Docker's reply is skipped by the decoder.

type dockerListEntry struct {
	ID    string   `json:"Id"`
	Names []string `json:"Names"`
	Image string   `json:"Image"`
	State string   `json:"State"`
	// Labels are where people put things: tokens, addresses, routing
	// rules. So they are not decoded as a set. These two, which Compose
	// writes and which only name the project and the service, are the
	// only ones the helper ever holds; the decoder drops the rest.
	Labels struct {
		Project string `json:"com.docker.compose.project"`
		Service string `json:"com.docker.compose.service"`
	} `json:"Labels"`
}

type dockerInspect struct {
	RestartCount int `json:"RestartCount"`
	State        struct {
		Status     string    `json:"Status"`
		ExitCode   int       `json:"ExitCode"`
		StartedAt  time.Time `json:"StartedAt"`
		FinishedAt time.Time `json:"FinishedAt"`
		Health     *struct {
			Status string `json:"Status"`
		} `json:"Health"`
	} `json:"State"`
}

type dockerStats struct {
	CPU struct {
		Usage struct {
			Total uint64 `json:"total_usage"`
		} `json:"cpu_usage"`
		System     uint64 `json:"system_cpu_usage"`
		OnlineCPUs int    `json:"online_cpus"`
	} `json:"cpu_stats"`
	Memory struct {
		Usage uint64 `json:"usage"`
		Limit uint64 `json:"limit"`
		Stats struct {
			InactiveFile      uint64 `json:"inactive_file"`
			TotalInactiveFile uint64 `json:"total_inactive_file"`
		} `json:"stats"`
	} `json:"memory_stats"`
}

// get fetches path and decodes at most max bytes of the reply into out.
func (d *DockerClient) get(ctx context.Context, path string, max int64, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+dockerAPI+path, nil)
	if err != nil {
		return err
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return errors.New("cannot reach the Docker daemon")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("the Docker daemon answered with status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return errors.New("the Docker daemon's reply could not be read")
	}
	if int64(len(data)) > max {
		return errors.New("the Docker daemon's reply was too large")
	}
	if err := json.Unmarshal(data, out); err != nil {
		return errors.New("the Docker daemon's reply was not understood")
	}
	return nil
}

// List reports every container.
func (d *DockerClient) List(ctx context.Context) ([]Container, bool, error) {
	var entries []dockerListEntry
	if err := d.get(ctx, "/containers/json?all=1", 8<<20, &entries); err != nil {
		return nil, false, err
	}
	sort.Slice(entries, func(i, j int) bool { return containerName(entries[i]) < containerName(entries[j]) })
	truncated := len(entries) > MaxContainers
	if truncated {
		entries = entries[:MaxContainers]
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	seen := map[string]bool{}
	out := make([]Container, 0, len(entries))
	for _, e := range entries {
		// A container ID is 64 hex characters. Anything else is not
		// placed in a URL.
		if !containerIDPattern.MatchString(e.ID) {
			continue
		}
		seen[e.ID] = true
		c := Container{
			ID:      e.ID[:12],
			Name:    cleanText(containerName(e)),
			Image:   cleanText(e.Image),
			State:   cleanText(e.State),
			Project: cleanText(e.Labels.Project),
			Service: cleanText(e.Labels.Service),
		}

		// The details are best effort: a container can vanish between
		// the list and the question about it.
		var in dockerInspect
		if err := d.get(ctx, "/containers/"+e.ID+"/json", 2<<20, &in); err == nil {
			c.RestartCount = in.RestartCount
			if in.State.Health != nil {
				c.Health = cleanText(in.State.Health.Status)
			}
			if started := in.State.StartedAt; started.Year() > 1970 {
				started = started.UTC().Truncate(time.Second)
				c.StartedAt = &started
			}
			if e.State == "exited" || e.State == "dead" {
				code := in.State.ExitCode
				c.ExitCode = &code
				if finished := in.State.FinishedAt; finished.Year() > 1970 {
					finished = finished.UTC().Truncate(time.Second)
					c.FinishedAt = &finished
				}
			}
		}
		if e.State == "running" {
			var st dockerStats
			// one-shot: answer from one reading at once. Without it
			// Docker waits a second per container to take two. CPU
			// use is worked out from this reading and the last one.
			if err := d.get(ctx, "/containers/"+e.ID+"/stats?stream=false&one-shot=true", 1<<20, &st); err == nil {
				d.fillStats(&c, e.ID, st)
			}
		} else {
			delete(d.prev, e.ID)
		}
		out = append(out, c)
	}
	for id := range d.prev {
		if !seen[id] {
			delete(d.prev, id)
		}
	}
	// Containers of one Compose project together, those in none first.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Project < out[j].Project })
	return out, truncated, nil
}

func (d *DockerClient) fillStats(c *Container, id string, st dockerStats) {
	inactive := st.Memory.Stats.InactiveFile
	if inactive == 0 {
		inactive = st.Memory.Stats.TotalInactiveFile
	}
	if st.Memory.Usage > 0 {
		used := st.Memory.Usage
		if inactive < used {
			used -= inactive
		}
		c.MemoryBytes = &used
	}
	// "No limit" is reported as a number near the largest there is.
	if limit := st.Memory.Limit; limit > 0 && limit < 1<<60 {
		c.MemoryLimitBytes = &limit
	}

	now := cpuSample{container: st.CPU.Usage.Total, system: st.CPU.System}
	if before, ok := d.prev[id]; ok && now.system > before.system && now.container >= before.container {
		cpus := st.CPU.OnlineCPUs
		if cpus < 1 {
			cpus = 1
		}
		pct := float64(now.container-before.container) / float64(now.system-before.system) * float64(cpus) * 100
		pct = float64(int64(pct*10+0.5)) / 10
		c.CPUPercent = &pct
	}
	if now.system > 0 {
		d.prev[id] = now
	}
}

var containerIDPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// containerVerbs are the only things Act can ask of Docker.
var containerVerbs = map[string]string{"start": "start", "stop": "stop", "restart": "restart"}

// Act starts, stops or restarts the container named name.
//
// Docker itself would accept the start of a container's ID in place of a
// name, so a name made only of the letters a to f and digits could act on a
// different container than the owner meant. The name is therefore looked up
// first, as an exact name, and the action is sent to the full ID it has.
func (d *DockerClient) Act(ctx context.Context, verb, name string) error {
	action, ok := containerVerbs[verb]
	if !ok {
		return errors.New("container verb is not acceptable")
	}
	id, err := d.resolveName(ctx, name)
	if err != nil {
		return err
	}

	path := "/containers/" + id + "/" + action
	if action != "start" {
		path += fmt.Sprintf("?t=%d", containerStopSeconds)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker"+dockerAPI+path, nil)
	if err != nil {
		return err
	}
	resp, err := d.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("cannot reach the Docker daemon")
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusNotModified:
		// 304: it was already started, or already stopped.
		return nil
	}
	return fmt.Errorf("the Docker daemon answered with status %d", resp.StatusCode)
}

// containerName is the container's first name without its leading slash.
func containerName(e dockerListEntry) string {
	if len(e.Names) == 0 {
		return ""
	}
	return strings.TrimPrefix(e.Names[0], "/")
}

// cleanText makes a string from Docker safe to pass on: valid UTF-8, no
// control characters, and bounded.
func cleanText(s string) string {
	out := make([]rune, 0, len(s))
	size := 0
	for _, r := range s {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			r = '�'
		}
		n := utf8.RuneLen(r)
		if size+n > maxContainerText {
			break
		}
		out = append(out, r)
		size += n
	}
	return string(out)
}

// dockerPortsEntry is the part of a container list entry that says which
// ports it publishes on the host.
type dockerPortsEntry struct {
	Ports []struct {
		IP         string `json:"IP"`
		PublicPort int    `json:"PublicPort"`
		Type       string `json:"Type"`
	} `json:"Ports"`
}

// Published lists the host ports Docker forwards to running containers.
// Docker's own forwarding rules take that traffic before ufw sees it, so
// these ports are open whatever ufw's rules say.
func (d *DockerClient) Published(ctx context.Context) ([]security.PublishedPort, error) {
	if _, err := os.Stat(d.socket); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var entries []dockerPortsEntry
	if err := d.get(ctx, "/containers/json", 8<<20, &entries); err != nil {
		return nil, err
	}
	var out []security.PublishedPort
	seen := map[security.PublishedPort]bool{}
	for _, e := range entries {
		for _, p := range e.Ports {
			if p.PublicPort < 1 || p.PublicPort > 65535 || (p.Type != "tcp" && p.Type != "udp") {
				continue
			}
			pp := security.PublishedPort{Proto: p.Type, Port: p.PublicPort, IP: p.IP}
			if seen[pp] {
				continue
			}
			seen[pp] = true
			out = append(out, pp)
			if len(out) >= security.MaxPublished {
				return out, nil
			}
		}
	}
	return out, nil
}
