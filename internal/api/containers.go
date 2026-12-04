package api

import (
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/olivwebf/tailcoat/internal/helper"
)

// containerListFor is how long the helper's answer is reused.
const containerListFor = 5 * time.Second

// ContainerList is the body of GET /v1/containers.
type ContainerList struct {
	Containers []helper.Container `json:"containers"`
	// Truncated is true if the server has more containers than are
	// listed.
	Truncated bool `json:"truncated"`
}

// registerContainers adds the container list to mux.
//
// The agent cannot see Docker. Access to Docker's socket is as good as root,
// and the agent is the part that faces the network. So the list comes from
// the helper, which reads the config itself to decide whether containers
// may be shown, and passes on only a few fields of each. The request takes
// no input.
func registerContainers(mux *http.ServeMux, runner ActionRunner, log *slog.Logger) {
	var (
		mu       sync.Mutex
		at       time.Time
		cached   *ContainerList
		failedAt time.Time
		loggedAt time.Time
	)
	// read returns the list, from the cache or the helper. It holds the
	// lock, so that only one request at a time asks the helper.
	read := func() (*ContainerList, bool) {
		mu.Lock()
		defer mu.Unlock()
		if cached != nil && time.Since(at) < containerListFor {
			return cached, true
		}
		// After a failure, answer the same for a moment without asking
		// again: when Docker has hung, each asking takes seconds, and
		// the requests waiting behind this one would each pay it.
		if time.Since(failedAt) < containerListFor {
			return nil, false
		}
		resp, err := runner.Do(helper.Request{Op: helper.OpContainers})
		if err != nil || !resp.OK {
			failedAt = time.Now()
			if time.Since(loggedAt) >= time.Minute {
				loggedAt = time.Now()
				log.Warn("cannot read the container list from the helper; are tailcoat-helper and Docker running?")
			}
			cached = nil
			return nil, false
		}
		list := resp.Containers
		if list == nil {
			list = []helper.Container{}
		}
		// A new value each time, never changed once made, so it can be
		// written out after the lock is let go.
		cached, at = &ContainerList{Containers: list, Truncated: resp.Truncated}, time.Now()
		return cached, true
	}
	mux.HandleFunc("GET /v1/containers", func(w http.ResponseWriter, r *http.Request) {
		// The answer is written with the lock released. A client can
		// take as long as it likes to read, up to the write timeout;
		// one that held the lock while it dawdled would keep every
		// other device waiting behind it.
		list, ok := read()
		if !ok {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "containers cannot be read right now")
			return
		}
		writeJSON(w, http.StatusOK, list)
	})
}
