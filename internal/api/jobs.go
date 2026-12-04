package api

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/olivwebf/tailcoat/internal/helper"
	"github.com/olivwebf/tailcoat/internal/jobs"
	"github.com/olivwebf/tailcoat/internal/timers"
)

// JobSource supplies the reporting jobs and their latest results.
// *jobs.Store implements it.
type JobSource interface {
	Current() []jobs.Status
}

// TimerSource supplies systemd's timers. *timers.Reader implements it.
type TimerSource interface {
	List(ctx context.Context) ([]timers.Timer, error)
}

// JobList is the body of GET /v1/jobs.
type JobList struct {
	// Jobs are the jobs that report their own results, from [[jobs]] in
	// the config.
	Jobs []jobs.Status `json:"jobs"`
	// Timers are systemd's timers, if the config shows them.
	Timers []timers.Timer `json:"timers"`
	// TimersKnown is false if timers are shown but could not be read
	// just now.
	TimersKnown bool `json:"timers_known"`
	// Cron is the entries in the server's crontabs, if the config shows
	// them, and CronKnown whether they could be read just now.
	Cron      []helper.CronEntry `json:"cron"`
	CronKnown bool               `json:"cron_known"`
	// CronTruncated is true if there is more than is listed: too many
	// entries, or a crontab that could not be read.
	CronTruncated bool `json:"cron_truncated"`
}

// cronListFor is how long the helper's reading of the crontabs is reused.
const cronListFor = 30 * time.Second

// cronReader asks the helper for the cron entries, on behalf of whichever
// device asks, and remembers the answer for a while.
type cronReader struct {
	runner ActionRunner

	mu        sync.Mutex
	at        time.Time
	cached    []helper.CronEntry
	known     bool
	truncated bool
}

func (c *cronReader) read() (list []helper.CronEntry, known, truncated bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && time.Since(c.at) < cronListFor {
		return c.cached, c.known, c.truncated
	}
	resp, err := c.runner.Do(helper.Request{Op: helper.OpCron})
	c.at, c.cached, c.known, c.truncated = time.Now(), []helper.CronEntry{}, false, false
	if err == nil && resp.OK {
		c.known, c.truncated = true, resp.Truncated
		if resp.Cron != nil {
			c.cached = resp.Cron
		}
	}
	return c.cached, c.known, c.truncated
}

// registerJobs adds the scheduled-jobs endpoint to mux. It takes no input.
// cronRunner is the helper, or nil if the config does not show cron entries.
func registerJobs(mux *http.ServeMux, jobSrc JobSource, timerSrc TimerSource, cronRunner ActionRunner) {
	var cron *cronReader
	if cronRunner != nil {
		cron = &cronReader{runner: cronRunner}
	}
	mux.HandleFunc("GET /v1/jobs", func(w http.ResponseWriter, r *http.Request) {
		out := JobList{Jobs: []jobs.Status{}, Timers: []timers.Timer{}, Cron: []helper.CronEntry{}}
		if cron != nil {
			out.Cron, out.CronKnown, out.CronTruncated = cron.read()
		}
		if jobSrc != nil {
			out.Jobs = jobSrc.Current()
		}
		if timerSrc != nil {
			if list, err := timerSrc.List(r.Context()); err == nil {
				out.Timers, out.TimersKnown = list, true
			}
		}
		writeJSON(w, http.StatusOK, out)
	})
}

// HelperContainerStates reads each container's state through the helper,
// for the parts of the agent that watch containers without a request asking:
// alert rules and the event timeline.
//
// What decides whether the helper will list containers is the config it
// reads.
type HelperContainerStates struct {
	Runner ActionRunner
}

// ContainerStates returns every container's state, by name.
func (h HelperContainerStates) ContainerStates(context.Context) (map[string]string, error) {
	resp, err := h.Runner.Do(helper.Request{Op: helper.OpContainers})
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, errors.New("the helper refused")
	}
	out := make(map[string]string, len(resp.Containers))
	for _, c := range resp.Containers {
		out[c.Name] = c.State
	}
	return out, nil
}
