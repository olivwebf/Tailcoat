package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/helper"
	"github.com/olivwebf/tailcoat/internal/jobs"
	"github.com/olivwebf/tailcoat/internal/timers"
)

type fakeJobs []jobs.Status

func (f fakeJobs) Current() []jobs.Status { return f }

type fakeTimers struct {
	list []timers.Timer
	err  error
}

func (f fakeTimers) List(context.Context) ([]timers.Timer, error) { return f.list, f.err }

func TestJobs(t *testing.T) {
	at := time.Date(2026, 11, 24, 3, 0, 0, 0, time.UTC)
	code := 3
	jobSrc := fakeJobs{{ID: "backup", Label: "Nightly backup", ExpectEverySeconds: 86400, ConsecutiveFailures: 2,
		LastRun: &jobs.Run{FinishedAt: at, DurationMS: 4200, ExitCode: 3, Output: "error: disk full\n"}}}
	timerSrc := fakeTimers{list: []timers.Timer{{Unit: "logrotate.timer", Activates: "logrotate.service", Active: true, LastRun: &at, LastResult: "exit-code", LastExitCode: &code}}}
	h := NewHandler(Sources{System: goodSystem(), Jobs: jobSrc, Timers: timerSrc}, quietLogger())

	var info Info
	json.Unmarshal(do(t, h, "GET", "/v1/info").Body.Bytes(), &info)
	if !reflect.DeepEqual(info.Capabilities, []string{"system", "jobs"}) {
		t.Errorf("capabilities = %v", info.Capabilities)
	}
	body := do(t, h, "GET", "/v1/jobs").Body.String()
	for _, want := range []string{
		`"jobs":[{"id":"backup","label":"Nightly backup","expect_every_seconds":86400,"last_run":{"finished_at":"2026-11-24T03:00:00Z","duration_ms":4200,"exit_code":3,"output":"error: disk full\n"},"consecutive_failures":2,"overdue":false}]`,
		`"timers":[{"unit":"logrotate.timer","activates":"logrotate.service","active":true,"last_run":"2026-11-24T03:00:00Z","last_result":"exit-code","last_exit_code":3,"running":false}]`,
		`"timers_known":true`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %s\n%s", want, body)
		}
	}
	// Timers that cannot be read just now: the jobs are still served.
	h = NewHandler(Sources{System: goodSystem(), Jobs: jobSrc, Timers: fakeTimers{err: errors.New("systemctl failed")}}, quietLogger())
	body = do(t, h, "GET", "/v1/jobs").Body.String()
	if !strings.Contains(body, `"timers":[]`) || !strings.Contains(body, `"timers_known":false`) || !strings.Contains(body, `"id":"backup"`) {
		t.Errorf("with timers unreadable: %s", body)
	}
	// Only one of the two configured.
	h = NewHandler(Sources{System: goodSystem(), Timers: timerSrc}, quietLogger())
	if body := do(t, h, "GET", "/v1/jobs").Body.String(); !strings.Contains(body, `"jobs":[]`) || !strings.Contains(body, "logrotate") {
		t.Errorf("timers only: %s", body)
	}
	if rec := do(t, NewHandler(Sources{System: goodSystem()}, quietLogger()), "GET", "/v1/jobs"); rec.Code != http.StatusNotFound {
		t.Errorf("with neither: %d", rec.Code)
	}
}

func TestHelperContainerStates(t *testing.T) {
	h := &containerHelper{resp: helper.Response{OK: true, Containers: []helper.Container{{Name: "web", State: "running"}, {Name: "db", State: "exited"}}}}
	src := HelperContainerStates{Runner: h}
	states, err := src.ContainerStates(context.Background())
	if err != nil || states["web"] != "running" || states["db"] != "exited" || len(states) != 2 {
		t.Errorf("states = %v, %v", states, err)
	}
	if len(h.calls) != 1 || h.calls[0].Op != helper.OpContainers {
		t.Errorf("helper calls = %+v", h.calls)
	}
	h.resp = helper.Response{Code: helper.CodeNotFound}
	if _, err := src.ContainerStates(context.Background()); err == nil {
		t.Error("a refusal was taken for an empty list")
	}
}

func TestCronEntriesInJobs(t *testing.T) {
	h := &containerHelper{resp: helper.Response{OK: true, Cron: []helper.CronEntry{
		{Source: "cron.d", File: "backup", User: "root", Schedule: "0 3 * * *", Program: "/usr/local/bin/backup.sh", JobID: "backup"},
		{Source: "daily", File: "logrotate", User: "root", Program: "logrotate"},
	}}}
	f := newServer(t, Sources{System: goodSystem(), Cron: true, Helper: h})
	c := f.client(false)

	_, body, _ := f.get(c, "/v1/info")
	if !strings.Contains(string(body), `"capabilities":["system","jobs"]`) {
		t.Errorf("info = %s", body)
	}
	resp, body, err := f.get(c, "/v1/jobs")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("jobs: %v %v", resp, err)
	}
	for _, want := range []string{
		`"cron":[{"source":"cron.d","file":"backup","user":"root","schedule":"0 3 * * *","program":"/usr/local/bin/backup.sh","job_id":"backup"},{"source":"daily","file":"logrotate","user":"root","program":"logrotate"}]`,
		`"cron_known":true`, `"cron_truncated":false`, `"jobs":[]`, `"timers":[]`,
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("body lacks %s\n%s", want, body)
		}
	}
	if len(h.calls) != 1 || h.calls[0].Op != helper.OpCron {
		t.Errorf("helper calls = %+v", h.calls)
	}
	// The answer is reused: reloading does not make the helper read
	// every crontab again.
	for i := 0; i < 5; i++ {
		f.get(c, "/v1/jobs")
	}
	if len(h.calls) != 1 {
		t.Errorf("6 requests made %d helper calls", len(h.calls))
	}

	// A crontab the helper could not read: the list says it is not whole.
	gap := &containerHelper{resp: helper.Response{OK: true, Truncated: true, Cron: []helper.CronEntry{{Source: "crontab", User: "root", Schedule: "@daily", Program: "x"}}}}
	f = newServer(t, Sources{System: goodSystem(), Cron: true, Helper: gap})
	c = f.client(false)
	if _, body, _ = f.get(c, "/v1/jobs"); !strings.Contains(string(body), `"cron_truncated":true`) || !strings.Contains(string(body), `"cron_known":true`) {
		t.Errorf("with a gap: %s", body)
	}

	// The helper refusing, or being down, is "not known", and the rest of
	// the answer still comes.
	down := &containerHelper{err: helper.ErrUnreachable}
	f = newServer(t, Sources{System: goodSystem(), Cron: true, Helper: down, Jobs: fakeJobs{{ID: "backup", Label: "Backup"}}})
	c = f.client(false)
	_, body, _ = f.get(c, "/v1/jobs")
	if !strings.Contains(string(body), `"cron":[]`) || !strings.Contains(string(body), `"cron_known":false`) || !strings.Contains(string(body), `"id":"backup"`) {
		t.Errorf("with the helper down: %s", body)
	}
}
