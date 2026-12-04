// Package jobs records how the owner's scheduled jobs went.
//
// cron and systemd say when a job started. Neither says, in a form a
// program can rely on, whether it worked. So a job tells the agent itself:
// the owner puts "tailcoat job run <id> --" in front of the command, and
// that wrapper runs the command and reports its exit code and how long it
// took. The agent keeps the latest result of each job, which is what lets an
// alert fire when a backup fails or stops happening.
package jobs

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/statefile"
)

const (
	// FileName is the job results' file inside the state directory.
	FileName = "jobs.json"

	fileVersion = 1
	maxFileSize = 1 << 20

	// MaxOutput is how much of a job's output is kept: the end of it,
	// where the error usually is.
	MaxOutput = 2 << 10

	// MaxDuration is the longest run that is believed.
	MaxDuration = 30 * 24 * time.Hour

	// reportsPerMinute is how many results one user may report in a
	// minute, across all jobs.
	reportsPerMinute = 30
)

// Report is what a wrapper sends when a job ends.
type Report struct {
	ID         string `json:"id"`
	DurationMS int64  `json:"duration_ms"`
	// ExitCode is the command's exit status, or -1 if it was killed by a
	// signal or could not be started.
	ExitCode int `json:"exit_code"`
	// Output is the end of what the command printed. It is kept only if
	// the job's config asks for it.
	Output string `json:"output,omitempty"`
}

// Run is one finished run of a job.
type Run struct {
	FinishedAt time.Time `json:"finished_at"`
	DurationMS int64     `json:"duration_ms"`
	ExitCode   int       `json:"exit_code"`
	Output     string    `json:"output,omitempty"`
}

// Status is one job and what is known of it, as served to a client.
type Status struct {
	ID                 string `json:"id"`
	Label              string `json:"label"`
	ExpectEverySeconds int    `json:"expect_every_seconds,omitempty"`
	// LastRun is absent until the job has reported once.
	LastRun *Run `json:"last_run,omitempty"`
	// LastSuccessAt is when a run last exited with status 0.
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	// ConsecutiveFailures counts the failed runs since the last success.
	ConsecutiveFailures int `json:"consecutive_failures"`
	// Overdue is true if the job should have reported by now and has
	// not. Always false for a job with no expect_every_seconds.
	Overdue bool `json:"overdue"`
}

// State is what an alert rule needs to know about a job.
type State struct {
	HasRun     bool
	LastFailed bool
	Overdue    bool
}

type record struct {
	// FirstSeen is when the agent first knew of the job. A job that has
	// never reported is overdue counting from here, not from forever.
	FirstSeen     time.Time  `json:"first_seen"`
	Last          *Run       `json:"last,omitempty"`
	LastSuccessAt *time.Time `json:"last_success_at,omitempty"`
	Failures      int        `json:"failures,omitempty"`
}

// Store holds the jobs' results. It is safe for use by several goroutines.
type Store struct {
	jobs []config.Job
	path string
	log  *slog.Logger
	now  func() time.Time
	// lookup resolves a user name to its numeric ID.
	lookup func(name string) (uint32, bool)

	mu      sync.Mutex
	records map[string]*record
	dirty   bool
	recent  map[uint32][]time.Time
	// warnedAt is when a refused report was last logged.
	warnedAt time.Time
}

// Path returns the job results' place in a state directory.
func Path(stateDir string) string { return filepath.Join(stateDir, FileName) }

// Open returns a store for the config's jobs, loading saved results from
// path if there are any. An empty path keeps results in memory only.
func Open(cfg []config.Job, path string, log *slog.Logger) *Store {
	s := &Store{jobs: cfg, path: path, log: log, now: time.Now, lookup: lookupUser, records: map[string]*record{}, recent: map[uint32][]time.Time{}}
	s.load()
	now := s.now().UTC().Truncate(time.Second)
	for _, j := range cfg {
		if s.records[j.ID] == nil {
			s.records[j.ID] = &record{FirstSeen: now}
			s.dirty = true
		}
	}
	return s
}

func lookupUser(name string) (uint32, bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	return uint32(n), err == nil
}

type fileFormat struct {
	Version int                `json:"version"`
	Jobs    map[string]*record `json:"jobs"`
}

func (s *Store) load() {
	if s.path == "" {
		return
	}
	data, err := statefile.Read(s.path, maxFileSize)
	if err != nil {
		if !errors.Is(err, statefile.ErrNotExist) {
			s.log.Warn("saved job results cannot be used; starting afresh")
		}
		return
	}
	var in fileFormat
	if err := json.Unmarshal(data, &in); err != nil || in.Version != fileVersion || len(in.Jobs) > config.MaxJobs {
		s.log.Warn("saved job results cannot be used; starting afresh")
		return
	}
	known := map[string]bool{}
	for _, j := range s.jobs {
		known[j.ID] = true
	}
	for id, r := range in.Jobs {
		// Keep a result only for a job that still exists and only if it
		// is something this agent could have written.
		if r == nil || !known[id] || r.FirstSeen.IsZero() || r.Failures < 0 {
			continue
		}
		if r.Last != nil && (len(r.Last.Output) > MaxOutput || clean(r.Last.Output) != r.Last.Output || r.Last.DurationMS < 0) {
			continue
		}
		s.records[id] = r
	}
}

// SaveIfChanged writes the results to disk if any have changed.
func (s *Store) SaveIfChanged() error {
	if s.path == "" {
		return nil
	}
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	data, err := json.Marshal(fileFormat{Version: fileVersion, Jobs: s.records})
	s.dirty = false
	s.mu.Unlock()
	if err == nil {
		err = statefile.Write(s.path, data)
	}
	if err != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
	}
	return err
}

// Errors Record returns. Their text is sent back to the wrapper, which shows
// it to whoever ran the job.
// maxLimitedUsers is more users than the config's jobs can name between them.
const maxLimitedUsers = config.MaxJobs*config.MaxJobUsers + 1

var (
	ErrUnknownJob = errors.New("no job with that id is listed under [[jobs]] in the server's config")
	ErrNotAllowed = errors.New("this user may not report for that job; add the user to the job's users in the config")
	ErrBadReport  = errors.New("the report is not valid")
	ErrTooMany    = errors.New("too many reports; try again in a minute")
)

// Record stores the result of a run reported by the local user uid.
//
// Any local user can reach the socket this arrives on, so the report is
// believed only so far: the user must be root or be named by the job, the
// figures must be possible, and the time of the run is the agent's own
// clock, not anything the report says.
func (s *Store) Record(uid uint32, rep Report) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()

	var job *config.Job
	for i := range s.jobs {
		if s.jobs[i].ID == rep.ID {
			job = &s.jobs[i]
		}
	}
	if job == nil {
		return ErrUnknownJob
	}
	allowed := uid == 0
	for _, name := range job.Users {
		if id, ok := s.lookup(name); ok && id == uid {
			allowed = true
		}
	}
	if !allowed {
		return ErrNotAllowed
	}

	// The limit comes after the question of who is asking, and is kept
	// only for users a job names. Anyone can reach the socket, under as
	// many user numbers as they can borrow; if each of them had an entry
	// here, the entries would have to be thrown away when they grew too
	// many, and with them every honest user's count.
	recent := s.recent[uid][:0]
	for _, t := range s.recent[uid] {
		if now.Sub(t) < time.Minute && !t.After(now) {
			recent = append(recent, t)
		}
	}
	s.recent[uid] = recent
	if len(recent) >= reportsPerMinute {
		return ErrTooMany
	}
	s.recent[uid] = append(s.recent[uid], now)
	if len(s.recent) > maxLimitedUsers {
		// More users than the config can name. Drop the idle ones.
		for id, times := range s.recent {
			if id != uid && (len(times) == 0 || now.Sub(times[len(times)-1]) >= time.Minute) {
				delete(s.recent, id)
			}
		}
	}

	// Compared in milliseconds: converting an absurd figure to a Duration
	// first would overflow and could make it look reasonable.
	if rep.DurationMS < 0 || rep.DurationMS > MaxDuration.Milliseconds() || rep.ExitCode < -1 || rep.ExitCode > 255 {
		return ErrBadReport
	}

	run := &Run{FinishedAt: now.UTC().Truncate(time.Second), DurationMS: rep.DurationMS, ExitCode: rep.ExitCode}
	if job.KeepOutput {
		run.Output = clean(tail(rep.Output, MaxOutput))
	}
	r := s.records[job.ID]
	if r == nil {
		r = &record{FirstSeen: run.FinishedAt}
		s.records[job.ID] = r
	}
	r.Last = run
	if rep.ExitCode == 0 {
		r.Failures = 0
		r.LastSuccessAt = &run.FinishedAt
	} else {
		r.Failures++
	}
	s.dirty = true
	return nil
}

// overdue reports whether a job with an expected interval has gone too long
// without reporting. A tenth of the interval, and at least five minutes, is
// allowed for a run that starts late or takes a while.
func overdue(j config.Job, r *record, now time.Time) bool {
	if j.ExpectEverySeconds <= 0 || r == nil {
		return false
	}
	every := time.Duration(j.ExpectEverySeconds) * time.Second
	grace := every / 10
	if grace < 5*time.Minute {
		grace = 5 * time.Minute
	}
	since := r.FirstSeen
	if r.Last != nil && r.Last.FinishedAt.After(since) {
		since = r.Last.FinishedAt
	}
	return now.Sub(since) > every+grace
}

// Current returns every job with its latest result, in config order.
func (s *Store) Current() []Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	out := make([]Status, 0, len(s.jobs))
	for _, j := range s.jobs {
		st := Status{ID: j.ID, Label: j.Label, ExpectEverySeconds: j.ExpectEverySeconds}
		if r := s.records[j.ID]; r != nil {
			if r.Last != nil {
				run := *r.Last
				st.LastRun = &run
			}
			if r.LastSuccessAt != nil {
				t := *r.LastSuccessAt
				st.LastSuccessAt = &t
			}
			st.ConsecutiveFailures = r.Failures
			st.Overdue = overdue(j, r, now)
		}
		out = append(out, st)
	}
	return out
}

// States returns what alert rules need, by job ID.
func (s *Store) States() map[string]State {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	out := make(map[string]State, len(s.jobs))
	for _, j := range s.jobs {
		r := s.records[j.ID]
		st := State{Overdue: overdue(j, r, now)}
		if r != nil && r.Last != nil {
			st.HasRun, st.LastFailed = true, r.Last.ExitCode != 0
		}
		out[j.ID] = st
	}
	return out
}

// tail returns the last max bytes of s, starting at a character boundary.
func tail(s string, max int) string {
	if len(s) <= max {
		return s
	}
	s = s[len(s)-max:]
	for len(s) > 0 && !utf8.RuneStart(s[0]) {
		s = s[1:]
	}
	return s
}

// clean makes output safe to store and pass on: valid UTF-8, and no control
// characters but newline and tab. What a job prints is shown to the owner as
// text and must not be able to do anything to the screen it is shown on.
func clean(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
		case r == utf8.RuneError || r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp):
			r = '�'
		}
		out = append(out, r)
	}
	return string(out)
}
