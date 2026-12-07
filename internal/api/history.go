package api

import (
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/olivwebf/tailcoat/internal/history"
	"github.com/olivwebf/tailcoat/internal/tailnet"
)

// HistorySource supplies recorded statistics. *history.Store implements it.
type HistorySource interface {
	Query(name string, now time.Time) (history.Result, bool)
	ForgetDisk(id string) (string, bool)
}

// HistoryForget is what the page needs to forget a disk that is gone. It is
// nil when the page may not.
type HistoryForget struct {
	// MayForget says whether an account may. It is the same answer as for
	// changing settings from the page.
	MayForget func(login string) bool
	// System says which disks are mounted now. One that is cannot be
	// forgotten: it would be recorded again at once, less its past.
	System SystemSource
	Log    *slog.Logger
}

// Forgetting is rare. This is far more than a person needs.
const (
	historyForgetRate  = 0.2
	historyForgetBurst = 8
)

var diskIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// HistoryResponse is the body of GET /v1/history.
type HistoryResponse struct {
	Range       string `json:"range"`
	StepSeconds int64  `json:"step_seconds"`
	// Start is when the first point's step began. Point i covers the
	// step_seconds starting at Start + i*step_seconds.
	Start  time.Time       `json:"start"`
	Points int             `json:"points"`
	Series []HistorySeries `json:"series"`
	// MayForget is whether the device asking may forget a disk that is no
	// longer mounted.
	MayForget bool `json:"may_forget"`
}

// HistorySeries is one series. A null in avg or max means no data for that
// step: the agent was not running, or the metric did not exist.
type HistorySeries struct {
	Metric string `json:"metric"`
	Label  string `json:"label,omitempty"`
	// ID names a disk's series in POST /v1/history/disks/{id}/forget.
	ID  string         `json:"id,omitempty"`
	Avg history.Values `json:"avg"`
	Max history.Values `json:"max"`
}

// registerHistory adds the history endpoint to mux.
//
// The only input is the name of a range, checked against the fixed list. A
// response is a few hundred points per series whatever the range, so its
// size does not depend on what is asked for.
//
// Forgetting a disk takes the disk's id from the address and nothing else:
// no mount point, no path. It removes only what the agent itself recorded.
func registerHistory(mux *http.ServeMux, src HistorySource, forget *HistoryForget) {
	may := func(r *http.Request) bool {
		if forget == nil || forget.MayForget == nil {
			return false
		}
		peer, _ := tailnet.PeerFrom(r.Context())
		return forget.MayForget(peer.Login)
	}
	limiter := newRateLimiter(historyForgetRate, historyForgetBurst)
	mux.HandleFunc("POST /v1/history/disks/{id}/forget", func(w http.ResponseWriter, r *http.Request) {
		if !may(r) {
			writeError(w, http.StatusForbidden, "forbidden", "this device may not change what the page records")
			return
		}
		if !limiter.allow(deviceKey(r.Context())) {
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many changes; wait a moment")
			return
		}
		id := r.PathValue("id")
		if !diskIDPattern.MatchString(id) {
			writeError(w, http.StatusNotFound, "not_found", "no such disk in the history")
			return
		}
		snap, err := forget.System.Snapshot()
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "cannot tell which disks are mounted right now")
			return
		}
		for _, d := range snap.Disks {
			if history.DiskID(d.Mount) == id {
				writeError(w, http.StatusConflict, "still_mounted", "that disk is still mounted; its history is kept while it is")
				return
			}
		}
		mount, ok := src.ForgetDisk(id)
		if !ok {
			writeError(w, http.StatusNotFound, "not_found", "no such disk in the history")
			return
		}
		peer, _ := tailnet.PeerFrom(r.Context())
		if forget.Log != nil {
			forget.Log.Info("a disk's history was forgotten from the page", "mount", mount, "login", peer.Login, "node", peer.Node)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	var names []string
	for _, r := range history.Ranges {
		names = append(names, r.Name)
	}
	badRange := "range must be one of " + strings.Join(names, ", ")

	mux.HandleFunc("GET /v1/history", func(w http.ResponseWriter, r *http.Request) {
		values := r.URL.Query()["range"]
		if len(values) != 1 {
			writeError(w, http.StatusBadRequest, "bad_request", badRange)
			return
		}
		res, ok := src.Query(values[0], time.Now())
		if !ok {
			writeError(w, http.StatusBadRequest, "bad_request", badRange)
			return
		}
		out := HistoryResponse{
			Range:       res.Range.Name,
			StepSeconds: int64(res.Range.Step / time.Second),
			Start:       res.Start,
			Points:      res.Range.Points,
			Series:      make([]HistorySeries, 0, len(res.Series)),
			MayForget:   may(r),
		}
		for _, s := range res.Series {
			hs := HistorySeries{Metric: s.Key.Metric, Label: s.Key.Label, Avg: s.Avg, Max: s.Max}
			if s.Key.Metric == history.MetricDisk {
				hs.ID = history.DiskID(s.Key.Label)
			}
			out.Series = append(out.Series, hs)
		}
		writeJSON(w, http.StatusOK, out)
	})
}
