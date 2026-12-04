package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/olivwebf/tailcoat/internal/history"
)

// HistorySource supplies recorded statistics. *history.Store implements it.
type HistorySource interface {
	Query(name string, now time.Time) (history.Result, bool)
}

// HistoryResponse is the body of GET /v1/history.
type HistoryResponse struct {
	Range       string `json:"range"`
	StepSeconds int64  `json:"step_seconds"`
	// Start is when the first point's step began. Point i covers the
	// step_seconds starting at Start + i*step_seconds.
	Start  time.Time       `json:"start"`
	Points int             `json:"points"`
	Series []HistorySeries `json:"series"`
}

// HistorySeries is one series. A null in avg or max means no data for that
// step: the agent was not running, or the metric did not exist.
type HistorySeries struct {
	Metric string         `json:"metric"`
	Label  string         `json:"label,omitempty"`
	Avg    history.Values `json:"avg"`
	Max    history.Values `json:"max"`
}

// registerHistory adds the history endpoint to mux.
//
// The only input is the name of a range, checked against the fixed list. A
// response is a few hundred points per series whatever the range, so its
// size does not depend on what is asked for.
func registerHistory(mux *http.ServeMux, src HistorySource) {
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
		}
		for _, s := range res.Series {
			out.Series = append(out.Series, HistorySeries{Metric: s.Key.Metric, Label: s.Key.Label, Avg: s.Avg, Max: s.Max})
		}
		writeJSON(w, http.StatusOK, out)
	})
}
