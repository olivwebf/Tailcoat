package api

import (
	"net/http"
	"strconv"

	"github.com/olivwebf/tailcoat/internal/events"
)

const (
	defaultEventLimit = 50
	maxEventLimit     = 200
)

// EventSource supplies recorded events. *events.Log implements it.
type EventSource interface {
	After(after uint64, limit int) events.Page
	Latest(limit int) events.Page
}

// EventList is the body of GET /v1/events.
type EventList struct {
	// LogID identifies the record the sequence numbers belong to.
	LogID     string         `json:"log_id"`
	Events    []events.Event `json:"events"`
	LatestSeq uint64         `json:"latest_seq"`
	OldestSeq uint64         `json:"oldest_seq"`
	// More is true if there are further events after the last one here.
	More bool `json:"more"`
}

// registerEvents adds the events endpoint to mux. Its inputs are two
// numbers.
func registerEvents(mux *http.ServeMux, src EventSource) {
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit := defaultEventLimit
		if raw := q.Get("limit"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 || n > maxEventLimit {
				writeError(w, http.StatusBadRequest, "bad_request", "limit must be a number from 1 to "+strconv.Itoa(maxEventLimit))
				return
			}
			limit = n
		}
		var page events.Page
		if raw := q.Get("after"); raw != "" {
			after, err := strconv.ParseUint(raw, 10, 64)
			if err != nil {
				writeError(w, http.StatusBadRequest, "bad_request", "after must be an event's seq")
				return
			}
			page = src.After(after, limit)
		} else {
			page = src.Latest(limit)
		}
		writeJSON(w, http.StatusOK, EventList{LogID: page.LogID, Events: page.Events, LatestSeq: page.LatestSeq, OldestSeq: page.OldestSeq, More: page.More})
	})
}
