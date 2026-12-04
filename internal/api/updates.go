package api

import (
	"net/http"

	"github.com/olivwebf/tailcoat/internal/updates"
)

// UpdateSource supplies pending package updates. *updates.Reader implements
// it.
type UpdateSource interface {
	Current() (updates.Status, bool)
}

// registerUpdates adds the pending-updates endpoint to mux. It takes no
// input. The figures are worked out in the background, since asking the
// package manager takes seconds; a request only reads the last answer.
func registerUpdates(mux *http.ServeMux, src UpdateSource) {
	mux.HandleFunc("GET /v1/updates", func(w http.ResponseWriter, r *http.Request) {
		st, ok := src.Current()
		if !ok {
			writeError(w, http.StatusServiceUnavailable, "unavailable", "pending updates have not been worked out yet")
			return
		}
		writeJSON(w, http.StatusOK, st)
	})
}
