package api

import (
	"context"
	"net/http"

	"github.com/olivwebf/tailcoat/internal/processes"
)

// ProcessSource supplies the heaviest processes. *processes.Reader
// implements it.
type ProcessSource interface {
	Current(ctx context.Context) processes.List
}

// registerProcesses adds the process list to mux. It takes no input: not a
// count, not a sort order, and nothing that names a process. It is a view.
// There is no endpoint that signals or ends a process.
func registerProcesses(mux *http.ServeMux, src ProcessSource) {
	mux.HandleFunc("GET /v1/processes", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, src.Current(r.Context()))
	})
}
