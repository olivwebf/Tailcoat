package api

import (
	"net/http"

	"github.com/olivwebf/tailcoat/internal/checks"
)

// CheckSource supplies the health checks and their latest results.
// *checks.Runner implements it.
type CheckSource interface {
	Current() []checks.Status
}

// CheckList is the body of GET /v1/checks.
type CheckList struct {
	Checks []checks.Status `json:"checks"`
	// FailingCount is how many of them last failed.
	FailingCount int `json:"failing_count"`
}

// registerChecks adds the health-checks endpoint to mux. It takes no input,
// and what it returns does not say where a check connects.
func registerChecks(mux *http.ServeMux, src CheckSource) {
	mux.HandleFunc("GET /v1/checks", func(w http.ResponseWriter, r *http.Request) {
		out := CheckList{Checks: src.Current()}
		for _, c := range out.Checks {
			if c.OK != nil && !*c.OK {
				out.FailingCount++
			}
		}
		writeJSON(w, http.StatusOK, out)
	})
}
