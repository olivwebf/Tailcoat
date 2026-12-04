package api

import (
	"net/http"

	"github.com/olivwebf/tailcoat/internal/alerts"
)

// AlertSource supplies the alert rules and their states. *alerts.Engine
// implements it.
type AlertSource interface {
	Current() []alerts.Status
}

// AlertList is the body of GET /v1/alerts.
type AlertList struct {
	Alerts []alerts.Status `json:"alerts"`
	// FiringCount is how many of them are firing.
	FiringCount int `json:"firing_count"`
}

// registerAlerts adds the alerts endpoint to mux. It takes no input.
func registerAlerts(mux *http.ServeMux, src AlertSource) {
	mux.HandleFunc("GET /v1/alerts", func(w http.ResponseWriter, r *http.Request) {
		out := AlertList{Alerts: src.Current()}
		for _, a := range out.Alerts {
			if a.State == alerts.StateFiring {
				out.FiringCount++
			}
		}
		writeJSON(w, http.StatusOK, out)
	})
}
