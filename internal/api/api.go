// Package api serves the JSON API that Tailcoat's web page is built on.
package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"

	"github.com/olivwebf/tailcoat/internal/actions"
	"github.com/olivwebf/tailcoat/internal/logs"
	"github.com/olivwebf/tailcoat/internal/services"
	"github.com/olivwebf/tailcoat/internal/sysinfo"
	"github.com/olivwebf/tailcoat/internal/tailnet"
	"github.com/olivwebf/tailcoat/internal/version"
)

// SystemSource supplies system statistics. *sysinfo.Sampler implements it.
type SystemSource interface {
	Snapshot() (sysinfo.Snapshot, error)
	Host() (sysinfo.Host, error)
}

// ServiceSource supplies the state of the watched units. *services.Reader
// implements it.
type ServiceSource interface {
	Statuses(ctx context.Context) ([]services.Status, error)
}

// Sources are the data providers behind the API. Services is nil when no
// units are watched or systemd is unavailable; the endpoint and the
// capability are then absent.
type Sources struct {
	// Page identifies the page's code, reported in /v1/info. See
	// web.PageID.
	Page     string
	System   SystemSource
	Services ServiceSource
	// Logs is nil, or empty, when the config lists no logs.
	Logs *logs.Set
	// Actions is the config's action list, and Helper carries a request
	// to the privileged helper. Both are empty when no actions are
	// configured.
	Actions []actions.Info
	Helper  ActionRunner
	// MayRun reports whether a Tailscale account may run actions. Nil
	// means every account may. The helper decides; this is for telling
	// the page.
	MayRun func(login string) bool
	// Containers is true when the config lets the page list containers.
	// The list comes through Helper.
	Containers bool
	// History is nil when the agent keeps no history.
	History HistorySource
	// HistoryMayForget says whether an account may forget a disk that is
	// no longer mounted. Nil means nobody may.
	HistoryMayForget func(login string) bool
	// Events is nil when the agent keeps no record of events.
	Events EventSource
	// Alerts is nil when the config lists no alert rules.
	Alerts AlertSource
	// Jobs is nil when the config lists no reporting jobs, and Timers is
	// nil when it does not show systemd's timers.
	Jobs   JobSource
	Timers TimerSource
	// Cron is true when the config lets the page see cron entries. They
	// come through Helper.
	Cron bool
	// Checks is nil when the config lists no health checks.
	Checks CheckSource
	// Updates is nil when the config does not show pending updates, or
	// this is not a system whose package manager is supported.
	Updates UpdateSource
	// Security is nil when the config does not show the security
	// overview.
	Security SecuritySource
	// Hardware is nil when the config does not show the hardware view.
	Hardware *HardwareSource
	// Processes is nil when the config does not show processes.
	Processes ProcessSource
	// Settings is nil unless the config lets the page change settings.
	Settings *Settings
	// Servers are the other machines running Tailcoat that the config
	// has the page link to.
	Servers []ServerLink
	// Push is nil unless the config lets browsers ask for notifications.
	Push *Push
}

// Info is the body of GET /v1/info.
type Info struct {
	AgentVersion string   `json:"agent_version"`
	Protocol     int      `json:"protocol"`
	Hostname     string   `json:"hostname"`
	Capabilities []string `json:"capabilities"`
	// Page identifies the page's code this agent serves. A tab loaded
	// from other code reloads.
	Page string    `json:"page,omitempty"`
	You  *PeerInfo `json:"you,omitempty"`
	// Servers are other machines that run Tailcoat, for the page to link
	// to. They come from the config file and nowhere else.
	Servers []ServerLink `json:"servers,omitempty"`
}

// ServerLink is another machine's Tailcoat page: a name and its address,
// which is https, a ts.net name and perhaps a port, as config.Server
// requires.
type ServerLink struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// PeerInfo tells the page who the agent takes it to be.
type PeerInfo struct {
	// Login is the Tailscale account; empty for a tagged device.
	Login string `json:"login,omitempty"`
	Name  string `json:"name,omitempty"`
	Node  string `json:"node"`
}

// ServiceList is the body of GET /v1/services.
type ServiceList struct {
	Services []services.Status `json:"services"`
}

type errorBody struct {
	Error errorDetail `json:"error"`
}

type errorDetail struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// NewHandler returns the API handler. Every response is JSON, including
// errors for unknown paths and wrong methods.
func NewHandler(src Sources, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()

	capabilities := []string{"system"}
	if src.Services != nil {
		capabilities = append(capabilities, "services")
	}
	if src.Logs != nil && src.Logs.Len() > 0 {
		capabilities = append(capabilities, "logs")
		registerLogs(mux, src.Logs, log)
	}
	if len(src.Actions) > 0 && src.Helper != nil {
		capabilities = append(capabilities, "actions")
		registerActions(mux, src.Actions, src.Helper, src.MayRun, log)
	}
	if src.Containers && src.Helper != nil {
		capabilities = append(capabilities, "containers")
		registerContainers(mux, src.Helper, log)
	}
	if src.Jobs != nil || src.Timers != nil || (src.Cron && src.Helper != nil) {
		capabilities = append(capabilities, "jobs")
		var cronRunner ActionRunner
		if src.Cron {
			cronRunner = src.Helper
		}
		registerJobs(mux, src.Jobs, src.Timers, cronRunner)
	}
	if src.Checks != nil {
		capabilities = append(capabilities, "checks")
		registerChecks(mux, src.Checks)
	}
	if src.Updates != nil {
		capabilities = append(capabilities, "updates")
		registerUpdates(mux, src.Updates)
	}
	if src.Security != nil {
		capabilities = append(capabilities, "security")
		registerSecurity(mux, src.Security, src.Helper)
	}
	if src.Hardware != nil {
		capabilities = append(capabilities, "hardware")
		registerHardware(mux, src.Hardware)
	}
	if src.Processes != nil {
		capabilities = append(capabilities, "processes")
		registerProcesses(mux, src.Processes)
	}
	if src.History != nil {
		capabilities = append(capabilities, "history")
		var forget *HistoryForget
		if src.HistoryMayForget != nil {
			forget = &HistoryForget{MayForget: src.HistoryMayForget, System: src.System, Log: log}
		}
		registerHistory(mux, src.History, forget)
	}
	if src.Events != nil {
		capabilities = append(capabilities, "events")
		registerEvents(mux, src.Events)
	}
	if src.Alerts != nil {
		capabilities = append(capabilities, "alerts")
		registerAlerts(mux, src.Alerts)
	}
	if src.Settings != nil && src.Settings.Runner != nil {
		capabilities = append(capabilities, "settings")
		registerSettings(mux, src.Settings, log)
	}

	if src.Push != nil && src.Push.Store != nil && src.Push.Sender != nil {
		capabilities = append(capabilities, "push")
		registerPush(mux, src.Push, log)
	}

	mux.HandleFunc("GET /v1/info", func(w http.ResponseWriter, r *http.Request) {
		host, err := src.System.Host()
		if err != nil {
			log.Error("read host info", "err", err)
			writeError(w, http.StatusInternalServerError, "internal", "could not read system information")
			return
		}
		info := Info{
			AgentVersion: version.Agent,
			Protocol:     version.Protocol,
			Hostname:     host.Hostname,
			Capabilities: capabilities,
			Page:         src.Page,
			Servers:      src.Servers,
		}
		if p, ok := tailnet.PeerFrom(r.Context()); ok {
			info.You = &PeerInfo{Login: p.Login, Name: p.Name, Node: p.Node}
		}
		writeJSON(w, http.StatusOK, info)
	})

	mux.HandleFunc("GET /v1/system", func(w http.ResponseWriter, r *http.Request) {
		snap, err := src.System.Snapshot()
		if err != nil {
			log.Error("read system snapshot", "err", err)
			writeError(w, http.StatusInternalServerError, "internal", "could not read system information")
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	if src.Services != nil {
		mux.HandleFunc("GET /v1/services", func(w http.ResponseWriter, r *http.Request) {
			statuses, err := src.Services.Statuses(r.Context())
			if err != nil {
				log.Error("read service status", "err", err)
				writeError(w, http.StatusInternalServerError, "internal", "could not read service status")
				return
			}
			writeJSON(w, http.StatusOK, ServiceList{Services: statuses})
		})
	}

	return jsonErrors(mux)
}

// jsonErrors replaces the mux's plain-text 404 and 405 responses with the
// protocol's JSON error shape.
func jsonErrors(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := mux.Handler(r)
		if pattern == "" {
			// No route for this method and path. Report every such
			// request as not_found so the response does not reveal
			// which paths exist under other methods.
			writeError(w, http.StatusNotFound, "not_found", "no such endpoint")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	// An encoding failure here means the connection is gone or the value
	// is unencodable; either way the status line has been sent.
	_ = json.NewEncoder(w).Encode(body)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, errorBody{Error: errorDetail{Code: code, Message: message}})
}
