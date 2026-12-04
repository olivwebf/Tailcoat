// Package helper is the privileged half of Tailcoat: the only code that runs
// as root and the only code that carries out an action.
//
// The agent, which faces the network and is unprivileged, passes it requests
// over a Unix socket. The helper treats the agent as untrusted. For every
// request it checks, against the root-owned config it reads itself:
//
//   - that the action ID is in the config's allowlist,
//   - that the action, as the config describes it, is one it will run,
//   - that the rate limits allow it.
//
// The agent says who asked, and the helper records that in the audit log
// without relying on it. A compromised agent can therefore run what the
// owner listed, at the rate the helper allows, and nothing else: what the
// helper runs is decided by the config alone. Nothing from the network
// reaches a command line except through the allowlist.
package helper

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/hardware"
	"github.com/olivwebf/tailcoat/internal/security"
)

// DefaultSocket is where the helper listens.
const DefaultSocket = "/run/tailcoat-helper/helper.sock"

// DefaultAuditPath is where the helper writes its audit log.
const DefaultAuditPath = "/var/log/tailcoat/audit.log"

// maxMessage bounds one request. maxResponse bounds one response, which can
// be a list of containers.
const (
	maxMessage  = 16 << 10
	maxResponse = 1 << 20
)

// Operations.
const (
	// OpRun runs an action the config allows.
	OpRun = "run"
	// OpStatus asks whether each action is running and how its last run
	// went. It changes nothing.
	OpStatus = "status"
	// OpCancel calls off a reboot or shutdown that is scheduled and has
	// not happened yet.
	OpCancel = "cancel"
	// OpContainers asks for the list of containers. It changes nothing
	// and is answered only if the config enables it.
	OpContainers = "containers"
	// OpContainerLogs reads part of the log of a container that the
	// config lists as a log source. The request names the source by its
	// config ID, never the container.
	OpContainerLogs = "container_logs"
	// OpCron asks for the entries in every crontab. Answered only if the
	// config enables it.
	OpCron = "cron"
	// OpFailedLogins asks for a summary of the record of failed login
	// attempts, which only root can read. Answered only if the config
	// enables the security overview.
	OpFailedLogins = "failed_logins"
	// OpFirewall asks for ufw's rules, which only root can read, and the
	// host ports Docker publishes. Answered only if the config enables
	// the security overview.
	OpFirewall = "firewall"
	// OpEdit changes something the page may change: a section turned on
	// or off, an alert rule, a log or an action added or taken away
	// again. Granted only if the config has [page_edits] on.
	OpEdit = "edit"
	// OpDisks asks for the machine's disks and the health each reports.
	// Answered only if the config enables the hardware view.
	OpDisks = "disks"
)

// Codes a refusal carries. The agent maps each to an HTTP status.
const (
	CodeBadRequest  = "bad_request"
	CodeForbidden   = "forbidden"
	CodeNotFound    = "not_found"
	CodeConflict    = "conflict"
	CodeRateLimited = "rate_limited"
	CodeInternal    = "internal"
	// CodePasswordRequired means the request needs the server's password
	// and carried none. CodePasswordWrong means the one it carried is not
	// the password.
	CodePasswordRequired = "password_required"
	CodePasswordWrong    = "password_wrong"
)

// Request is one message from the agent.
type Request struct {
	Op string `json:"op"`
	// Who is the Tailscale account and device the request came from, as
	// the agent learned them from tailscaled. The helper records them and
	// decides nothing by them.
	Who Who `json:"who"`

	// ActionID is the action to run or cancel, for OpRun and OpCancel.
	ActionID string `json:"action_id,omitempty"`

	// For OpContainerLogs. LogID is a log source's ID from the config.
	// The rest say which part of the log: see LogQuery.
	LogID    string `json:"log_id,omitempty"`
	Limit    int    `json:"limit,omitempty"`
	BeforeNS int64  `json:"before_ns,omitempty"`
	Depth    int    `json:"depth,omitempty"`
	AfterNS  int64  `json:"after_ns,omitempty"`

	// For OpEdit.
	Edit *Edit `json:"edit,omitempty"`

	// Password is the server's password, as somebody typed it into the
	// page, for a request that needs it: running a command action once
	// a password has been set, and adding or taking away an action. The
	// helper checks it against the hash only root can read, and never
	// records it.
	Password string `json:"password,omitempty"`
}

// Kinds of edit.
const (
	// EditSection turns one of config.EditableSections on or off.
	EditSection = "section"
	// EditAlertAdd adds an alert rule, and EditAlertRemove takes away
	// one that was added from the page.
	EditAlertAdd    = "alert.add"
	EditAlertRemove = "alert.remove"
	// EditLogAdd adds a unit's journal or a container's log to the
	// page's logs, and EditLogRemove takes away one added from the page.
	EditLogAdd    = "log.add"
	EditLogRemove = "log.remove"
	// EditActionAdd adds an action, and EditActionRemove takes away one
	// that was added from the page. Both need [page_edits] actions on
	// in the config file and the server's password in the request.
	EditActionAdd    = "action.add"
	EditActionRemove = "action.remove"
)

// Edit is one change to a setting, asked for from the page.
type Edit struct {
	Kind string `json:"kind"`
	// Section and Enabled are for EditSection.
	Section string `json:"section,omitempty"`
	Enabled bool   `json:"enabled,omitempty"`
	// Alert and Log are what to add. The helper gives each its ID.
	Alert  *config.Alert  `json:"alert,omitempty"`
	Log    *config.Log    `json:"log,omitempty"`
	Action *config.Action `json:"action,omitempty"`
	// ID is the entry to take away.
	ID string `json:"id,omitempty"`
}

// Who is who asked.
type Who struct {
	// Login is the Tailscale account, such as alice@example.com. It is
	// empty for a tagged device, which belongs to no one.
	Login string `json:"login,omitempty"`
	// Node is the tailnet device's name.
	Node string `json:"node,omitempty"`
}

// Response is the helper's reply.
type Response struct {
	OK bool `json:"ok"`
	// Code and Message are set when OK is false. The message is safe to
	// show a client.
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`

	// For OpRun.
	Status     string `json:"status,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	UnitState  string `json:"unit_state,omitempty"`
	// RunsAt is when a power action that was scheduled will happen.
	RunsAt *time.Time `json:"runs_at,omitempty"`

	// For OpStatus.
	Actions []ActionStatus `json:"actions,omitempty"`
	// PasswordSet says whether a password has been set on the server,
	// in which case a command action is run only with it.
	PasswordSet bool `json:"password_set,omitempty"`

	// For OpContainers.
	Containers []Container `json:"containers,omitempty"`
	// Truncated is true if there were more containers than are listed.
	Truncated bool `json:"truncated,omitempty"`

	// For OpCron. Truncated applies here too.
	Cron []CronEntry `json:"cron,omitempty"`

	// For OpDisks. HealthKnown is false if the disks could be listed
	// but there is no means of asking them for their health.
	Disks          []hardware.Disk `json:"disks,omitempty"`
	HealthKnown    bool            `json:"health_known,omitempty"`
	DisksCheckedAt *time.Time      `json:"disks_checked_at,omitempty"`

	// For OpFailedLogins.
	FailedLogins *security.FailedLogins `json:"failed_logins,omitempty"`

	// For OpFirewall. Nil, with OK, when ufw is not installed.
	Firewall *security.FirewallRules `json:"firewall,omitempty"`

	// For OpContainerLogs.
	LogLines []LogLine `json:"log_lines,omitempty"`
	More     bool      `json:"more,omitempty"`
	NowNS    int64     `json:"now_ns,omitempty"`
}

// ActionStatus is the state of one action.
type ActionStatus struct {
	ID      string   `json:"id"`
	Running bool     `json:"running"`
	Last    *LastRun `json:"last_run,omitempty"`
	// PendingUntil is set while the action is a reboot or shutdown that
	// is scheduled: it is when the machine will go down.
	PendingUntil *time.Time `json:"pending_until,omitempty"`
}

// LastRun is how an action's most recent run ended. It is kept in memory
// and so is forgotten when the helper restarts; the audit log is the lasting
// record.
type LastRun struct {
	Time       time.Time `json:"time"`
	Status     string    `json:"status"`
	DurationMS int64     `json:"duration_ms"`
}

// Client is the agent's connection to the helper. Each call opens a
// connection, sends one request and reads one response.
type Client struct {
	Path string
	// Timeout bounds one call. A run may take as long as the action does.
	Timeout time.Duration
}

// ErrUnreachable means the helper could not be contacted.
var ErrUnreachable = errors.New("helper is not reachable")

// Do sends a request and returns the response.
func (c *Client) Do(req Request) (Response, error) {
	conn, err := net.DialTimeout("unix", c.Path, 3*time.Second)
	if err != nil {
		return Response{}, ErrUnreachable
	}
	defer conn.Close()
	if c.Timeout > 0 {
		conn.SetDeadline(time.Now().Add(c.Timeout))
	}
	data, err := json.Marshal(req)
	if err != nil {
		return Response{}, err
	}
	if _, err := conn.Write(append(data, '\n')); err != nil {
		return Response{}, ErrUnreachable
	}
	line, err := bufio.NewReader(io.LimitReader(conn, maxResponse)).ReadBytes('\n')
	if err != nil {
		return Response{}, ErrUnreachable
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return Response{}, errors.New("helper sent an unreadable reply")
	}
	return resp, nil
}
