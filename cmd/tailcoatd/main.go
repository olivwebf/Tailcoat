// Command tailcoatd is the Tailcoat agent.
//
// It reads /etc/tailcoat/tailcoat.toml and serves Tailcoat's web page over
// HTTPS, on this machine's Tailscale address only, to devices on the
// owner's tailnet. There is no unencrypted mode and no other address.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/olivwebf/tailcoat/internal/actions"
	"github.com/olivwebf/tailcoat/internal/alerts"
	"github.com/olivwebf/tailcoat/internal/api"
	"github.com/olivwebf/tailcoat/internal/checks"
	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/events"
	"github.com/olivwebf/tailcoat/internal/hardware"
	"github.com/olivwebf/tailcoat/internal/helper"
	"github.com/olivwebf/tailcoat/internal/history"
	"github.com/olivwebf/tailcoat/internal/jobs"
	"github.com/olivwebf/tailcoat/internal/logs"
	"github.com/olivwebf/tailcoat/internal/processes"
	"github.com/olivwebf/tailcoat/internal/push"
	"github.com/olivwebf/tailcoat/internal/security"
	"github.com/olivwebf/tailcoat/internal/services"
	"github.com/olivwebf/tailcoat/internal/sysinfo"
	"github.com/olivwebf/tailcoat/internal/tailnet"
	"github.com/olivwebf/tailcoat/internal/timers"
	"github.com/olivwebf/tailcoat/internal/updates"
	"github.com/olivwebf/tailcoat/internal/version"
	"github.com/olivwebf/tailcoat/internal/web"
)

const (
	// sampleInterval is how often CPU, network and disk figures refresh.
	sampleInterval = 2 * time.Second

	defaultStateDir = "/var/lib/tailcoat"

	// helperTimeout bounds one call to the action helper. It is longer
	// than the helper's own limit on an action.
	helperTimeout = 40 * time.Second
)

type options struct {
	configPath     string
	configExplicit bool // -config was given on the command line
	stateDir       string
	helperPath     string
	jobsSocket     string
	auditPath      string
	editsPath      string
	tailscaled     string
	iface          string
	allowUnsafe    bool
	checkConfig    bool
}

func main() {
	var opts options
	flag.StringVar(&opts.configPath, "config", config.DefaultPath, "path to the config file")
	flag.StringVar(&opts.stateDir, "state", defaultStateDir, "directory holding the agent's history, events and job results")
	flag.StringVar(&opts.helperPath, "helper", helper.DefaultSocket, "path of the action helper's socket")
	flag.StringVar(&opts.jobsSocket, "jobs-socket", jobs.DefaultSocket, "path of the socket that \"tailcoat job run\" reports to")
	flag.StringVar(&opts.auditPath, "audit", helper.DefaultAuditPath, "path of the helper's audit log, read to record action runs as events")
	flag.StringVar(&opts.editsPath, "edits", config.DefaultEditsPath, "path of the helper's file of settings changed from the page, read only if the config has [page_edits] on")
	flag.StringVar(&opts.tailscaled, "tailscaled", tailnet.DefaultSocket, "path of tailscaled's local socket")
	flag.StringVar(&opts.iface, "interface", tailnet.DefaultInterface, "the Tailscale network interface, the only one the page is served on")
	flag.BoolVar(&opts.allowUnsafe, "allow-unsafe-config", false, "skip the ownership and permission checks on the config (development only)")
	flag.BoolVar(&opts.checkConfig, "check-config", false, "load and validate the config, report the result, and exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			opts.configExplicit = true
		}
	})

	if *showVersion {
		fmt.Printf("tailcoatd %s (protocol %d)\n", version.Agent, version.Protocol)
		return
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	if opts.checkConfig {
		os.Exit(checkConfig(opts, log))
	}

	cfg, err := loadConfig(opts, log)
	if err != nil {
		log.Error("cannot load config", "err", err)
		os.Exit(1)
	}
	err = run(cfg, opts, log)
	if errors.Is(err, errStartOver) {
		// Everything has been stopped and saved. The same program is
		// started again in this process's place, so that it reads the
		// config afresh and nothing is carried over.
		exe, exeErr := os.Executable()
		if exeErr == nil {
			exeErr = syscall.Exec(exe, os.Args, os.Environ())
		}
		log.Error("cannot restart in place; stopping so that systemd starts the agent again", "err", exeErr)
		os.Exit(1)
	}
	if err != nil {
		log.Error("tailcoatd stopped", "err", err)
		os.Exit(1)
	}
}

// errStartOver is how run says that it stopped in order to start again
// with a config that has changed.
var errStartOver = errors.New("restarting in place")

// startOverDelay is how long after a change from the page the agent starts
// over, so that the answer to the change reaches the page first.
const startOverDelay = 300 * time.Millisecond

// checkConfig validates the config and returns the exit code.
func checkConfig(opts options, log *slog.Logger) int {
	cfg, err := loadConfig(opts, log)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config is not valid:\n%v\n", err)
		return 1
	}
	fmt.Printf("config OK: page on port %d, %d watched unit(s), %d log(s) and %d of Tailcoat's own, %d action(s), %d alert(s)\n",
		cfg.Web.WebPort(), len(cfg.Services.Watch), len(cfg.Logs), len(cfg.LogSources(opts.auditPath))-len(cfg.Logs),
		len(cfg.Actions), len(cfg.Alerts))
	if cfg.PageEdits.Enabled {
		who := "any device on the tailnet"
		if n := len(cfg.PageEdits.Logins); n > 0 {
			who = fmt.Sprintf("%d login(s)", n)
		}
		fmt.Printf("the page may turn sections on and off and add alert rules and logs: %s may; so far %d section(s) changed, %d rule(s) and %d log(s) added\n",
			who, len(cfg.Edits.Sections), len(cfg.Edits.Alerts), len(cfg.Edits.Logs))
		if cfg.PageEdits.Actions {
			fmt.Printf("the page may add actions, commands that run as root among them, with the server's password: %d added so far\n", len(cfg.Edits.Actions))
		}
		if cfg.EditsProblem != "" {
			fmt.Fprintln(os.Stderr, "warning: the settings changed from the page cannot be used and are being ignored: "+cfg.EditsProblem)
		}
	}
	if n := len(cfg.Access.View); n > 0 {
		fmt.Printf("only devices of %d login(s) may open the page\n", n)
	}
	if n := len(cfg.Access.Actions); n > 0 {
		fmt.Printf("only devices of %d login(s) may run actions\n", n)
	}
	if cfg.Notifications.Enabled {
		who := "any device on the tailnet"
		if n := len(cfg.Notifications.Logins); n > 0 {
			who = fmt.Sprintf("a device of %d login(s)", n)
		}
		fmt.Printf("notifications are on: %s may ask to be notified of alerts, and the agent then connects to that browser's push service\n", who)
	}
	for _, w := range programWarnings(cfg.Actions, helper.RunsAsRoot, helper.CheckRootProgram) {
		fmt.Fprintln(os.Stderr, "warning: "+w)
	}
	return 0
}

// loadConfig reads the config file. When the default path was not overridden
// and no file is there, the agent runs with defaults: system statistics only.
func loadConfig(opts options, log *slog.Logger) (config.Config, error) {
	if opts.allowUnsafe {
		log.Warn("ownership and permission checks on the config are disabled")
	}
	cfg, err := config.Load(opts.configPath, config.LoadOptions{AllowUnsafeFile: opts.allowUnsafe, EditsPath: opts.editsPath})
	switch {
	case err == nil:
	case config.IsNotExist(err) && !opts.configExplicit:
		log.Info("no config file; using defaults", "path", opts.configPath)
		cfg = config.Default()
	default:
		return config.Config{}, err
	}
	return cfg, nil
}

func run(cfg config.Config, opts options, log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// The agent reads its config once. To take up a change it stops, as
	// for any other reason, and is then started again in place. That
	// happens when a setting is changed from the page, and on SIGHUP if
	// the config file is still valid.
	var startOver atomic.Bool
	changed := make(chan struct{}, 1)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				if _, err := loadConfig(opts, log); err != nil {
					log.Error("SIGHUP: the config is not valid, so the agent carries on with the one it has", "err", err)
					continue
				}
				log.Info("SIGHUP: restarting in place to reload the config")
			case <-changed:
				log.Info("a setting was changed from the page; restarting in place to apply it")
			}
			startOver.Store(true)
			stop()
			return
		}
	}()

	if err := os.MkdirAll(opts.stateDir, 0o700); err != nil {
		return fmt.Errorf("state directory: %w", err)
	}

	sampler := sysinfo.NewSampler(sysinfo.NewReader(), sampleInterval, log)
	sampler.Prime()
	go sampler.Run(ctx)

	// History: readings every few seconds into fixed-size rings, saved to
	// the state directory. It has its own context so that it is stopped,
	// and saves, on every way out of this function.
	past := history.Open(history.Path(opts.stateDir), log)
	recCtx, stopRecorder := context.WithCancel(context.Background())
	recorderDone := make(chan struct{})
	go func() {
		defer close(recorderDone)
		(&history.Recorder{Store: past, Source: sampler, Path: history.Path(opts.stateDir), Log: log}).Run(recCtx)
	}()
	defer func() {
		stopRecorder()
		select {
		case <-recorderDone:
		case <-time.After(5 * time.Second):
			log.Warn("history was not saved in time")
		}
	}()

	src := api.Sources{Page: web.PageID(), System: sampler, History: past}
	if cfg.PageEdits.Enabled {
		// Whoever may change settings from the page may also clear a
		// removed disk out of the history.
		src.HistoryMayForget = cfg.PageEdits.MayEdit
	}
	// watched reads the state of the units in services.watch, if any.
	var watched *services.Reader

	// Events: what has happened on the server, for the page's timeline.
	// The monitor is started further down, once the things it watches
	// exist.
	record := events.Open(events.Path(opts.stateDir), log)
	src.Events = record
	monitor := &events.Monitor{
		Log:          record,
		Path:         events.Path(opts.stateDir),
		AgentVersion: version.Agent,
		ProcDir:      "/proc",
		Logger:       log,
	}
	if len(cfg.Services.Watch) > 0 {
		reader, err := services.NewReader(cfg.Services.Watch)
		if err != nil {
			log.Warn("service status is unavailable", "err", err)
		} else {
			src.Services = reader
			monitor.Services = reader
			watched = reader
		}
	}
	if sources := cfg.LogSources(opts.auditPath); len(sources) > 0 {
		// Container logs are read through the helper, like everything
		// else that needs Docker.
		var containerLogs logs.ContainerReader
		for _, l := range sources {
			if l.Container != "" {
				containerLogs = api.HelperContainerLogs{Runner: &helper.Client{Path: opts.helperPath, Timeout: helperTimeout}, Slots: api.NewContainerLogSlots()}
			}
		}
		src.Logs = logs.NewSet(sources, containerLogs)
	}
	if cfg.Containers.Enabled {
		// The agent cannot see Docker. The helper answers for it.
		src.Containers = true
		src.Helper = &helper.Client{Path: opts.helperPath, Timeout: helperTimeout}
	}
	if len(cfg.Actions) > 0 {
		// The agent only lists actions and forwards requests. The helper,
		// a separate root process, decides and acts.
		src.Actions = actions.List(cfg.Actions)
		src.Helper = &helper.Client{Path: opts.helperPath, Timeout: helperTimeout}
		// Action runs are read from the helper's audit log, which the
		// agent can read and cannot write.
		monitor.AuditPath = opts.auditPath
	}
	// Scheduled jobs. A job reports its own result through a local
	// socket; systemd's timers are read with systemctl.
	var jobStore *jobs.Store
	if len(cfg.Jobs) > 0 {
		jobStore = jobs.Open(cfg.Jobs, jobs.Path(opts.stateDir), log)
		src.Jobs = jobStore
		go func() {
			if err := jobStore.Serve(ctx, opts.jobsSocket); err != nil {
				log.Error("the job socket is unavailable; jobs cannot report their results", "path", opts.jobsSocket, "err", err)
			}
		}()
		jobsCtx, stopJobs := context.WithCancel(context.Background())
		jobsDone := make(chan struct{})
		go func() {
			defer close(jobsDone)
			tick := time.NewTicker(15 * time.Second)
			defer tick.Stop()
			failing := false
			save := func() {
				err := jobStore.SaveIfChanged()
				if err != nil && !failing {
					log.Warn("cannot save job results", "err", err)
				}
				failing = err != nil
			}
			for {
				select {
				case <-jobsCtx.Done():
					save()
					return
				case <-tick.C:
					save()
				}
			}
		}()
		defer func() {
			stopJobs()
			<-jobsDone
		}()
	}
	if cfg.Cron.Enabled {
		// Other users' crontabs are readable only by root, so the
		// helper reads them.
		src.Cron = true
		if src.Helper == nil {
			src.Helper = &helper.Client{Path: opts.helperPath, Timeout: helperTimeout}
		}
	}
	if cfg.Timers.Enabled {
		if reader, err := timers.NewReader(); err != nil {
			log.Warn("timers are unavailable", "err", err)
		} else {
			src.Timers = reader
		}
	}
	if cfg.Security.Enabled {
		// The agent gathers what any user can see. The record of
		// failed logins is root's, so the helper reads that part.
		src.Security = security.NewReader()
		if src.Helper == nil {
			src.Helper = &helper.Client{Path: opts.helperPath, Timeout: helperTimeout}
		}
	}
	if cfg.Processes.Enabled {
		src.Processes = processes.NewReader()
	}
	// Hardware: sensors any user can read, and the disks' health, which
	// the helper reads and the agent asks for in the background.
	var hardwareStates *hardwareSource
	if cfg.Hardware.Enabled {
		poller := &hardware.DiskPoller{
			Ask: api.HelperDisks{Runner: &helper.Client{Path: opts.helperPath, Timeout: helperTimeout}}.Ask,
			Log: log,
		}
		sensors := hardware.NewSensorReader()
		arrays := hardware.NewArrayReader()
		src.Hardware = &api.HardwareSource{Sensors: sensors, Disks: poller, Arrays: arrays}
		hardwareStates = &hardwareSource{sensors: sensors, disks: poller, arrays: arrays}
		go poller.Run(ctx)
	}
	// Pending package updates, worked out in the background.
	var updateReader *updates.Reader
	if cfg.Updates.Enabled {
		if reader, err := updates.NewReader(log); err != nil {
			log.Warn("pending updates are unavailable", "err", err)
		} else {
			updateReader = reader
			src.Updates = reader
			go reader.Run(ctx)
		}
	}
	// Health checks: outbound traffic to local addresses and, for
	// certificate checks, to the hosts the owner names. The only other
	// is notifications, further down, if the config turns them on.
	var checkRunner *checks.Runner
	if len(cfg.Checks) > 0 {
		checkRunner = checks.NewRunner(cfg.Checks, log)
		src.Checks = checkRunner
		go checkRunner.Run(ctx)
	}
	// Containers are watched, for alerts and the timeline, through the
	// helper.
	var containerStates *api.HelperContainerStates
	if cfg.Containers.Enabled {
		containerStates = &api.HelperContainerStates{Runner: &helper.Client{Path: opts.helperPath, Timeout: helperTimeout}}
		monitor.Containers = containerStates
	}

	// The config can hold what only its owner should see: what each
	// command action runs.
	holdsSecrets := false
	for _, a := range cfg.Actions {
		holdsSecrets = holdsSecrets || a.Kind == config.KindCommand
	}
	if info, err := os.Stat(opts.configPath); holdsSecrets && err == nil && info.Mode().Perm()&0o004 != 0 {
		log.Warn("every user on this server can read the config, which holds the commands that actions run; make it mode 0640 with group tailcoat")
	}
	// Notifications: browsers that asked are told when an alert fires or
	// resolves, through their own push services. Only if the config says
	// so; otherwise nothing is sent anywhere.
	var notifier *push.Sender
	if cfg.Notifications.Enabled {
		store, err := push.Open(push.Path(opts.stateDir), log)
		if err != nil {
			log.Error("notifications are unavailable", "err", err)
		} else {
			notifier = &push.Sender{Store: store, Log: log}
			src.Push = &api.Push{Config: cfg.Notifications, Store: store, Sender: notifier, Hostname: func() string { return hostname(sampler) }}
			pushDone := make(chan struct{})
			go func() {
				defer close(pushDone)
				notifier.Run(ctx)
			}()
			defer func() {
				select {
				case <-pushDone:
				case <-time.After(10 * time.Second):
					log.Warn("notifications still waiting were not sent in time")
				}
			}()
			log.Info("notifications enabled", "devices", len(store.List()), "logins", len(cfg.Notifications.Logins))
		}
	}

	// Alerts: the owner's rules, checked around the clock and shown on
	// the page.
	if len(cfg.Alerts) > 0 {
		engine := &alerts.Engine{
			Rules:  cfg.Alerts,
			System: sampler,
			Events: record,
			Path:   alerts.Path(opts.stateDir),
			Log:    log,
		}
		if watched != nil {
			engine.Services = watched
		}
		if containerStates != nil {
			engine.Containers = containerStates
		}
		if jobStore != nil {
			engine.Jobs = jobStates{jobStore}
		}
		if checkRunner != nil {
			engine.Checks = checkStates{checkRunner}
		}
		if updateReader != nil {
			engine.Updates = updateStates{updateReader}
		}
		if hardwareStates != nil {
			engine.Hardware = hardwareStates
		}
		if notifier != nil {
			engine.Notify = func(c alerts.Change) { notifier.Notify(alertMessage(hostname(sampler), c)) }
		}
		src.Alerts = engine
		alertCtx, stopAlerts := context.WithCancel(context.Background())
		alertsDone := make(chan struct{})
		go func() {
			defer close(alertsDone)
			engine.Run(alertCtx)
		}()
		defer func() {
			stopAlerts()
			select {
			case <-alertsDone:
			case <-time.After(5 * time.Second):
				log.Warn("alert states were not saved in time")
			}
		}()
		log.Info("alerts enabled", "rules", len(cfg.Alerts))
	}

	monCtx, stopMonitor := context.WithCancel(context.Background())
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		monitor.Run(monCtx)
	}()
	defer func() {
		stopMonitor()
		select {
		case <-monitorDone:
		case <-time.After(5 * time.Second):
			log.Warn("events were not saved in time")
		}
	}()

	// Settings the page may change, if the config lets it. The helper
	// makes each change; the agent then starts over to take it up.
	if cfg.PageEdits.Enabled {
		if cfg.EditsProblem != "" {
			log.Warn("the settings changed from the page cannot be used and are being ignored; the next change from the page replaces them", "err", cfg.EditsProblem)
		}
		src.Settings = &api.Settings{
			Config: cfg,
			Runner: &helper.Client{Path: opts.helperPath, Timeout: helperTimeout},
			Restart: func() {
				time.AfterFunc(startOverDelay, func() {
					select {
					case changed <- struct{}{}:
					default:
					}
				})
			},
		}
		log.Info("the page may change settings", "logins", len(cfg.PageEdits.Logins), "changed", len(cfg.Edits.Sections),
			"alerts", len(cfg.Edits.Alerts), "logs", len(cfg.Edits.Logs), "may_add_actions", cfg.PageEdits.Actions, "actions", len(cfg.Edits.Actions))
	}

	if len(cfg.Access.Actions) > 0 {
		src.MayRun = cfg.Access.MayAct
	}
	for _, s := range cfg.Servers {
		src.Servers = append(src.Servers, api.ServerLink{Label: s.Label, URL: s.URL})
	}
	page := web.Handler(api.Limit(api.NewHandler(src, log)))
	// The config may name the accounts that can open the page at all.
	// Everyone else is turned away before anything is served, the page's
	// own files included.
	if len(cfg.Access.View) > 0 {
		page = api.Access(cfg.Access.MayView, log, page)
	}
	if len(cfg.Access.View) > 0 || len(cfg.Access.Actions) > 0 {
		log.Info("access is limited to the accounts the config names", "view", len(cfg.Access.View), "actions", len(cfg.Access.Actions))
	}
	err := serveTailnet(ctx, tailnet.NewClient(opts.tailscaled), opts.iface, cfg.Web.WebPort(), page, log)
	if err == nil && startOver.Load() {
		return errStartOver
	}
	return err
}

// jobStates adapts the job store to what alert rules read.
type jobStates struct{ store *jobs.Store }

func (j jobStates) JobStates() map[string]alerts.JobState {
	in := j.store.States()
	out := make(map[string]alerts.JobState, len(in))
	for id, st := range in {
		out[id] = alerts.JobState{HasRun: st.HasRun, LastFailed: st.LastFailed, Overdue: st.Overdue}
	}
	return out
}

// checkStates adapts the check runner to what alert rules read.
type checkStates struct{ runner *checks.Runner }

func (c checkStates) CheckStates() map[string]alerts.CheckState {
	in := c.runner.States()
	out := make(map[string]alerts.CheckState, len(in))
	for id, st := range in {
		out[id] = alerts.CheckState{HasRun: st.HasRun, OK: st.OK}
	}
	return out
}

// hardwareSource adapts the hardware readers to what alert rules read.
type hardwareSource struct {
	sensors *hardware.SensorReader
	disks   *hardware.DiskPoller
	arrays  *hardware.ArrayReader
}

func (h *hardwareSource) HardwareState() alerts.HardwareState {
	var st alerts.HardwareState
	st.FailingDisks, st.DisksKnown = h.disks.Failing()
	st.UnhealthyArrays = h.arrays.Unhealthy()
	st.Hottest, st.TemperatureKnown = h.sensors.Hottest()
	return st
}

// updateStates adapts the update reader to what alert rules read.
type updateStates struct{ reader *updates.Reader }

func (u updateStates) UpdateState() alerts.UpdateState {
	st := u.reader.AlertState()
	return alerts.UpdateState{Known: st.Known, SecurityPending: st.SecurityPending, RebootRequired: st.RebootRequired}
}
