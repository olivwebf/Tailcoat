// Package config defines the agent's configuration and the rules it must
// satisfy.
//
// The config is the allowlist for everything the web page can see or do,
// so validation here is a security boundary: a value that passes is later
// used as a port to listen on, a file to open, or a unit name handed to
// systemd. Validation does not depend on the file format; load.go fills a
// Config from /etc/tailcoat/tailcoat.toml.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on list sizes and string lengths.
const (
	MaxWatch    = 256
	MaxLogs     = 64
	MaxActions  = 64
	MaxLabelLen = 80 // in characters
	MaxPathLen  = 4096
	MaxUnitLen  = 255
)

// Action kinds. Each acts on exactly one unit and takes no arguments.
const (
	KindRestart = "systemd.restart"
	KindStart   = "systemd.start"
	KindStop    = "systemd.stop"
	KindReload  = "systemd.reload"

	// KindCommand runs a command the owner wrote in the config. The page
	// names the action; it never supplies any part of the command.
	KindCommand = "command"

	// The container kinds each act on exactly one Docker container, named
	// in the config.
	KindContainerStart   = "container.start"
	KindContainerStop    = "container.stop"
	KindContainerRestart = "container.restart"

	// KindReboot and KindShutdown restart the whole machine or turn it
	// off. Neither happens at once: the helper waits DelaySeconds first,
	// and anyone with the page open can cancel in that time.
	KindReboot   = "power.reboot"
	KindShutdown = "power.shutdown"
)

// Limits on a command action.
const (
	MaxCommandArgs        = 32
	MaxCommandArgLen      = 4096
	DefaultCommandTimeout = 60   // seconds
	MaxCommandTimeout     = 3600 // seconds
)

// Config mirrors the sections of tailcoat.toml.
type Config struct {
	Web Web `toml:"web"`
	// Agent held the listen addresses before the agent served only the
	// tailnet. It is read so that an old config can be told what to do.
	Agent    oldAgent `toml:"agent"`
	Services Services `toml:"services"`
	Logs     []Log    `toml:"logs"`
	Actions  []Action `toml:"actions"`
	Alerts   []Alert  `toml:"alerts"`
	// Containers is its own section, [containers].
	Containers Containers `toml:"containers"`
	Jobs       []Job      `toml:"jobs"`
	Timers     Timers     `toml:"timers"`
	Cron       Cron       `toml:"cron"`
	Checks     []Check    `toml:"checks"`
	Updates    Updates    `toml:"updates"`
	Security   Security   `toml:"security"`
	Hardware   Hardware   `toml:"hardware"`
	Processes  Processes  `toml:"processes"`
	// TailcoatLogs is its own section, [tailcoat_logs].
	TailcoatLogs TailcoatLogs `toml:"tailcoat_logs"`
	// PageEdits is its own section, [page_edits].
	PageEdits PageEdits `toml:"page_edits"`
	// Servers are other machines that run Tailcoat, which the page
	// links to.
	Servers []Server `toml:"servers"`
	// Access is its own section, [access].
	Access Access `toml:"access"`
	// Notifications is its own section, [notifications].
	Notifications Notifications `toml:"notifications"`

	// Edits is what has been changed from the page and is already laid
	// over the rest. It does not come from the config file.
	Edits Edits `toml:"-"`
	// edited and fileContainers remember what the file said about
	// [containers] once edits have been laid over it.
	edited, fileContainers bool
	// EditsProblem says why the page's edits could not be used, if they
	// could not. They are then left out.
	EditsProblem string `toml:"-"`
}

// TailcoatLogs controls whether the page lists Tailcoat's own logs.
type TailcoatLogs struct {
	// Enabled adds the agent's journal and, when the helper is in use,
	// the helper's journal and its audit log to the page's logs. On by
	// default: they say why an action was refused or failed. The audit
	// log names the Tailscale login and device behind every action, as
	// the timeline already does.
	Enabled bool `toml:"enabled"`
}

// Processes controls whether the page may see the heaviest processes.
type Processes struct {
	// Enabled lets the page see which processes use the most CPU and
	// memory: each one's name, owner and systemd unit, never its
	// arguments. Off by default.
	Enabled bool `toml:"enabled"`
}

// Hardware controls whether the page may see the hardware view.
type Hardware struct {
	// Enabled lets the page see temperatures, fan speeds, and the
	// machine's disks with the health each reports. Off by default.
	Enabled bool `toml:"enabled"`
}

// Security controls whether the page may see the security overview.
type Security struct {
	// Enabled lets the page see who is logged in, recent and failed
	// logins, whether a firewall is on, and which ports are listening.
	// Off by default: it says who uses the server and from where.
	Enabled bool `toml:"enabled"`
}

// Updates controls whether the page may see pending package updates.
type Updates struct {
	// Enabled lets the page see which packages have updates waiting and
	// whether a reboot is required. Off by default.
	Enabled bool `toml:"enabled"`
}

// Cron controls whether the page may see what is in the server's crontabs.
type Cron struct {
	// Enabled lets the page list every cron entry, for every user, with
	// its schedule and the name of its program. Off by default.
	Enabled bool `toml:"enabled"`
}

// Timers controls whether the page may see systemd's timers.
type Timers struct {
	// Enabled lets the page list every systemd timer with its last and
	// next run. Off by default.
	Enabled bool `toml:"enabled"`
}

// Job is a scheduled job that reports its own results, by being run through
// "tailcoat job run <id> -- command".
type Job struct {
	ID    string `toml:"id"`
	Label string `toml:"label"`
	// Users are the Unix users allowed to report results for this job.
	// Root always may. A job run from another user's crontab must name
	// that user here.
	Users []string `toml:"users"`
	// ExpectEverySeconds is how often the job should run. Zero means no
	// expectation. An alert of kind job.missed uses it.
	ExpectEverySeconds int `toml:"expect_every_seconds"`
	// KeepOutput stores the last few lines the job printed, and shows
	// them in the page. Off by default: output can hold secrets.
	KeepOutput bool `toml:"keep_output"`
}

// Containers controls what the page may see of Docker.
type Containers struct {
	// Enabled lets the page list every container on the server with its
	// state and resource use. Off by default.
	Enabled bool `toml:"enabled"`
}

// Web holds the settings for the web page.
//
// There is no setting for where it listens. It listens on the machine's
// Tailscale address and nowhere else; see internal/tailnet.
type Web struct {
	// Port is the port the page is served on. Zero means DefaultWebPort.
	Port int `toml:"port"`
}

// DefaultWebPort is the port the page is served on unless the config says
// otherwise. It is not 443 because the agent has no right to bind ports
// below 1024, and because a web server already on the machine usually
// holds 443 on every address.
const DefaultWebPort = 7443

// WebPort is the port the page is served on.
func (w Web) WebPort() int {
	if w.Port == 0 {
		return DefaultWebPort
	}
	return w.Port
}

// oldAgent is the [agent] section of an older config.
type oldAgent struct {
	Listen      []string `toml:"listen"`
	AllowPublic bool     `toml:"allow_public"`
}

// Services lists units whose state the page may show.
type Services struct {
	Watch []string `toml:"watch"`
}

// Log is one readable log source. Exactly one of Path, JournalUnit and
// Container is set.
type Log struct {
	ID          string `toml:"id"`
	Label       string `toml:"label"`
	Path        string `toml:"path"`
	JournalUnit string `toml:"journal_unit"`
	// Container is a Docker container, by its exact name. Its log is
	// what "docker logs" shows.
	Container string `toml:"container"`
}

// Action is one operation the page may run.
type Action struct {
	ID    string `toml:"id"`
	Label string `toml:"label"`
	Kind  string `toml:"kind"`

	// Unit is the systemd unit a systemd.* action acts on.
	Unit string `toml:"unit"`

	// Container is the Docker container a container.* action acts on, by
	// its exact name.
	Container string `toml:"container"`

	// The rest apply only to a command action.

	// Run is the command and its arguments, one per element. It is
	// executed directly, with no shell, so a space or a quote inside an
	// element is just a character. The first element is an absolute path.
	Run []string `toml:"run"`
	// User is the Unix user the command runs as. There is no default: the
	// owner states it, including when it is root.
	User string `toml:"user"`
	// TimeoutSeconds stops a command that runs too long. Zero means
	// DefaultCommandTimeout.
	TimeoutSeconds int `toml:"timeout_seconds"`

	// DelaySeconds applies only to a power action: how long the helper
	// waits between the request and the machine going down. Zero
	// means DefaultPowerDelay.
	DelaySeconds int `toml:"delay_seconds"`
}

// Limits on a power action's delay. The lower one is what makes cancelling
// possible at all: long enough to read the screen and tap.
const (
	DefaultPowerDelay = 60
	MinPowerDelay     = 15
	MaxPowerDelay     = 600
)

// IsPowerKind reports whether an action kind restarts or turns off the
// machine.
func IsPowerKind(kind string) bool { return kind == KindReboot || kind == KindShutdown }

// PowerDelay is how long a power action waits before it happens.
func (a Action) PowerDelay() int {
	if a.DelaySeconds == 0 {
		return DefaultPowerDelay
	}
	return a.DelaySeconds
}

// Default returns the configuration of a fresh install: the page on the
// default port, nothing watched, no logs but Tailcoat's own, no actions.
func Default() Config {
	return Config{TailcoatLogs: TailcoatLogs{Enabled: true}}
}

// OwnLogPrefix starts the IDs of Tailcoat's own log sources. A [[logs]]
// entry may not use it.
const OwnLogPrefix = "tailcoat-"

// UsesHelper reports whether anything in the config needs tailcoat-helper.
func (c Config) UsesHelper() bool {
	if len(c.Actions) > 0 || c.Containers.Enabled || c.Cron.Enabled || c.Security.Enabled || c.Hardware.Enabled || c.PageEdits.Enabled {
		return true
	}
	for _, l := range c.Logs {
		if l.Container != "" {
			return true
		}
	}
	return false
}

// LogSources returns every log the page may show: the [[logs]] entries,
// then, unless [tailcoat_logs] is off, Tailcoat's own. auditPath is where
// the helper writes its audit log.
func (c Config) LogSources(auditPath string) []Log {
	out := append([]Log{}, c.Logs...)
	if !c.TailcoatLogs.Enabled {
		return out
	}
	out = append(out, Log{ID: OwnLogPrefix + "agent", Label: "Tailcoat agent", JournalUnit: "tailcoatd.service"})
	if c.UsesHelper() {
		out = append(out,
			Log{ID: OwnLogPrefix + "helper", Label: "Tailcoat helper", JournalUnit: "tailcoat-helper.service"},
			Log{ID: OwnLogPrefix + "audit", Label: "Tailcoat audit log", Path: auditPath})
	}
	return out
}

var (
	idPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	unitPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.@:-]*$`)

	watchSuffixes  = []string{".service", ".socket", ".timer", ".target"}
	actionSuffixes = []string{".service", ".socket", ".timer"}

	actionKinds = map[string]bool{KindRestart: true, KindStart: true, KindStop: true, KindReload: true, KindCommand: true,
		KindContainerStart: true, KindContainerStop: true, KindContainerRestart: true, KindReboot: true, KindShutdown: true}

	// containerPattern is what Docker accepts as a container name. It has
	// no slash and cannot start with a hyphen.
	containerPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

	// userPattern is the conventional form of a Unix user name. It cannot
	// start with a hyphen or contain anything a command line could
	// misread.
	userPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

	// ownUnits cannot be action targets: stopping them from the page would
	// cut off the connection the request arrived on.
	ownUnits = map[string]bool{"tailcoatd.service": true, "tailcoat-helper.service": true}

	// powerUnits are the units systemd itself uses to take the machine
	// down or put it to sleep. Starting one from a systemd action would
	// be a reboot with no delay and no way to cancel, which is what the
	// power kinds exist to prevent.
	powerUnits = map[string]bool{
		"systemd-reboot.service": true, "systemd-poweroff.service": true, "systemd-halt.service": true,
		"systemd-kexec.service": true, "systemd-soft-reboot.service": true, "systemd-suspend.service": true,
		"systemd-hibernate.service": true, "systemd-hybrid-sleep.service": true,
		"systemd-suspend-then-hibernate.service": true,
	}

	// cgnat is the shared address range used by carrier-grade NAT and by
	// some mesh VPNs. It is not routable on the public internet.
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
)

// Validate checks every rule and returns all violations together, so an
// owner can fix a file in one pass. Each message starts with the field it
// concerns.
func (c Config) Validate() error {
	var errs []error
	add := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	// [agent], from before
	if len(c.Agent.Listen) > 0 || c.Agent.AllowPublic {
		add("agent.listen: is no longer used; Tailcoat now listens only on this machine's Tailscale address. Remove the [agent] section, and set [web] port if you want a port other than %d", DefaultWebPort)
	}

	// [web]
	if p := c.Web.Port; p != 0 && (p < 1024 || p > 65535) {
		add("web.port: must be between 1024 and 65535; the agent has no right to use a port below 1024")
	}

	// [services]
	if len(c.Services.Watch) > MaxWatch {
		add("services.watch: at most %d units", MaxWatch)
	}
	seenWatch := map[string]bool{}
	for i, unit := range c.Services.Watch {
		field := fmt.Sprintf("services.watch[%d]", i)
		if err := checkUnit(unit, watchSuffixes); err != nil {
			add("%s: %v", field, err)
			continue
		}
		if seenWatch[unit] {
			add("%s: duplicate unit", field)
		}
		seenWatch[unit] = true
	}

	// [[logs]]
	if len(c.Logs) > MaxLogs {
		add("logs: at most %d entries", MaxLogs)
	}
	seenLog := map[string]bool{}
	for i, l := range c.Logs {
		field := fmt.Sprintf("logs[%d]", i)
		if err := checkID(l.ID); err != nil {
			add("%s.id: %v", field, err)
		} else if strings.HasPrefix(l.ID, OwnLogPrefix) {
			add("%s.id: IDs starting with %q are kept for Tailcoat's own logs", field, OwnLogPrefix)
		} else if seenLog[l.ID] {
			add("%s.id: duplicate id %q", field, l.ID)
		} else {
			seenLog[l.ID] = true
		}
		if err := checkLabel(l.Label); err != nil {
			add("%s.label: %v", field, err)
		}
		set := 0
		for _, v := range []string{l.Path, l.JournalUnit, l.Container} {
			if v != "" {
				set++
			}
		}
		switch {
		case set == 0:
			add("%s: set one of path, journal_unit and container", field)
		case set > 1:
			add("%s: set only one of path, journal_unit and container", field)
		case l.Container != "":
			if !containerPattern.MatchString(l.Container) {
				add("%s.container: must be the container's name: letters, digits, underscores, dots and hyphens, starting with a letter or digit", field)
			}
		case l.Path != "":
			if err := checkLogPath(l.Path); err != nil {
				add("%s.path: %v", field, err)
			}
		default:
			if err := checkUnit(l.JournalUnit, watchSuffixes); err != nil {
				add("%s.journal_unit: %v", field, err)
			}
		}
	}

	// [[actions]]
	if len(c.Actions) > MaxActions {
		add("actions: at most %d entries", MaxActions)
	}
	seenAction := map[string]bool{}
	seenPower := map[string]bool{}
	for i, a := range c.Actions {
		field := fmt.Sprintf("actions[%d]", i)
		if err := checkID(a.ID); err != nil {
			add("%s.id: %v", field, err)
		} else if seenAction[a.ID] {
			add("%s.id: duplicate id %q", field, a.ID)
		} else {
			seenAction[a.ID] = true
		}
		if err := checkLabel(a.Label); err != nil {
			add("%s.label: %v", field, err)
		}
		if !IsPowerKind(a.Kind) && a.DelaySeconds != 0 {
			add("%s.delay_seconds: belongs only to the power kinds", field)
		}
		switch {
		case !actionKinds[a.Kind]:
			add("%s.kind: must be one of %s, %s, %s, %s, %s, %s, %s, %s, %s, %s", field, KindRestart, KindStart, KindStop, KindReload, KindCommand,
				KindContainerStart, KindContainerStop, KindContainerRestart, KindReboot, KindShutdown)
		case IsPowerKind(a.Kind):
			// One of each at most: two ways to reboot the same
			// machine is a mistake, and the page shows one button.
			if seenPower[a.Kind] {
				add("%s.kind: there is already a %s action", field, a.Kind)
			}
			seenPower[a.Kind] = true
			if a.Unit != "" || a.Container != "" || len(a.Run) > 0 || a.User != "" || a.TimeoutSeconds != 0 {
				add("%s: a power action takes only delay_seconds", field)
			}
			// Zero is "the default", not "at once". There is no
			// way to ask for no delay.
			if a.DelaySeconds != 0 && (a.DelaySeconds < MinPowerDelay || a.DelaySeconds > MaxPowerDelay) {
				add("%s.delay_seconds: must be between %d and %d", field, MinPowerDelay, MaxPowerDelay)
			}
		case IsContainerKind(a.Kind):
			if !containerPattern.MatchString(a.Container) {
				add("%s.container: must be the container's name: letters, digits, underscores, dots and hyphens, starting with a letter or digit", field)
			}
			if a.Unit != "" || len(a.Run) > 0 || a.User != "" || a.TimeoutSeconds != 0 {
				add("%s: a container action takes only container", field)
			}
		case a.Kind == KindCommand:
			if a.Unit != "" {
				add("%s.unit: a command action has no unit", field)
			}
			if a.Container != "" {
				add("%s.container: belongs only to the container kinds", field)
			}
			if err := checkCommand(a.Run); err != nil {
				add("%s.run: %v", field, err)
			}
			switch {
			case a.User == "":
				add("%s.user: is required; name the user the command runs as, even if it is root", field)
			case !userPattern.MatchString(a.User):
				add("%s.user: is not a valid user name", field)
			}
			if a.TimeoutSeconds < 0 || a.TimeoutSeconds > MaxCommandTimeout {
				add("%s.timeout_seconds: must be between 1 and %d", field, MaxCommandTimeout)
			}
		default:
			if err := checkUnit(a.Unit, actionSuffixes); err != nil {
				add("%s.unit: %v", field, err)
			} else if ownUnits[a.Unit] {
				add("%s.unit: Tailcoat's own units cannot be action targets", field)
			} else if powerUnits[strings.ToLower(a.Unit)] {
				add("%s.unit: this unit takes the machine down; use kind = %q or %q, which wait and can be cancelled", field, KindReboot, KindShutdown)
			}
			if len(a.Run) > 0 || a.User != "" || a.TimeoutSeconds != 0 {
				add("%s: run, user and timeout_seconds belong only to kind = %q", field, KindCommand)
			}
			if a.Container != "" {
				add("%s.container: belongs only to the container kinds", field)
			}
		}
	}

	// [[jobs]]
	if len(c.Jobs) > MaxJobs {
		add("jobs: at most %d entries", MaxJobs)
	}
	seenJob := map[string]bool{}
	for i, j := range c.Jobs {
		field := fmt.Sprintf("jobs[%d]", i)
		if err := checkID(j.ID); err != nil {
			add("%s.id: %v", field, err)
		} else if seenJob[j.ID] {
			add("%s.id: duplicate id %q", field, j.ID)
		}
		seenJob[j.ID] = true
		if err := checkLabel(j.Label); err != nil {
			add("%s.label: %v", field, err)
		}
		if len(j.Users) > MaxJobUsers {
			add("%s.users: at most %d users", field, MaxJobUsers)
		} else {
			for _, u := range j.Users {
				if !userPattern.MatchString(u) {
					add("%s.users: %q is not a valid user name", field, clip(u))
				}
			}
		}
		if j.ExpectEverySeconds < 0 || j.ExpectEverySeconds > MaxJobInterval || (j.ExpectEverySeconds > 0 && j.ExpectEverySeconds < MinJobInterval) {
			add("%s.expect_every_seconds: must be 0, or between %d and %d", field, MinJobInterval, MaxJobInterval)
		}
	}

	c.validateChecks(add)
	c.validateAlerts(add)
	c.validatePageEdits(add)
	c.validateNotifications(add)
	c.validateAccess(add)
	c.validateServers(add)

	return errors.Join(errs...)
}

// Limits on jobs.
const (
	MaxJobs        = 64
	MaxJobUsers    = 16
	MinJobInterval = 60                 // seconds
	MaxJobInterval = 400 * 24 * 60 * 60 // seconds: a little over a year
)

// clip shortens a value for an error message.
func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

// IsContainerKind reports whether an action kind acts on a container.
func IsContainerKind(kind string) bool {
	return kind == KindContainerStart || kind == KindContainerStop || kind == KindContainerRestart
}

func checkID(id string) error {
	if !idPattern.MatchString(id) {
		return errors.New("must be 1 to 63 lowercase letters, digits or hyphens, and not start with a hyphen")
	}
	return nil
}

func checkLabel(label string) error {
	if strings.TrimSpace(label) == "" {
		return errors.New("is required")
	}
	if !utf8.ValidString(label) {
		return errors.New("is not valid UTF-8")
	}
	if utf8.RuneCountInString(label) > MaxLabelLen {
		return fmt.Errorf("is longer than %d characters", MaxLabelLen)
	}
	for _, r := range label {
		if unicode.IsControl(r) {
			return errors.New("contains a control character")
		}
		// Characters that are not seen but change what is: the ones
		// that reverse the direction of text, join or hide. A label
		// names a button, and can be written from the page.
		if unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return errors.New("contains an invisible or text-direction character")
		}
	}
	return nil
}

// checkUnit accepts a plain systemd unit name with one of the given
// suffixes. The first character cannot be a hyphen or a dot, so a unit name
// can never be read as a command-line option or a relative path.
func checkUnit(unit string, suffixes []string) error {
	if unit == "" {
		return errors.New("is required")
	}
	if len(unit) > MaxUnitLen {
		return fmt.Errorf("is longer than %d bytes", MaxUnitLen)
	}
	if !unitPattern.MatchString(unit) {
		return errors.New("may contain only letters, digits and _ . @ : - and must start with a letter, digit or underscore")
	}
	suffix := ""
	for _, s := range suffixes {
		if strings.HasSuffix(unit, s) {
			suffix = s
			break
		}
	}
	if suffix == "" {
		return fmt.Errorf("must end in one of %s", strings.Join(suffixes, ", "))
	}
	name := strings.TrimSuffix(unit, suffix)
	if name == "" {
		return errors.New("has no name before the suffix")
	}
	if strings.HasSuffix(name, "@") {
		return errors.New("is a template; name an instance such as name@instance" + suffix)
	}
	return nil
}

// CommandTimeout returns how long a command action may run, in seconds.
func (a Action) CommandTimeout() int {
	if a.TimeoutSeconds <= 0 {
		return DefaultCommandTimeout
	}
	return a.TimeoutSeconds
}

// checkCommand validates a command's argument list. The program is named by
// an absolute path, so what runs does not depend on a search path. No
// argument may contain a control character: an argument cannot hold a NUL
// byte at all, and a newline or escape in one is far more likely a mistake
// or an attack on a log than something the owner meant.
func checkCommand(run []string) error {
	if len(run) == 0 {
		return errors.New("is required: the command and its arguments, one per element")
	}
	if len(run) > MaxCommandArgs {
		return fmt.Errorf("has more than %d elements", MaxCommandArgs)
	}
	program := run[0]
	if !filepath.IsAbs(program) {
		return errors.New("the first element must be the absolute path of the program")
	}
	if filepath.Clean(program) != program || program == "/" {
		return errors.New("the program path must not contain . or .. segments, doubled slashes or a trailing slash")
	}
	for i, arg := range run {
		if len(arg) > MaxCommandArgLen {
			return fmt.Errorf("element %d is longer than %d bytes", i, MaxCommandArgLen)
		}
		if !utf8.ValidString(arg) {
			return fmt.Errorf("element %d is not valid UTF-8", i)
		}
		for _, r := range arg {
			if unicode.IsControl(r) {
				return fmt.Errorf("element %d contains a control character", i)
			}
		}
		// There is no shell, but systemd, which starts the command,
		// replaces $NAME and ${NAME} in its arguments with its own
		// environment. An argument would not arrive as written.
		if strings.Contains(arg, "$") {
			return fmt.Errorf("element %d contains $, which systemd would replace with a variable; put the command in a script and run that", i)
		}
	}
	return nil
}

// checkLogPath accepts an absolute path in its simplest form. Whether the
// path is a regular file, and where symlinks in it lead, is checked when the
// file is opened, not here.
func checkLogPath(path string) error {
	if len(path) > MaxPathLen {
		return fmt.Errorf("is longer than %d bytes", MaxPathLen)
	}
	if !utf8.ValidString(path) {
		return errors.New("is not valid UTF-8")
	}
	for _, r := range path {
		if unicode.IsControl(r) {
			return errors.New("contains a control character")
		}
	}
	if !filepath.IsAbs(path) {
		return errors.New("must be an absolute path")
	}
	if filepath.Clean(path) != path {
		return errors.New("must not contain . or .. segments, doubled slashes or a trailing slash")
	}
	if path == "/" {
		return errors.New("must name a file")
	}
	return nil
}
