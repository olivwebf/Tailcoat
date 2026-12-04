package helper

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/olivwebf/tailcoat/internal/hardware"
)

// systemctlPaths are the only places the binary is looked for. PATH is not
// consulted.
var systemctlPaths = []string{"/usr/bin/systemctl", "/bin/systemctl"}

// allowedVerbs is every systemctl verb the helper will ever run.
var allowedVerbs = map[string]bool{"restart": true, "start": true, "stop": true, "reload": true}

// systemdRunPaths are the only places systemd-run is looked for.
var systemdRunPaths = []string{"/usr/bin/systemd-run", "/bin/systemd-run"}

var (
	commandUnitPattern = regexp.MustCompile(`^tailcoat-cmd-[a-z0-9][a-z0-9-]{0,62}\.service$`)
	commandUserPattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// Systemctl runs actions through systemctl and systemd-run.
type Systemctl struct {
	path string
	// runPath is systemd-run, or empty if it is not installed. Command
	// actions then fail; systemd.* actions still work.
	runPath string
	// smartPath is smartctl, or empty if it is not installed.
	smartPath string
	// checkRoot decides whether a program may be run as root. Nil means
	// CheckRootProgram. Tests replace it.
	checkRoot func(program string) error
}

// NewSystemctl finds systemctl and, if present, systemd-run.
func NewSystemctl() (*Systemctl, error) {
	s := &Systemctl{}
	for _, p := range systemctlPaths {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			s.path = p
			break
		}
	}
	if s.path == "" {
		return nil, errors.New("systemctl not found")
	}
	for _, p := range systemdRunPaths {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			s.runPath = p
			break
		}
	}
	s.smartPath = SmartctlPath()
	return s, nil
}

// CanRunCommands reports whether command actions can be started at all.
func (s *Systemctl) CanRunCommands() bool { return s.runPath != "" }

// RunCommand runs a command action as a transient systemd service and waits
// for it to finish.
//
// systemd starts the command, not the helper. The helper is confined to a
// read-only filesystem with no network, where a deploy or backup script
// could not do its work; and it holds no capability to become another user.
// A transient unit gives the command an ordinary service environment, runs
// it as the user the owner named, enforces the timeout, and sends its output
// to the journal under the unit's name.
//
// Every value was validated when the config was loaded. They are checked
// again here because this is where they become a command line.
func (s *Systemctl) RunCommand(ctx context.Context, spec CommandSpec) error {
	args, err := commandArgs(spec)
	if err != nil {
		return err
	}
	if s.runPath == "" {
		return errors.New("systemd-run is not installed")
	}

	cmd := exec.CommandContext(ctx, s.runPath, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.WaitDelay = time.Second
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	runErr := cmd.Run()

	if ctx.Err() != nil {
		// The backstop expired, which means systemd's own timeout did
		// not end the unit. Killing systemd-run only ends the waiting;
		// stop the unit itself.
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		stop := exec.CommandContext(stopCtx, s.path, "stop", "--no-ask-password", "--", spec.Unit)
		stop.Env = []string{"LC_ALL=C"}
		stop.Run()
	}
	if runErr != nil {
		detail, _, _ := strings.Cut(strings.TrimSpace(out.String()), "\n")
		if len(detail) > 200 {
			detail = detail[:200]
		}
		if detail != "" {
			// systemd-run itself said what went wrong, for example
			// that the unit could not be started.
			return fmt.Errorf("systemd-run: %w: %s", runErr, detail)
		}
		// With --quiet and --wait, systemd-run prints nothing and
		// exits with the command's own status. Say it that way: the
		// command's output is in its unit's journal.
		return commandEnded(runErr)
	}
	return nil
}

// commandEnded describes a command that ended badly, from the error
// systemd-run's exit gave.
func commandEnded(err error) error {
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return fmt.Errorf("systemd-run: %w", err)
	}
	if code := exit.ExitCode(); code >= 0 {
		return fmt.Errorf("the command exited with status %d", code)
	}
	return fmt.Errorf("the command was ended by a signal (%s)", exit)
}

// commandArgs builds systemd-run's argument list for a command.
//
// Each option is passed as one "--name=value" argument, so a value can never
// be taken for another option, and "--" ends the options before the command
// itself. There is no shell: the command's arguments reach the program
// exactly as written in the config.
func commandArgs(spec CommandSpec) ([]string, error) {
	if !commandUnitPattern.MatchString(spec.Unit) {
		return nil, errors.New("command unit name is not acceptable")
	}
	if !commandUserPattern.MatchString(spec.User) {
		return nil, errors.New("command user is not acceptable")
	}
	if spec.TimeoutSeconds < 1 || spec.TimeoutSeconds > 3600 {
		return nil, errors.New("command timeout is out of range")
	}
	if len(spec.Argv) == 0 || !strings.HasPrefix(spec.Argv[0], "/") {
		return nil, errors.New("command must start with an absolute path")
	}
	for _, a := range spec.Argv {
		// The config refuses these too. systemd would replace a $NAME
		// with its own environment before the program saw it.
		if strings.ContainsRune(a, 0) || strings.Contains(a, "$") {
			return nil, errors.New("command argument is not acceptable")
		}
	}
	if strings.ContainsAny(spec.Description, "\n\r\x00") {
		return nil, errors.New("command description is not acceptable")
	}

	args := []string{
		"--quiet",
		"--wait",            // return when the command has finished
		"--collect",         // remove the unit afterwards even if it failed
		"--no-ask-password", // never prompt
		"--unit=" + spec.Unit,
		"--description=" + spec.Description,
		"--uid=" + spec.User,
		"--property=RuntimeMaxSec=" + strconv.Itoa(spec.TimeoutSeconds),
		"--",
	}
	return append(args, spec.Argv...), nil
}

// Run performs `systemctl <verb> -- <unit>` and reports the unit's state
// afterwards.
//
// Both values were checked before they got here: the verb comes from a fixed
// table and the unit from the validated config. They are checked again
// anyway, because this is the one place a mistake becomes a root command.
// No shell is involved, and "--" ends option parsing before the unit name.
func (s *Systemctl) Run(ctx context.Context, verb, unit string) (string, error) {
	if !allowedVerbs[verb] {
		return "", fmt.Errorf("verb %q is not allowed", verb)
	}
	if unit == "" || strings.HasPrefix(unit, "-") || strings.ContainsAny(unit, " \t\n/\x00") {
		return "", errors.New("unit name is not acceptable")
	}

	cmd := exec.CommandContext(ctx, s.path, verb, "--no-ask-password", "--", unit)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.WaitDelay = time.Second
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	runErr := cmd.Run()

	// Ask for the state with a fresh deadline: the run's own may be spent.
	stateCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	state := ""
	show := exec.CommandContext(stateCtx, s.path, "show", "--property=ActiveState", "--value", "--", unit)
	show.Env = []string{"LC_ALL=C"}
	if data, err := show.Output(); err == nil {
		state = strings.TrimSpace(string(data))
	}

	if runErr != nil {
		detail, _, _ := strings.Cut(strings.TrimSpace(out.String()), "\n")
		if len(detail) > 200 {
			detail = detail[:200]
		}
		return state, fmt.Errorf("systemctl %s: %w: %s", verb, runErr, detail)
	}
	return state, nil
}

// powerVerbs is every way the helper will ever take the machine down.
var powerVerbs = map[string]bool{"reboot": true, "poweroff": true}

// Power restarts the machine or turns it off, by asking systemd to, as
// `systemctl reboot` at a terminal would. Services are stopped in order
// and filesystems unmounted. The helper never forces it.
func (s *Systemctl) Power(ctx context.Context, verb string) error {
	args, err := powerArgs(verb)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, s.path, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.WaitDelay = time.Second
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if runErr := cmd.Run(); runErr != nil {
		detail, _, _ := strings.Cut(strings.TrimSpace(out.String()), "\n")
		if len(detail) > 200 {
			detail = detail[:200]
		}
		return fmt.Errorf("systemctl %s: %w: %s", verb, runErr, detail)
	}
	return nil
}

// powerArgs builds systemctl's argument list for a power verb. There is no
// "--force": that skips the orderly shutdown, and given twice it skips
// systemd altogether.
func powerArgs(verb string) ([]string, error) {
	if !powerVerbs[verb] {
		return nil, fmt.Errorf("verb %q is not allowed", verb)
	}
	return []string{verb, "--no-ask-password"}, nil
}

// smartctlPaths are the only places smartctl is looked for.
var smartctlPaths = []string{"/usr/sbin/smartctl", "/usr/bin/smartctl", "/sbin/smartctl"}

// smartTimeoutSeconds is how long systemd lets one reading of a disk take.
const smartTimeoutSeconds = 15

// maxSmartReport bounds what is read of one report.
const maxSmartReport = 512 << 10

// SmartctlPath returns where smartctl is installed, or "" if it is not.
func SmartctlPath() string {
	for _, p := range smartctlPaths {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// CanReadSmart reports whether disks can be asked for their health: it
// takes smartctl to ask and systemd-run to start it.
func (s *Systemctl) CanReadSmart() bool { return s.runPath != "" && s.smartPath != "" }

// ReadSmart asks one disk for its health and returns smartctl's report.
//
// Like a command action, smartctl is started by systemd as a transient
// unit, not by the helper: the helper's sandbox has no disks in it and
// none of the capabilities that talking to one takes. Unlike a command
// action its output comes back, through a pipe, because the output is the
// point; and it is given a sandbox of its own, with no network and nothing
// to write to.
//
// The disk's name is the only thing that varies, and it is one the helper
// read from the kernel's list and matched against a pattern. It is checked
// again here because this is where it becomes a root command line.
func (s *Systemctl) ReadSmart(ctx context.Context, disk string) ([]byte, error) {
	smartctl := s.smartPath
	if s.runPath == "" || smartctl == "" {
		return nil, errors.New("smartctl or systemd-run is not installed")
	}
	// It runs as root, so it is held to what a root command action is:
	// nobody but root may be able to change the program.
	check := s.checkRoot
	if check == nil {
		check = CheckRootProgram
	}
	if err := check(smartctl); err != nil {
		return nil, err
	}
	args, err := smartArgs(smartctl, disk)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, s.runPath, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.WaitDelay = time.Second
	var out bytes.Buffer
	cmd.Stdout = &capWriter{buf: &out, left: maxSmartReport}
	// smartctl's exit status describes the disk, not whether the report
	// could be made, and a failing disk makes it non-zero. So the report
	// is judged by its content. No report at all is the failure.
	runErr := cmd.Run()
	if out.Len() == 0 {
		if runErr == nil {
			runErr = errors.New("no report")
		}
		return nil, fmt.Errorf("smartctl: %w", runErr)
	}
	return out.Bytes(), nil
}

// smartArgs builds systemd-run's argument list for one reading.
func smartArgs(smartctl, disk string) ([]string, error) {
	if !hardware.HasSmart(disk) {
		return nil, errors.New("disk name is not acceptable")
	}
	if !strings.HasPrefix(smartctl, "/") {
		return nil, errors.New("smartctl must be an absolute path")
	}
	return []string{
		"--quiet",
		"--wait",
		"--collect",
		"--pipe", // the report comes back on standard output
		"--no-ask-password",
		"--unit=tailcoat-smart-" + disk + ".service",
		"--description=Tailcoat disk health reading",
		"--property=RuntimeMaxSec=" + strconv.Itoa(smartTimeoutSeconds),
		"--property=PrivateNetwork=yes",
		"--property=ProtectHome=yes",
		"--property=ProtectSystem=strict",
		"--property=NoNewPrivileges=yes",
		"--",
		smartctl,
		"--json=c",          // one line of JSON
		"--nocheck=standby", // a disk that is spun down stays that way
		"--info", "--health", "--attributes",
		"/dev/" + disk,
	}, nil
}

// capWriter keeps the first left bytes written to it and drops the rest.
type capWriter struct {
	buf  *bytes.Buffer
	left int
}

func (c *capWriter) Write(p []byte) (int, error) {
	if n := len(p); n > c.left {
		c.buf.Write(p[:c.left])
		c.left = 0
		return n, nil
	}
	c.left -= len(p)
	return c.buf.Write(p)
}
