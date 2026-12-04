// Command tailcoat-helper is the privileged half of Tailcoat. It runs as
// root, has no network access, and does one thing: carry out an action from
// the config's allowlist when the agent asks for it, and answer a few fixed
// read-only questions.
//
// It is a separate program from the agent so that the process exposed to the
// network never holds root. See internal/helper for what it checks.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"

	"github.com/olivwebf/tailcoat/internal/config"
	"github.com/olivwebf/tailcoat/internal/helper"
	"github.com/olivwebf/tailcoat/internal/password"
	"github.com/olivwebf/tailcoat/internal/security"
	"github.com/olivwebf/tailcoat/internal/version"
)

const (
	defaultAudit = helper.DefaultAuditPath
	defaultUser  = "tailcoat"
)

func main() {
	configPath := flag.String("config", config.DefaultPath, "path to the config file")
	socket := flag.String("socket", helper.DefaultSocket, "path of the socket to listen on")
	auditPath := flag.String("audit", defaultAudit, "path of the audit log")
	editsPath := flag.String("edits", config.DefaultEditsPath, "path of the file that holds settings changed from the page; written only if the config has [page_edits] on")
	passwordPath := flag.String("password", password.DefaultPath, "path of the file that holds the hash of the server's password, if one is set")
	dockerSocket := flag.String("docker-socket", helper.DefaultDockerSocket, "path of the Docker daemon's socket, used only if the config enables containers or has container actions")
	agentUser := flag.String("agent-user", defaultUser, "user the agent runs as; only this user and root may connect")
	allowUnsafe := flag.Bool("allow-unsafe-config", false, "skip the ownership checks on the config (development only)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("tailcoat-helper %s\n", version.Agent)
		return
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if err := run(*configPath, *socket, *auditPath, *editsPath, *passwordPath, *dockerSocket, *agentUser, *allowUnsafe, log); err != nil {
		log.Error("tailcoat-helper stopped", "err", err)
		os.Exit(1)
	}
}

func run(configPath, socket, auditPath, editsPath, passwordPath, dockerSocket, agentUser string, allowUnsafe bool, log *slog.Logger) error {
	if allowUnsafe {
		log.Warn("ownership checks on the config are disabled")
	}
	uid, err := lookupUID(agentUser)
	if err != nil {
		return err
	}

	runner, err := helper.NewSystemctl()
	if err != nil {
		return err
	}
	// Without an audit log the helper does not run: an action that leaves
	// no record is one of the things it exists to prevent.
	audit, err := helper.OpenAudit(auditPath, log)
	if err != nil {
		return fmt.Errorf("audit log: %w", err)
	}

	// Report problems with the files now. They are read again on every
	// request, so fixing one needs no restart.
	if cfg, err := config.Load(configPath, config.LoadOptions{AllowUnsafeFile: allowUnsafe, EditsPath: editsPath}); err != nil {
		log.Error("config is not usable; every action will be refused until it is fixed", "err", err)
	} else {
		log.Info("config read", "actions", len(cfg.Actions))
		if cfg.EditsProblem != "" {
			log.Warn("the settings changed from the page cannot be used and are being ignored; the next change from the page replaces them", "err", cfg.EditsProblem)
		}
		for _, a := range cfg.Actions {
			if a.Kind != config.KindCommand {
				continue
			}
			if !runner.CanRunCommands() {
				log.Error("systemd-run is not installed; this command action will fail", "action", a.ID)
			}
			// The same check is made each time the action runs. Saying
			// so now saves the owner finding out from the page.
			if helper.RunsAsRoot(a.User) {
				if err := helper.CheckRootProgram(a.Run[0]); err != nil {
					log.Error("this command runs as root but its program is not safe; it will be refused until that is fixed", "action", a.ID, "err", err)
				}
			}
		}
		if cfg.Cron.Enabled {
			// A user's own crontab belongs to that user and is closed
			// to everyone else. The unit file gives the helper none
			// of root's powers, including the one that reads it.
			if _, incomplete := helper.ReadCron("/"); incomplete {
				log.Warn("some crontabs cannot be read, so the page's list of cron entries will say it is incomplete; to read every user's crontab, install packaging/tailcoat-helper-cron.conf")
			}
		}
		if cfg.Hardware.Enabled && !runner.CanReadSmart() {
			log.Warn("smartctl or systemd-run is not installed, so the page will list the disks without their health; on Debian and Ubuntu smartctl is in the smartmontools package")
		}
		if cfg.Security.Enabled {
			if _, _, err := security.ReadRecordTail("/var/log/btmp"); err != nil {
				log.Warn("the record of failed logins cannot be read, so the page will show failed logins as not available")
			}
		}
	}

	h := helper.New(helper.Options{
		ConfigPath:       configPath,
		AllowUnsafeFiles: allowUnsafe,
		EditsPath:        editsPath,
		PasswordPath:     passwordPath,
		Audit:            audit,
		Runner:           runner,
		Smart:            runner,
		// Nothing is sent to Docker unless the config asks for it: the
		// client only connects when a request needs it.
		Docker: helper.NewDockerClient(dockerSocket),
		Log:    log,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log.Info("tailcoat-helper listening", "socket", socket, "agent_uid", uid, "version", version.Agent)
	return h.Serve(ctx, socket, uid)
}

// lookupUID resolves a user name, or accepts a numeric user ID.
func lookupUID(name string) (uint32, error) {
	if n, err := strconv.ParseUint(name, 10, 32); err == nil {
		return uint32(n), nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return 0, fmt.Errorf("agent user %q: %w", name, err)
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("agent user %q has a non-numeric ID", name)
	}
	return uint32(n), nil
}
