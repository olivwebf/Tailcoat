package helper

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
)

// maxEditsPerMinute bounds how often settings can be changed from the
// page, whoever asks. Each change makes the agent start over.
const maxEditsPerMinute = 20

func (h *Helper) loadOptions() config.LoadOptions {
	return config.LoadOptions{AllowUnsafeFile: h.opts.AllowUnsafeFiles, EditsPath: h.opts.EditsPath}
}

// edit answers OpEdit: it changes one setting the page may change.
//
// The config file says whether the page may change anything, and is never
// written. What the page chooses is kept in a file of the helper's own,
// which the agent can read and cannot write, so that a change is made only
// through here, checked and recorded. Who asked is as the agent reports it;
// whether that account may edit is the agent's to decide, since the helper
// cannot check who is asking.
func (h *Helper) edit(req Request) Response {
	now := h.opts.Now()
	entry := Entry{Time: now, Event: "edit"}
	entry.Login, entry.Node = recordedWho(req.Who)
	refused := func(code, message, reason string) Response {
		entry.Outcome, entry.Reason = "refused", reason
		h.opts.Audit.Record(entry)
		return Response{Code: code, Message: message}
	}
	if req.Edit == nil {
		return refused(CodeBadRequest, "request is malformed", "no edit")
	}
	opts := h.loadOptions()
	base, err := config.LoadFile(h.opts.ConfigPath, opts)
	if err != nil {
		h.opts.Log.Error("refusing to change a setting", "err", err)
		return refused(CodeInternal, "settings cannot be changed right now", "config unreadable")
	}
	if !base.PageEdits.Enabled {
		return refused(CodeForbidden, "changing settings from the page is not enabled on this server", "page edits not enabled in config")
	}

	h.editMu.Lock()
	defer h.editMu.Unlock()
	recent := h.edits[:0]
	for _, t := range h.edits {
		if now.Sub(t) < time.Minute && !t.After(now) {
			recent = append(recent, t)
		}
	}
	h.edits = recent
	if len(recent) >= maxEditsPerMinute {
		return refused(CodeRateLimited, "too many changes; wait a minute", "edit limit")
	}

	// A file of edits that cannot be used is replaced: it is already
	// being ignored, and this is how it gets put right.
	current, err := config.ReadEdits(opts)
	if err != nil {
		h.opts.Log.Warn("the page's edits cannot be read and are being replaced", "err", err)
		current = config.Edits{}
	}
	next := current.Clone()

	// list is the part of the config the edit adds to, for wording the
	// reason if the result is not valid.
	list := ""
	// added is the action being added, if that is what the edit is.
	var added *config.Action
	notFound := func() Response {
		// The name came from the agent. Record that it was unknown, not
		// what it was.
		return refused(CodeNotFound, "no such setting", "not something the page can change")
	}
	switch req.Edit.Kind {
	case EditSection:
		id := req.Edit.Section
		known := false
		for _, s := range config.EditableSections {
			known = known || s.ID == id
		}
		if !known {
			return notFound()
		}
		entry.Setting, entry.Value = "sections."+id, strconv.FormatBool(req.Edit.Enabled)
		if base.SectionEnabled(id) == req.Edit.Enabled {
			// Back to what the config file says: nothing to keep.
			delete(next.Sections, id)
		} else {
			next.Sections[id] = req.Edit.Enabled
		}

	case EditAlertAdd:
		if req.Edit.Alert == nil {
			return refused(CodeBadRequest, "request is malformed", "no alert")
		}
		a := *req.Edit.Alert
		a.ID = config.NewID(a.Label, func(id string) bool {
			for _, have := range append(append([]config.Alert{}, base.Alerts...), next.Alerts...) {
				if have.ID == id {
					return true
				}
			}
			return false
		})
		next.Alerts, list = append(next.Alerts, a), "alerts"
		entry.Setting, entry.Value = "alerts."+a.ID, "added"

	case EditAlertRemove:
		if !next.HasAlert(req.Edit.ID) {
			return notFound()
		}
		kept := next.Alerts[:0]
		for _, a := range next.Alerts {
			if a.ID != req.Edit.ID {
				kept = append(kept, a)
			}
		}
		next.Alerts = kept
		entry.Setting, entry.Value = "alerts."+req.Edit.ID, "removed"

	case EditLogAdd:
		if req.Edit.Log == nil {
			return refused(CodeBadRequest, "request is malformed", "no log")
		}
		l := *req.Edit.Log
		// The helper reads a container's log from Docker, and what a
		// container prints is often secret. Whether the page may show
		// containers at all is for the config file to say.
		if l.Container != "" && !base.ContainersInFile() {
			return refused(CodeBadRequest, "to add a container's log, turn on [containers] in the config file first", "containers not enabled in config")
		}
		l.ID = config.NewID(l.Label, func(id string) bool {
			for _, have := range append(append([]config.Log{}, base.Logs...), next.Logs...) {
				if have.ID == id {
					return true
				}
			}
			return false
		})
		next.Logs, list = append(next.Logs, l), "logs"
		entry.Setting, entry.Value = "logs."+l.ID, "added"

	case EditLogRemove:
		if !next.HasLog(req.Edit.ID) {
			return notFound()
		}
		kept := next.Logs[:0]
		for _, l := range next.Logs {
			if l.ID != req.Edit.ID {
				kept = append(kept, l)
			}
		}
		next.Logs = kept
		entry.Setting, entry.Value = "logs."+req.Edit.ID, "removed"

	case EditActionAdd, EditActionRemove:
		// An action can be a command that runs as root. The config
		// file must say that the page may add them, and each change
		// takes the password that only the server's owner has set.
		if !base.PageEdits.Actions {
			return refused(CodeForbidden, "adding actions from the page is not enabled on this server", "page actions not enabled in config")
		}
		// Whoever may not run an action may not add or remove one.
		if !base.Access.MayAct(req.Who.Login) {
			return refused(CodeForbidden, "this account may not run actions on this server", "account may not run actions")
		}
		if ref := h.needPassword(req.Password, true); ref != nil {
			return refused(ref.code, ref.message, ref.reason)
		}
		if req.Edit.Kind == EditActionRemove {
			if !next.HasAction(req.Edit.ID) {
				return notFound()
			}
			kept := next.Actions[:0]
			for _, a := range next.Actions {
				if a.ID != req.Edit.ID {
					kept = append(kept, a)
				}
			}
			next.Actions = kept
			entry.ActionID, entry.Setting, entry.Value = req.Edit.ID, "actions."+req.Edit.ID, "removed"
			break
		}
		if req.Edit.Action == nil {
			return refused(CodeBadRequest, "request is malformed", "no action")
		}
		a := *req.Edit.Action
		a.ID = config.NewID(a.Label, func(id string) bool {
			for _, have := range append(append([]config.Action{}, base.Actions...), next.Actions...) {
				if have.ID == id {
					return true
				}
			}
			return false
		})
		next.Actions, list = append(next.Actions, a), "actions"
		entry.ActionID, entry.Kind, entry.Unit, entry.Container = a.ID, a.Kind, a.Unit, a.Container
		entry.Setting, entry.Value = "actions."+a.ID, "added"
		if a.Kind == config.KindCommand && len(a.Run) > 0 {
			entry.Program = a.Run[0]
		}
		// The rest is checked once the action is known to be well
		// formed: see below.
		added = &a

	default:
		return refused(CodeBadRequest, "request is malformed", "unknown kind of edit")
	}

	// The config with the edit laid over it must be one the agent and the
	// helper would both accept. What is wrong is said in the config's own
	// words, which name settings and never repeat a secret.
	if _, err := base.WithEdits(next); err != nil {
		h.opts.Log.Warn("refusing an edit that would make the config invalid", "err", err)
		return refused(CodeBadRequest, config.EditProblem(err, list), "result would be invalid")
	}
	// A command is checked now as it will be when it is run, so that
	// what cannot run is not added: its user must exist, and if that is
	// root the program must be one only root can change.
	if added != nil && added.Kind == config.KindCommand {
		exists := h.opts.UserExists
		if exists == nil {
			exists = userExists
		}
		if !exists(added.User) {
			return refused(CodeBadRequest, "user: no such user on this server", "no such user")
		}
		if h.opts.IsRoot(added.User) {
			if err := h.opts.RootProgramCheck(added.Run[0]); err != nil {
				return refused(CodeBadRequest, "run: to run as root, the program must be writable by root alone: "+err.Error(), "unsafe program: "+err.Error())
			}
		}
	}

	// What cannot be recorded is not done.
	entry.Outcome = "changed"
	if err := h.opts.Audit.Record(entry); err != nil {
		return Response{Code: CodeInternal, Message: "settings cannot be changed right now"}
	}
	if err := writeEdits(opts.EditsPath, next); err != nil {
		h.opts.Log.Error("cannot save the page's edits", "err", err)
		entry.Outcome, entry.Reason = "failed", "could not save"
		h.opts.Audit.Record(entry)
		return Response{Code: CodeInternal, Message: "settings cannot be changed right now"}
	}
	h.edits = append(h.edits, now)
	return Response{OK: true}
}

// writeEdits replaces the file of page edits in one step, so that a reader
// sees the old file or the new one and never part of either. The agent's
// group may read it; nobody but root may write it.
func writeEdits(path string, e config.Edits) error {
	if path == "" {
		path = config.DefaultEditsPath
	}
	data, err := e.Encode()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".page-edits-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}
