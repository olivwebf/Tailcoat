package events

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"time"

	"github.com/olivwebf/tailcoat/internal/statefile"
)

const (
	// FileName is the record's file inside the agent's state directory.
	FileName = "events.json"

	fileVersion = 1

	// maxFileSize bounds what Load will read. A full record is under
	// 200 KiB.
	maxFileSize = 2 << 20
)

var logIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

type fileFormat struct {
	Version  int       `json:"version"`
	SavedAt  time.Time `json:"saved_at"`
	LogID    string    `json:"log_id"`
	NextSeq  uint64    `json:"next_seq"`
	Events   []Event   `json:"events"`
	Baseline Baseline  `json:"baseline"`
}

// Path returns the record's place in a state directory.
func Path(stateDir string) string {
	return filepath.Join(stateDir, FileName)
}

// SaveIfChanged writes the record to path if anything has been added since
// the last save. Like the history store, it writes a temporary file and
// renames it over the old one.
func (l *Log) SaveIfChanged(path string, now time.Time) error {
	l.mu.Lock()
	if !l.dirty {
		l.mu.Unlock()
		return nil
	}
	out := fileFormat{Version: fileVersion, SavedAt: now.UTC().Truncate(time.Second), LogID: l.id, NextSeq: l.next,
		Events: append([]Event{}, l.events...), Baseline: l.baseline}
	l.dirty = false
	l.mu.Unlock()

	err := writeFile(path, out)
	if err != nil {
		l.mu.Lock()
		l.dirty = true
		l.mu.Unlock()
	}
	return err
}

func writeFile(path string, out fileFormat) error {
	data, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return statefile.Write(path, data)
}

// ErrNoFile means there is no saved record, which is normal on first run.
var ErrNoFile = errors.New("no saved events")

// Load reads a record saved by SaveIfChanged. As with the history file,
// anything unexpected rejects the whole file and the caller starts afresh.
func Load(path string) (*Log, error) {
	data, err := statefile.Read(path, maxFileSize)
	if err != nil {
		if errors.Is(err, statefile.ErrNotExist) {
			return nil, ErrNoFile
		}
		return nil, fmt.Errorf("the events file %w", err)
	}
	var in fileFormat
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, errors.New("the events file is not valid")
	}
	if in.Version != fileVersion {
		return nil, fmt.Errorf("the events file is version %d; this agent reads version %d", in.Version, fileVersion)
	}
	if !logIDPattern.MatchString(in.LogID) || in.NextSeq == 0 {
		return nil, errors.New("the events file is not valid")
	}
	if len(in.Events) > MaxEvents {
		return nil, errors.New("the events file holds more than it should")
	}
	if in.Baseline.AuditOffset < 0 || clean(in.Baseline.BootID) != in.Baseline.BootID {
		return nil, errors.New("the events file is not valid")
	}

	l := &Log{id: in.LogID, next: in.NextSeq, baseline: in.Baseline}
	last := uint64(0)
	for _, e := range in.Events {
		// Numbers must rise and stay below the next one to be given
		// out, or a client paging through them could loop or skip.
		if e.Seq <= last || e.Seq >= in.NextSeq {
			return nil, errors.New("the events file has events out of order")
		}
		last = e.Seq
		for _, f := range []string{e.Kind, e.Severity, e.Unit, e.From, e.To, e.Login, e.Node, e.ActionID, e.AlertID, e.Container, e.Outcome, e.AgentVersion} {
			if clean(f) != f {
				return nil, errors.New("the events file has text that is not valid")
			}
		}
		if e.Kind == "" || e.Time.IsZero() {
			return nil, errors.New("the events file has an incomplete event")
		}
		if !knownKinds[e.Kind] {
			// A kind this version no longer records, such as the
			// events of kinds an earlier version recorded. It is left out,
			// and the rest of the record kept.
			continue
		}
		l.events = append(l.events, e)
	}
	return l, nil
}

// knownKinds are the kinds this version records.
var knownKinds = map[string]bool{
	KindAgentStarted: true, KindSystemBooted: true, KindServiceChanged: true, KindActionRun: true,
	KindContainerChanged: true, KindAlertFired: true, KindAlertResolved: true,
}
