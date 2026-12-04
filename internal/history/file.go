package history

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/olivwebf/tailcoat/internal/statefile"
)

const (
	// FileName is the store's file inside the agent's state directory.
	FileName = "history.json"

	fileVersion = 1

	// maxFileSize bounds what Load will read. A full store is a little
	// over a megabyte.
	maxFileSize = 8 << 20
)

// The file is JSON: easy to inspect on the server and easy to extend, and at
// this size nothing is gained by a binary format. Each range is written
// oldest step first, ending at last_step.
type fileFormat struct {
	Version int        `json:"version"`
	SavedAt time.Time  `json:"saved_at"`
	Ranges  []fileRing `json:"ranges"`
}

type fileRing struct {
	Name        string       `json:"name"`
	StepSeconds int64        `json:"step_seconds"`
	LastStep    int64        `json:"last_step"`
	Series      []fileSeries `json:"series"`
}

type fileSeries struct {
	Metric string `json:"metric"`
	Label  string `json:"label,omitempty"`
	Avg    Values `json:"avg"`
	Max    Values `json:"max"`
}

// Save writes the store to path. The data goes to a temporary file that
// then replaces the old one, so the file on disk is always a complete store:
// the previous one or the new one.
func (s *Store) Save(path string, now time.Time) error {
	s.mu.Lock()
	out := fileFormat{Version: fileVersion, SavedAt: now.UTC().Truncate(time.Second)}
	for _, r := range s.rings {
		if !r.has {
			continue
		}
		fr := fileRing{Name: r.def.Name, StepSeconds: r.stepSeconds(), LastStep: r.last}
		for key, c := range r.cols {
			if c.empty() {
				// A series with nothing left in this range, such as a
				// disk that was unmounted long ago, is forgotten.
				delete(r.cols, key)
				delete(r.cur, key)
				continue
			}
			avg, max := r.ordered(c, r.last)
			fr.Series = append(fr.Series, fileSeries{Metric: key.Metric, Label: key.Label, Avg: avg, Max: max})
		}
		out.Ranges = append(out.Ranges, fr)
	}
	s.mu.Unlock()

	data, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return statefile.Write(path, data)
}

// ErrNoFile means there is no saved history, which is normal on first run.
var ErrNoFile = errors.New("no saved history")

// Load reads a store saved by Save.
//
// The file is the agent's own, but it is read as carefully as input from
// anywhere else: a damaged or oversized file must not stop the agent or
// cost it memory. Anything unexpected rejects the whole file, and the caller
// starts with an empty store. A range whose step or length differs from this
// version's is skipped, so that changing one range later does not discard
// the others.
func Load(path string) (*Store, error) {
	data, err := statefile.Read(path, maxFileSize)
	if err != nil {
		if errors.Is(err, statefile.ErrNotExist) {
			return nil, ErrNoFile
		}
		return nil, fmt.Errorf("the history file %w", err)
	}
	var in fileFormat
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, errors.New("the history file is not valid")
	}
	if in.Version != fileVersion {
		return nil, fmt.Errorf("the history file is version %d; this agent reads version %d", in.Version, fileVersion)
	}

	s := NewStore()
	seen := map[string]bool{}
	for _, fr := range in.Ranges {
		if seen[fr.Name] {
			return nil, errors.New("the history file lists a range twice")
		}
		seen[fr.Name] = true
		var r *ring
		for _, candidate := range s.rings {
			if candidate.def.Name == fr.Name && candidate.stepSeconds() == fr.StepSeconds {
				r = candidate
			}
		}
		if r == nil {
			continue
		}
		n := r.def.Points
		if fr.LastStep <= 0 || fr.LastStep > maxStep/fr.StepSeconds {
			return nil, errors.New("the history file has an impossible time")
		}
		if len(fr.Series) > MaxSeries {
			return nil, errors.New("the history file has too many series")
		}
		r.last, r.has = fr.LastStep, true
		for _, fs := range fr.Series {
			key := Key{Metric: fs.Metric, Label: fs.Label}
			if !key.Valid() || r.cols[key] != nil {
				return nil, errors.New("the history file has a series that is not valid")
			}
			if len(fs.Avg) != n || len(fs.Max) != n {
				// A different length means a different range
				// definition under the same name and step.
				return nil, errors.New("the history file has a series of the wrong length")
			}
			c := newColumn(n)
			for i := 0; i < n; i++ {
				slot := r.slot(fr.LastStep - int64(n) + 1 + int64(i))
				c.avg[slot], c.max[slot] = fs.Avg[i], fs.Max[i]
			}
			r.cols[key] = c
			// The newest step may be only part filled. Carry its
			// average forward as one reading, so later readings in
			// the same step are averaged with it and do not replace it.
			if last := c.avg[r.slot(fr.LastStep)]; !isNaN(last) {
				r.cur[key] = &running{sum: float64(last), n: 1}
			}
		}
	}
	return s, nil
}

// maxStep is the year 9999 in seconds, the limit of a time Go can format.
const maxStep = 253402300799

// Path returns the history file's place in a state directory.
func Path(stateDir string) string {
	return filepath.Join(stateDir, FileName)
}
