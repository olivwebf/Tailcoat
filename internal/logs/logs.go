// Package logs reads the log sources named in the config: plain files,
// systemd journal units and Docker containers.
//
// A client names a source by its config ID and never supplies a path, a unit
// or a search expression. The only client-supplied values that reach a
// source are a line count and a cursor, and a cursor is checked against a
// strict format before use.
package logs

import (
	"context"
	"errors"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
)

const (
	// DefaultLimit and MaxLimit bound the lines in one page.
	DefaultLimit = 200
	MaxLimit     = 1000

	// MaxLineBytes is the longest line returned. A longer one is cut and
	// marked truncated.
	MaxLineBytes = 8 << 10
)

// Errors a source returns. The API maps each to a status code.
var (
	// ErrBadCursor means the cursor is malformed or belongs to another
	// kind of source.
	ErrBadCursor = errors.New("cursor is not valid for this log")
	// ErrStale means the cursor was valid once but the log has since been
	// rotated or truncated. The client should start again from the end.
	ErrStale = errors.New("the log has been rotated since this cursor was issued")
	// ErrUnavailable means the source is configured but cannot be read
	// right now, for example because the file does not exist.
	ErrUnavailable = errors.New("the log cannot be read right now")
)

// Kinds of source.
const (
	KindFile    = "file"
	KindJournal = "journal"
)

// Info describes a source to the client.
type Info struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
}

// Line is one log line.
type Line struct {
	// Cursor identifies this line. Pass it as "before" to read the lines
	// that precede it.
	Cursor string `json:"cursor"`
	// Time is when the line was logged. Journal and container sources
	// have it.
	Time *time.Time `json:"time,omitempty"`
	Text string     `json:"text"`
	// Truncated reports that Text was cut at MaxLineBytes.
	Truncated bool `json:"truncated,omitempty"`
	// Priority is the syslog level, 0 (emergency) to 7 (debug). Only
	// journal sources have it.
	Priority *int `json:"priority,omitempty"`
}

// Page is a run of consecutive lines, oldest first.
type Page struct {
	Lines []Line `json:"lines"`
	// NextBefore is the cursor to pass as "before" for the preceding
	// page. It is empty when there is nothing earlier.
	NextBefore string `json:"next_before,omitempty"`
	// Tail marks the end of the log as of this read. Pass it as "after"
	// to a stream to receive every later line with no gap and no repeat.
	// It is set only on a page read from the end.
	Tail string `json:"tail,omitempty"`
}

// Event kinds delivered while following a log.
const (
	// EventLine carries a new line.
	EventLine = "line"
	// EventReset means the log was rotated or truncated. Lines that
	// follow come from the start of the new log.
	EventReset = "reset"
	// EventGap means the log grew faster than it could be followed and
	// some lines were skipped.
	EventGap = "gap"
)

// Event is one item in a followed log.
type Event struct {
	Kind string
	Line Line
	// Resume is the cursor to pass as "after" to continue from just
	// past this event.
	Resume string
}

// Source is one readable log.
type Source interface {
	Info() Info
	// Page returns up to limit lines ending just before the line the
	// cursor names, or at the end of the log when before is empty.
	Page(ctx context.Context, limit int, before string) (Page, error)
	// Follow calls emit for each line added after the cursor, or after
	// the current end of the log when after is empty. It returns when ctx
	// is cancelled or emit returns an error.
	Follow(ctx context.Context, after string, emit func(Event) error) error
}

// Set holds the configured sources.
type Set struct {
	byID  map[string]Source
	order []Info
}

// NewSet builds the sources named in the config. The config has already
// been validated. containers reads container logs; it may be nil if the
// config lists none, and a container source without it is unavailable.
func NewSet(cfg []config.Log, containers ContainerReader) *Set {
	s := &Set{byID: map[string]Source{}}
	for _, l := range cfg {
		var src Source
		if l.Container != "" {
			src = newContainerSource(Info{ID: l.ID, Label: l.Label, Kind: KindContainer}, containers)
		} else if l.Path != "" {
			src = newFileSource(Info{ID: l.ID, Label: l.Label, Kind: KindFile}, l.Path)
		} else {
			src = newJournalSource(Info{ID: l.ID, Label: l.Label, Kind: KindJournal}, l.JournalUnit)
		}
		s.byID[l.ID] = src
		s.order = append(s.order, src.Info())
	}
	return s
}

// List returns the sources in config order.
func (s *Set) List() []Info {
	return append([]Info{}, s.order...)
}

// Get returns the source with this ID.
func (s *Set) Get(id string) (Source, bool) {
	src, ok := s.byID[id]
	return src, ok
}

// Len returns the number of sources.
func (s *Set) Len() int { return len(s.order) }

// clampLimit applies the default and the maximum to a requested line count.
func clampLimit(limit int) int {
	if limit <= 0 {
		return DefaultLimit
	}
	if limit > MaxLimit {
		return MaxLimit
	}
	return limit
}

// cleanText prepares raw log bytes for a client: at most MaxLineBytes, cut
// on a character boundary, with a trailing carriage return removed and any
// invalid UTF-8 replaced. Control characters are left in. They are escaped
// by JSON encoding in transit, and a client must not interpret them.
func cleanText(raw []byte) (text string, truncated bool) {
	if n := len(raw); n > 0 && raw[n-1] == '\r' {
		raw = raw[:n-1]
	}
	if len(raw) > MaxLineBytes {
		cut := MaxLineBytes
		for cut > 0 && raw[cut]&0xC0 == 0x80 {
			cut--
		}
		raw, truncated = raw[:cut], true
	}
	return toValidUTF8(raw), truncated
}
