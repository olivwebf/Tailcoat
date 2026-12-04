package logs

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const (
	// journalPageTimeout bounds one page read.
	journalPageTimeout = 10 * time.Second

	// maxEntryBytes bounds one JSON entry from journalctl. A longer one is
	// skipped.
	maxEntryBytes = 256 << 10

	// maxJournalCursor bounds a journal cursor. Real ones are about 150
	// characters.
	maxJournalCursor = 1024

	// journalConcurrency bounds how many journalctl page reads run at
	// once for one source.
	journalConcurrency = 4
)

// journalctlPaths are the only places the binary is looked for. PATH is not
// consulted.
var journalctlPaths = []string{"/usr/bin/journalctl", "/bin/journalctl"}

// startFunc runs journalctl with args and returns its output and a function
// that waits for it to exit.
type startFunc func(ctx context.Context, args []string) (io.ReadCloser, func() error, error)

// journalSource reads one unit's entries by running journalctl.
//
// The argument list is fixed apart from three values: the unit name, which
// comes from the validated config; a line count, which is an integer this
// code formats; and a cursor, which is checked to be printable ASCII and is
// always passed in the "--option=value" form, so it cannot be read as an
// option of its own. No shell is involved.
type journalSource struct {
	info  Info
	unit  string
	start startFunc
	sem   chan struct{}
}

func newJournalSource(info Info, unit string) *journalSource {
	return &journalSource{info: info, unit: unit, start: startJournalctl, sem: make(chan struct{}, journalConcurrency)}
}

func (j *journalSource) Info() Info { return j.info }

func startJournalctl(ctx context.Context, args []string) (io.ReadCloser, func() error, error) {
	path := ""
	for _, p := range journalctlPaths {
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
			path = p
			break
		}
	}
	if path == "" {
		return nil, nil, errors.New("journalctl not found")
	}
	cmd := exec.CommandContext(ctx, path, args...)
	// A fixed environment, with nothing inherited from the agent.
	cmd.Env = []string{"LC_ALL=C", "TZ=UTC"}
	cmd.WaitDelay = time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	return out, cmd.Wait, nil
}

// baseArgs are the arguments every journalctl run here begins with.
//
// Only the message and its level are asked for; journalctl adds the cursor
// and the times itself. A program can attach any number of fields of its own
// to an entry, and with all of them printed it could make one too long to
// read here, which would be skipped: a way to keep an entry, and everything
// before it, off the page. journalctl prints a field over 4096 bytes as
// null, so with two fields an entry stays far below maxEntryBytes.
func (j *journalSource) baseArgs() []string {
	return []string{"--unit=" + j.unit, "--output=json", "--output-fields=MESSAGE,PRIORITY", "--no-pager", "--quiet"}
}

// A journal cursor is passed to the client as "j_" followed by the unpadded
// base64url of journald's own cursor string.
func journalCursor(raw string) string {
	return "j_" + base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func parseJournalCursor(s string) (string, error) {
	rest, ok := strings.CutPrefix(s, "j_")
	if !ok || len(rest) > base64.RawURLEncoding.EncodedLen(maxJournalCursor) {
		return "", ErrBadCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(raw) == 0 || len(raw) > maxJournalCursor {
		return "", ErrBadCursor
	}
	for _, b := range raw {
		// Printable ASCII only, and no space.
		if b < 0x21 || b > 0x7e {
			return "", ErrBadCursor
		}
	}
	return string(raw), nil
}

func (j *journalSource) Page(ctx context.Context, limit int, before string) (Page, error) {
	limit = clampLimit(limit)
	args := j.baseArgs()
	rawBefore := ""
	if before != "" {
		var err error
		rawBefore, err = parseJournalCursor(before)
		if err != nil {
			return Page{}, err
		}
		// Start at the named entry and walk backwards. The entry itself
		// comes first and is dropped below, hence one extra line.
		args = append(args, "--reverse", "--cursor="+rawBefore, "--lines="+strconv.Itoa(limit+1))
	} else {
		args = append(args, "--lines="+strconv.Itoa(limit))
	}

	select {
	case j.sem <- struct{}{}:
		defer func() { <-j.sem }()
	case <-ctx.Done():
		return Page{}, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(ctx, journalPageTimeout)
	defer cancel()

	out, wait, err := j.start(ctx, args)
	if err != nil {
		return Page{}, ErrUnavailable
	}
	var lines []Line
	var raws []string
	readErr := readEntries(out, func(line Line, raw string) error {
		lines = append(lines, line)
		raws = append(raws, raw)
		return nil
	})
	out.Close()
	if waitErr := wait(); waitErr != nil || readErr != nil {
		return Page{}, ErrUnavailable
	}

	if before != "" {
		if len(raws) > 0 && raws[0] == rawBefore {
			lines = lines[1:]
		}
		if len(lines) > limit {
			lines = lines[:limit]
		}
		// journalctl printed newest first.
		for a, b := 0, len(lines)-1; a < b; a, b = a+1, b-1 {
			lines[a], lines[b] = lines[b], lines[a]
		}
	}

	page := Page{Lines: lines}
	if page.Lines == nil {
		page.Lines = []Line{}
	}
	// A full page suggests there is more before it. A short one is the
	// start of what the journal holds for this unit.
	if len(lines) == limit {
		page.NextBefore = lines[0].Cursor
	}
	if before == "" && len(lines) > 0 {
		page.Tail = lines[len(lines)-1].Cursor
	}
	return page, nil
}

func (j *journalSource) Follow(ctx context.Context, after string, emit func(Event) error) error {
	args := append(j.baseArgs(), "--follow")
	if after != "" {
		raw, err := parseJournalCursor(after)
		if err != nil {
			return err
		}
		// Everything after the named entry, then new entries as they
		// arrive. Without "all", follow mode shows only the last few.
		args = append(args, "--after-cursor="+raw, "--lines=all")
	} else {
		args = append(args, "--lines=0")
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	out, wait, err := j.start(runCtx, args)
	if err != nil {
		return ErrUnavailable
	}
	readErr := readEntries(out, func(line Line, _ string) error {
		return emit(Event{Kind: EventLine, Line: line, Resume: line.Cursor})
	})
	cancel()
	out.Close()
	wait()

	switch {
	case ctx.Err() != nil:
		// The caller stopped following.
		return ctx.Err()
	case readErr != nil:
		// emit failed: the client went away.
		return readErr
	default:
		// journalctl ended by itself, which follow mode should not do.
		return ErrUnavailable
	}
}

// readEntries parses journalctl's JSON output, one entry per line, and calls
// fn for each. raw is journald's own cursor for the entry. An entry that is
// too long or cannot be parsed is skipped.
func readEntries(r io.Reader, fn func(line Line, raw string) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		data, tooLong, err := readLine(br, maxEntryBytes)
		if len(data) > 0 && !tooLong {
			if line, raw, ok := parseEntry(data); ok {
				if err := fn(line, raw); err != nil {
					return err
				}
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// readLine reads one line of any length, keeping at most max bytes of it.
func readLine(br *bufio.Reader, max int) (data []byte, tooLong bool, err error) {
	for {
		part, isPrefix, err := br.ReadLine()
		if len(data)+len(part) > max {
			tooLong = true
		} else {
			data = append(data, part...)
		}
		if err != nil {
			return data, tooLong, err
		}
		if !isPrefix {
			return data, tooLong, nil
		}
	}
}

// parseEntry turns one JSON journal entry into a Line.
func parseEntry(data []byte) (Line, string, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return Line{}, "", false
	}
	var raw string
	if err := json.Unmarshal(fields["__CURSOR"], &raw); err != nil || raw == "" || len(raw) > maxJournalCursor {
		return Line{}, "", false
	}

	text, truncated := cleanText(journalMessage(fields["MESSAGE"]))
	if string(bytes.TrimSpace(fields["MESSAGE"])) == "null" {
		// journalctl prints null for a message too large for it to
		// print. The entry is real and its text is missing: that is
		// a line cut short, cut all the way, and it is marked as one.
		// Otherwise whoever can write a long line to a unit's log
		// could make an entry show as an empty line with nothing to
		// say that anything was left out.
		truncated = true
	}
	line := Line{Cursor: journalCursor(raw), Text: text, Truncated: truncated}

	var stamp string
	if json.Unmarshal(fields["__REALTIME_TIMESTAMP"], &stamp) == nil {
		if micros, err := strconv.ParseInt(stamp, 10, 64); err == nil && micros > 0 {
			t := time.UnixMicro(micros).UTC()
			line.Time = &t
		}
	}
	var prio string
	if json.Unmarshal(fields["PRIORITY"], &prio) == nil {
		if p, err := strconv.Atoi(prio); err == nil && p >= 0 && p <= 7 {
			line.Priority = &p
		}
	}
	return line, raw, true
}

// journalMessage decodes the MESSAGE field. journalctl writes it as a JSON
// string when it is valid UTF-8, as an array of byte values when it is not,
// and as null when it is too large to print.
func journalMessage(field json.RawMessage) []byte {
	var s string
	if json.Unmarshal(field, &s) == nil {
		return []byte(s)
	}
	var nums []int
	if json.Unmarshal(field, &nums) == nil {
		out := make([]byte, 0, len(nums))
		for _, n := range nums {
			if n < 0 || n > 255 {
				return nil
			}
			out = append(out, byte(n))
		}
		return out
	}
	return nil
}
