package helper

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"
)

const (
	// MaxLogLines bounds the lines in one reply, and MaxLogLineBytes the
	// length of one line. A longer line is cut and marked.
	MaxLogLines     = 1000
	MaxLogLineBytes = 8 << 10

	// maxLogReplyBytes bounds the lines in one reply, measured as they
	// will be sent, so that the reply fits in a helper response with
	// room to spare. See encodedLineLen.
	maxLogReplyBytes = 700 << 10

	// MaxLogDepth is how far back from the end of a container's log a
	// client can page, in lines. Docker can only count back from the end,
	// so reading a page that far back means reading everything after it.
	MaxLogDepth = 20000

	// maxLogStreamBytes bounds how much is read from Docker for one
	// request, whatever the lines hold.
	maxLogStreamBytes = 64 << 20
)

// LogQuery asks for part of a container's log. If AfterNS is set it asks for
// the lines after that time; otherwise for the Limit lines before BeforeNS,
// or the last Limit lines if BeforeNS is zero.
type LogQuery struct {
	Limit    int
	BeforeNS int64
	// Depth is a hint: how far from the end of the log the line at
	// BeforeNS was when the client last saw it. It only saves work.
	Depth   int
	AfterNS int64
}

// LogLine is one line of a container's log.
type LogLine struct {
	// TimeNS is when Docker received the line, in nanoseconds since 1970.
	TimeNS int64 `json:"time_ns"`
	// Depth is how many lines from the end of the log this one was, the
	// last line being 1. Zero means not known.
	Depth     int    `json:"depth,omitempty"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated,omitempty"`
}

// LogResult is part of a container's log, oldest line first.
type LogResult struct {
	Lines []LogLine
	// More is true if there may be lines earlier than the first one here
	// that a further request could reach.
	More bool
	// NowNS is the time just before Docker was asked. With no lines to
	// go by, a client follows the log from here.
	NowNS int64
}

type dockerLogInspect struct {
	ID     string `json:"Id"`
	Config struct {
		// Tty decides the framing of the log stream. It is the only
		// thing read from a container's configuration.
		Tty bool `json:"Tty"`
	} `json:"Config"`
}

// resolveName finds the full ID of the container with exactly this name.
func (d *DockerClient) resolveName(ctx context.Context, name string) (string, error) {
	if !containerNamePattern.MatchString(name) {
		return "", errors.New("container name is not acceptable")
	}
	filter := `{"name":["^/` + regexp.QuoteMeta(name) + `$"]}`
	var entries []dockerListEntry
	if err := d.get(ctx, "/containers/json?all=1&filters="+url.QueryEscape(filter), 1<<20, &entries); err != nil {
		return "", err
	}
	for _, e := range entries {
		for _, n := range e.Names {
			if n == "/"+name && containerIDPattern.MatchString(e.ID) {
				return e.ID, nil
			}
		}
	}
	return "", errors.New("no container has that name")
}

// Logs reads part of the log of the container named name.
func (d *DockerClient) Logs(ctx context.Context, name string, q LogQuery) (LogResult, error) {
	limit := q.Limit
	if limit < 1 {
		limit = 1
	}
	if limit > MaxLogLines {
		limit = MaxLogLines
	}
	id, err := d.resolveName(ctx, name)
	if err != nil {
		return LogResult{}, err
	}
	var in dockerLogInspect
	if err := d.get(ctx, "/containers/"+id+"/json", 2<<20, &in); err != nil {
		return LogResult{}, err
	}
	res := LogResult{NowNS: time.Now().UnixNano()}

	if q.AfterNS > 0 {
		// Docker's "since" includes the instant itself, so the line the
		// client already has comes back and is dropped here.
		path := "/containers/" + id + "/logs?stdout=1&stderr=1&timestamps=1&since=" + dockerTime(q.AfterNS)
		taken := 0
		err := d.streamLog(ctx, path, in.Config.Tty, func(l LogLine) bool {
			if l.TimeNS <= q.AfterNS {
				return true
			}
			res.Lines = append(res.Lines, l)
			taken += encodedLineLen(l.Text)
			// Stop at a full reply. The client asks again from the
			// last line it was given.
			return len(res.Lines) < limit && taken < maxLogReplyBytes
		})
		return res, err
	}

	// Docker counts "the last N lines" before it applies any time bound,
	// so the lines before a given time cannot be asked for directly. The
	// window is widened until it holds a full page of them, or reaches
	// the start of the log, or the depth limit.
	window := limit
	if q.BeforeNS > 0 {
		depth := q.Depth
		if depth < 0 || depth > MaxLogDepth {
			depth = 0
		}
		window = depth + limit + 64
	}
	for {
		if window > MaxLogDepth {
			window = MaxLogDepth
		}
		page, total, err := d.tailBefore(ctx, id, in.Config.Tty, window, limit, q.BeforeNS)
		if err != nil {
			return LogResult{}, err
		}
		reachedStart := total < window
		if len(page) >= limit || reachedStart || window >= MaxLogDepth {
			// Fit the reply's size, dropping the oldest lines first:
			// the page must end where the client asked.
			size := 0
			for i := len(page) - 1; i >= 0; i-- {
				size += encodedLineLen(page[i].Text)
				if size > maxLogReplyBytes {
					page = page[i+1:]
					break
				}
			}
			res.Lines = page
			if len(page) > 0 {
				first := page[0].Depth
				res.More = first < total || (!reachedStart && first < MaxLogDepth)
				if first >= MaxLogDepth {
					res.More = false
				}
			}
			return res, nil
		}
		window *= 2
	}
}

// tailBefore reads the last window lines of the log and returns the last
// limit of them that are older than beforeNS (all of them count if it is
// zero), each with its depth, and how many lines the window held.
func (d *DockerClient) tailBefore(ctx context.Context, id string, tty bool, window, limit int, beforeNS int64) ([]LogLine, int, error) {
	path := "/containers/" + id + "/logs?stdout=1&stderr=1&timestamps=1&tail=" + strconv.Itoa(window)
	// A ring of the newest limit lines that qualify, so that a deep
	// window costs time but not memory.
	ring := make([]LogLine, 0, limit)
	positions := make([]int, 0, limit)
	next, total := 0, 0
	err := d.streamLog(ctx, path, tty, func(l LogLine) bool {
		total++
		if beforeNS > 0 && l.TimeNS >= beforeNS {
			return true
		}
		if len(ring) < limit {
			ring = append(ring, l)
			positions = append(positions, total)
		} else {
			ring[next], positions[next] = l, total
			next = (next + 1) % limit
		}
		return true
	})
	if err != nil {
		return nil, 0, err
	}
	out := make([]LogLine, 0, len(ring))
	for i := 0; i < len(ring); i++ {
		j := (next + i) % len(ring)
		l := ring[j]
		l.Depth = total - positions[j] + 1
		out = append(out, l)
	}
	return out, total, nil
}

// dockerTime writes a time the way Docker's API reads it: seconds, a dot,
// and nine digits of nanoseconds.
func dockerTime(ns int64) string {
	return fmt.Sprintf("%d.%09d", ns/1e9, ns%1e9)
}

// streamLog fetches a log and calls each for every line, in order, until
// each returns false or the log ends.
func (d *DockerClient) streamLog(ctx context.Context, path string, tty bool, each func(LogLine) bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+dockerAPI+path, nil)
	if err != nil {
		return err
	}
	resp, err := d.http.Do(req)
	if err != nil {
		return errors.New("cannot reach the Docker daemon")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		// Docker answers this way for a logging driver it cannot read
		// back from, among other things.
		return fmt.Errorf("the Docker daemon answered with status %d", resp.StatusCode)
	}
	var stream io.Reader = io.LimitReader(resp.Body, maxLogStreamBytes)
	if !tty {
		stream = &demuxReader{r: bufio.NewReaderSize(stream, 32<<10)}
	}
	return readLogLines(stream, each)
}

// demuxReader removes the framing Docker puts around the output of a
// container without a terminal: each chunk is preceded by eight bytes, the
// first saying whether it is standard output or standard error and the last
// four its length. The two are merged; they arrive in time order.
type demuxReader struct {
	r    *bufio.Reader
	left uint32
}

func (m *demuxReader) Read(p []byte) (int, error) {
	for m.left == 0 {
		var header [8]byte
		if _, err := io.ReadFull(m.r, header[:]); err != nil {
			if err == io.ErrUnexpectedEOF {
				err = io.EOF
			}
			return 0, err
		}
		m.left = binary.BigEndian.Uint32(header[4:])
	}
	if uint32(len(p)) > m.left {
		p = p[:m.left]
	}
	n, err := m.r.Read(p)
	m.left -= uint32(n)
	return n, err
}

// readLogLines splits a log into lines and parses the time Docker puts at
// the start of each. A line without one is skipped: it is the tail of a
// line too long for Docker to keep whole, or not a log line at all.
func readLogLines(r io.Reader, each func(LogLine) bool) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, tooLong, err := readBoundedLine(br, MaxLogLineBytes+64)
		if len(line) > 0 {
			if l, ok := parseLogLine(line, tooLong); ok && !each(l) {
				return nil
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return errors.New("the log could not be read")
		}
	}
}

// readBoundedLine reads one line, keeping at most max bytes of it and
// discarding the rest.
func readBoundedLine(br *bufio.Reader, max int) (line []byte, tooLong bool, err error) {
	for {
		chunk, err := br.ReadSlice('\n')
		if room := max - len(line); room > 0 {
			if len(chunk) > room {
				chunk, tooLong = chunk[:room], true
			}
			line = append(line, chunk...)
		} else if len(chunk) > 0 {
			tooLong = true
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return line, tooLong, err
	}
}

func parseLogLine(line []byte, tooLong bool) (LogLine, bool) {
	// Strip the line ending, including the carriage return a terminal
	// adds.
	for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
		line = line[:len(line)-1]
	}
	space := -1
	for i, b := range line {
		if b == ' ' {
			space = i
			break
		}
		if i > 40 {
			break
		}
	}
	stamp, text := line, []byte(nil)
	if space >= 0 {
		stamp, text = line[:space], line[space+1:]
	}
	t, err := time.Parse(time.RFC3339Nano, string(stamp))
	if err != nil || t.Year() < 1971 {
		return LogLine{}, false
	}
	l := LogLine{TimeNS: t.UnixNano(), Truncated: tooLong}
	if len(text) > MaxLogLineBytes {
		text, l.Truncated = text[:MaxLogLineBytes], true
	}
	l.Text = string(text)
	return l, true
}

// encodedLineLen is an upper bound on what one line adds to a reply once it
// is written as JSON.
//
// The size that matters is the encoded one. A byte of log text can become
// six in the reply: a control character, a byte that is not UTF-8, or one of
// the characters JSON written by Go escapes for the sake of HTML. Whoever
// writes a container's log lines chooses those bytes, so a budget counted in
// raw bytes could be overrun six times over, past what the agent will read,
// and the log would become unreadable for as long as those lines were in
// range.
func encodedLineLen(text string) int {
	// The line's other fields, their names and the punctuation.
	n := 96
	for i := 0; i < len(text); {
		c := text[i]
		if c < utf8.RuneSelf {
			switch {
			case c < 0x20 || c == '<' || c == '>' || c == '&':
				n += 6
			case c == '"' || c == '\\':
				n += 2
			default:
				n++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		if (r == utf8.RuneError && size == 1) || r == '\u2028' || r == '\u2029' {
			n += 6
		} else {
			n += size
		}
		i += size
	}
	return n
}
