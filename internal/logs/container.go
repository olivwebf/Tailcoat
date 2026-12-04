package logs

import (
	"context"
	"regexp"
	"strconv"
	"time"
)

// KindContainer is a Docker container's log.
const KindContainer = "container"

// containerPoll is how often a followed container log is checked for new
// lines. A variable so that tests can shorten it.
var containerPoll = 2 * time.Second

// maxFollowFailures is how many polls in a row may fail before a followed
// container log gives up and tells its client: about half a minute.
const maxFollowFailures = 15

// ContainerReader reads container logs on the agent's behalf. The agent
// cannot reach Docker; the helper can, and answers only for the containers
// the config lists as log sources.
type ContainerReader interface {
	ContainerLogs(ctx context.Context, q ContainerQuery) (ContainerResult, error)
}

// ContainerQuery asks for part of a container's log. LogID is the source's
// ID in the config: the reader is never given a container's name.
type ContainerQuery struct {
	LogID string
	Limit int
	// BeforeNS and Depth come from a cursor. AfterNS is set instead when
	// following.
	BeforeNS int64
	Depth    int
	AfterNS  int64
}

// ContainerLine is one line as the reader returns it.
type ContainerLine struct {
	TimeNS    int64
	Depth     int
	Text      string
	Truncated bool
}

// ContainerResult is part of a container's log, oldest line first.
type ContainerResult struct {
	Lines []ContainerLine
	More  bool
	NowNS int64
}

type containerSource struct {
	info   Info
	reader ContainerReader
}

func newContainerSource(info Info, reader ContainerReader) *containerSource {
	return &containerSource{info: info, reader: reader}
}

func (c *containerSource) Info() Info { return c.info }

// A container cursor is the time Docker recorded for a line, in nanoseconds,
// and how far from the end of the log the line was when it was read. Docker
// can only count lines back from the end, so the second number tells the
// next read how far to reach. It is a hint: if the log has grown, the read
// reaches further by itself.
var containerCursorPattern = regexp.MustCompile(`^c_([0-9]{1,19})_([0-9]{1,7})$`)

func containerCursor(ns int64, depth int) string {
	return "c_" + strconv.FormatInt(ns, 10) + "_" + strconv.Itoa(depth)
}

func parseContainerCursor(s string) (ns int64, depth int, err error) {
	m := containerCursorPattern.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, ErrBadCursor
	}
	ns, err = strconv.ParseInt(m[1], 10, 64)
	if err != nil || ns <= 0 {
		return 0, 0, ErrBadCursor
	}
	depth, _ = strconv.Atoi(m[2])
	return ns, depth, nil
}

func (c *containerSource) line(l ContainerLine) Line {
	text, truncated := cleanText([]byte(l.Text))
	when := time.Unix(0, l.TimeNS).UTC()
	return Line{Cursor: containerCursor(l.TimeNS, l.Depth), Time: &when, Text: text, Truncated: truncated || l.Truncated}
}

func (c *containerSource) Page(ctx context.Context, limit int, before string) (Page, error) {
	q := ContainerQuery{LogID: c.info.ID, Limit: clampLimit(limit)}
	if before != "" {
		ns, depth, err := parseContainerCursor(before)
		if err != nil {
			return Page{}, err
		}
		q.BeforeNS, q.Depth = ns, depth
	}
	if c.reader == nil {
		return Page{}, ErrUnavailable
	}
	res, err := c.reader.ContainerLogs(ctx, q)
	if err != nil {
		return Page{}, ErrUnavailable
	}
	page := Page{Lines: make([]Line, 0, len(res.Lines))}
	for _, l := range res.Lines {
		page.Lines = append(page.Lines, c.line(l))
	}
	if res.More && len(res.Lines) > 0 {
		page.NextBefore = page.Lines[0].Cursor
	}
	if before == "" {
		page.Tail = c.tail(res)
	}
	return page, nil
}

// tail is the cursor to follow from after reading the end of the log: the
// last line, or, for a log with no lines, the moment it was read.
func (c *containerSource) tail(res ContainerResult) string {
	if n := len(res.Lines); n > 0 {
		return containerCursor(res.Lines[n-1].TimeNS, 0)
	}
	return containerCursor(res.NowNS, 0)
}

// Follow asks for new lines every containerPoll. Docker could stream them,
// but that would mean the helper holding a connection open for as long as a
// browser is watching. Asking keeps every exchange with the helper short and
// bounded.
func (c *containerSource) Follow(ctx context.Context, after string, emit func(Event) error) error {
	if c.reader == nil {
		return ErrUnavailable
	}
	var cursor int64
	if after == "" {
		res, err := c.reader.ContainerLogs(ctx, ContainerQuery{LogID: c.info.ID, Limit: 1})
		if err != nil {
			return ErrUnavailable
		}
		cursor, _, _ = parseContainerCursor(c.tail(res))
	} else {
		ns, _, err := parseContainerCursor(after)
		if err != nil {
			return err
		}
		cursor = ns
		// Confirm the log can be read before settling in to follow it.
		if _, err := c.reader.ContainerLogs(ctx, ContainerQuery{LogID: c.info.ID, Limit: 1}); err != nil {
			return ErrUnavailable
		}
	}

	tick := time.NewTicker(containerPoll)
	defer tick.Stop()
	failures := 0
	for {
		// Take everything there is before waiting again.
		for {
			res, err := c.reader.ContainerLogs(ctx, ContainerQuery{LogID: c.info.ID, Limit: MaxLimit, AfterNS: cursor})
			if err != nil {
				// The container may be restarting, or Docker may be.
				// Keep the stream; the next poll may succeed. But
				// not for ever: a stream that sends heartbeats and
				// never a line looks like a quiet log, and the
				// owner would not know that lines were being
				// missed. After a while, say so and end it.
				if failures++; failures >= maxFollowFailures {
					return ErrUnavailable
				}
				break
			}
			failures = 0
			for _, l := range res.Lines {
				if l.TimeNS <= cursor {
					continue
				}
				cursor = l.TimeNS
				if err := emit(Event{Kind: EventLine, Line: c.line(l), Resume: containerCursor(l.TimeNS, 0)}); err != nil {
					return err
				}
			}
			if len(res.Lines) < MaxLimit {
				break
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}
