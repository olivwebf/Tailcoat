package logs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	// readChunk is how much of a file is read at a time.
	readChunk = 64 << 10

	// maxPageScan bounds how far back one page request reads.
	maxPageScan = 4 << 20

	// maxLineScan bounds how far back the start of a single very long
	// line is searched for.
	maxLineScan = 64 << 20

	// followPoll is how often a followed file is checked for new data.
	followPoll = 500 * time.Millisecond

	// followRead bounds how much is read from a followed file per check.
	followRead = 256 << 10

	// followLag is how far behind a follower may fall before it skips to
	// the end of the file.
	followLag = 4 << 20
)

// fileID identifies a file independently of its name, so that a cursor can
// tell when the name now refers to a different file.
type fileID struct {
	dev uint64
	ino uint64
}

type fileSource struct {
	info Info
	path string
	poll time.Duration
}

func newFileSource(info Info, path string) *fileSource {
	return &fileSource{info: info, path: path, poll: followPoll}
}

func (f *fileSource) Info() Info { return f.info }

// open opens the configured path for reading.
//
// The last component of the path must be a regular file, not a symbolic
// link: a log directory is often writable by the service that logs there,
// and that service must not be able to point the agent at another file.
func (f *fileSource) open() (*os.File, fileID, int64, error) {
	// O_NONBLOCK keeps a FIFO placed at the path from blocking the open.
	fd, err := syscall.Open(f.path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fileID{}, 0, ErrUnavailable
	}
	file := os.NewFile(uintptr(fd), f.path)
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, fileID{}, 0, ErrUnavailable
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		file.Close()
		return nil, fileID{}, 0, ErrUnavailable
	}
	return file, fileID{dev: uint64(st.Dev), ino: st.Ino}, info.Size(), nil
}

// A file cursor is "f_<device>_<inode>_<offset>", all hexadecimal. The
// offset is where a line starts.
var fileCursorPattern = regexp.MustCompile(`^f_([0-9a-f]{1,16})_([0-9a-f]{1,16})_([0-9a-f]{1,16})$`)

func fileCursor(id fileID, offset int64) string {
	return fmt.Sprintf("f_%x_%x_%x", id.dev, id.ino, offset)
}

func parseFileCursor(s string) (fileID, int64, error) {
	m := fileCursorPattern.FindStringSubmatch(s)
	if m == nil {
		return fileID{}, 0, ErrBadCursor
	}
	dev, err1 := strconv.ParseUint(m[1], 16, 64)
	ino, err2 := strconv.ParseUint(m[2], 16, 64)
	off, err3 := strconv.ParseInt(m[3], 16, 64)
	if err1 != nil || err2 != nil || err3 != nil || off < 0 {
		return fileID{}, 0, ErrBadCursor
	}
	return fileID{dev: dev, ino: ino}, off, nil
}

// resolve turns a cursor into an offset in the open file. It reports
// ErrStale if the cursor names another file or a position past the end, and
// ErrBadCursor if the position is not the start of a line.
func resolve(file *os.File, id fileID, size int64, cursor string) (int64, error) {
	cid, off, err := parseFileCursor(cursor)
	if err != nil {
		return 0, err
	}
	if cid != id || off > size {
		return 0, ErrStale
	}
	if off > 0 {
		var b [1]byte
		if _, err := file.ReadAt(b[:], off-1); err != nil {
			return 0, ErrStale
		}
		if b[0] != '\n' {
			return 0, ErrBadCursor
		}
	}
	return off, nil
}

func (f *fileSource) Page(ctx context.Context, limit int, before string) (Page, error) {
	limit = clampLimit(limit)
	file, id, size, err := f.open()
	if err != nil {
		return Page{}, err
	}
	defer file.Close()

	// end is the offset just past the last line to return.
	var end int64
	page := Page{Lines: []Line{}}
	if before != "" {
		end, err = resolve(file, id, size, before)
		if err != nil {
			return Page{}, err
		}
	} else {
		end, err = lastLineEnd(file, size)
		if err != nil {
			return Page{}, ErrUnavailable
		}
		page.Tail = fileCursor(id, end)
	}
	if end == 0 {
		return page, nil
	}

	// Read backwards from end until the buffer holds limit complete lines,
	// reaches the start of the file, or hits the scan bound.
	var data []byte
	start := end
	for start > 0 && int64(len(data)) < maxPageScan {
		if err := ctx.Err(); err != nil {
			return Page{}, err
		}
		n := int64(readChunk)
		if n > start {
			n = start
		}
		chunk := make([]byte, n)
		if _, err := file.ReadAt(chunk, start-n); err != nil {
			return Page{}, ErrUnavailable
		}
		start -= n
		data = append(chunk, data...)
		// data ends with the newline that closes the last line. Every
		// other newline closes a line that lies fully inside data.
		if bytes.Count(data[:len(data)-1], []byte{'\n'}) >= limit {
			break
		}
	}

	// Split into lines, remembering where each starts in the file.
	type span struct {
		start int64
		raw   []byte
	}
	var spans []span
	lineStart := start
	body := data[:len(data)-1] // drop the final newline
	for {
		i := bytes.IndexByte(body, '\n')
		if i < 0 {
			spans = append(spans, span{lineStart, body})
			break
		}
		spans = append(spans, span{lineStart, body[:i]})
		lineStart += int64(i) + 1
		body = body[i+1:]
	}

	// If the read did not reach the start of the file, the first piece is
	// the tail of a line whose beginning was not read.
	if start > 0 {
		if len(spans) > 1 {
			spans = spans[1:]
		} else {
			// One line longer than the scan bound. Find where it
			// starts, and return its first bytes.
			begin, err := lineStartBefore(file, start)
			if err != nil {
				return Page{}, ErrUnavailable
			}
			head := make([]byte, MaxLineBytes+utf8.UTFMax)
			n, _ := file.ReadAt(head, begin)
			spans = []span{{begin, head[:n]}}
		}
	}
	if len(spans) > limit {
		spans = spans[len(spans)-limit:]
	}

	for _, sp := range spans {
		text, truncated := cleanText(sp.raw)
		page.Lines = append(page.Lines, Line{Cursor: fileCursor(id, sp.start), Text: text, Truncated: truncated})
	}
	if first := spans[0].start; first > 0 {
		page.NextBefore = fileCursor(id, first)
	}
	return page, nil
}

// lastLineEnd returns the offset just past the last newline in the file. A
// final line with no newline yet is still being written and is left out.
func lastLineEnd(file *os.File, size int64) (int64, error) {
	pos := size
	for pos > 0 && size-pos < maxLineScan {
		n := int64(readChunk)
		if n > pos {
			n = pos
		}
		chunk := make([]byte, n)
		if _, err := file.ReadAt(chunk, pos-n); err != nil {
			return 0, err
		}
		if i := bytes.LastIndexByte(chunk, '\n'); i >= 0 {
			return pos - n + int64(i) + 1, nil
		}
		pos -= n
	}
	return 0, nil
}

// lineStartBefore returns the offset where the line containing pos-1
// starts, searching back at most maxLineScan bytes.
func lineStartBefore(file *os.File, pos int64) (int64, error) {
	origin := pos
	for pos > 0 {
		if origin-pos > maxLineScan {
			return 0, errors.New("line too long")
		}
		n := int64(readChunk)
		if n > pos {
			n = pos
		}
		chunk := make([]byte, n)
		if _, err := file.ReadAt(chunk, pos-n); err != nil {
			return 0, err
		}
		if i := bytes.LastIndexByte(chunk, '\n'); i >= 0 {
			return pos - n + int64(i) + 1, nil
		}
		pos -= n
	}
	return 0, nil
}

func (f *fileSource) Follow(ctx context.Context, after string, emit func(Event) error) error {
	file, id, size, err := f.open()
	if err != nil {
		return err
	}
	defer func() { file.Close() }()

	var pos int64
	if after != "" {
		pos, err = resolve(file, id, size, after)
		switch {
		case errors.Is(err, ErrStale):
			// The log was rotated since the client's page. Tell it,
			// and start the new file from the top.
			if err := emit(Event{Kind: EventReset, Resume: fileCursor(id, 0)}); err != nil {
				return err
			}
			pos = 0
		case err != nil:
			return err
		}
	} else {
		pos, err = lastLineEnd(file, size)
		if err != nil {
			return ErrUnavailable
		}
	}

	buf := make([]byte, followRead)
	// skipping is set while passing over the rest of a line that was
	// longer than the read buffer.
	skipping := false

	// drain sends every complete line now in the open file.
	drain := func() error {
		for {
			info, err := file.Stat()
			if err != nil {
				return ErrUnavailable
			}
			size := info.Size()
			if size < pos {
				// Truncated in place, as logrotate's copytruncate does.
				pos, skipping = 0, false
				if err := emit(Event{Kind: EventReset, Resume: fileCursor(id, 0)}); err != nil {
					return err
				}
				continue
			}
			if size-pos > followLag {
				end, err := lastLineEnd(file, size)
				if err != nil {
					return ErrUnavailable
				}
				pos, skipping = end, false
				if err := emit(Event{Kind: EventGap, Resume: fileCursor(id, pos)}); err != nil {
					return err
				}
				continue
			}
			if size == pos {
				return nil
			}

			n, err := file.ReadAt(buf, pos)
			if n == 0 {
				if err != nil && err != io.EOF {
					return ErrUnavailable
				}
				return nil
			}
			data := buf[:n]
			progressed := false
			for {
				i := bytes.IndexByte(data, '\n')
				if i < 0 {
					break
				}
				lineStart := pos
				raw := data[:i]
				pos += int64(i) + 1
				data = data[i+1:]
				progressed = true
				if skipping {
					// The tail of a line already sent as truncated.
					skipping = false
					continue
				}
				text, truncated := cleanText(raw)
				ev := Event{
					Kind:   EventLine,
					Line:   Line{Cursor: fileCursor(id, lineStart), Text: text, Truncated: truncated},
					Resume: fileCursor(id, pos),
				}
				if err := emit(ev); err != nil {
					return err
				}
			}
			if progressed {
				continue
			}
			if n < len(buf) {
				// A partial line: wait for the rest of it.
				return nil
			}
			// A full buffer with no newline: a line longer than the
			// buffer. Send its beginning once, then pass over the
			// remainder as it arrives.
			if !skipping {
				text, _ := cleanText(data)
				ev := Event{Kind: EventLine, Line: Line{Cursor: fileCursor(id, pos), Text: text, Truncated: true}}
				if err := emit(ev); err != nil {
					return err
				}
				skipping = true
			}
			pos += int64(n)
		}
	}

	ticker := time.NewTicker(f.poll)
	defer ticker.Stop()
	for {
		if err := drain(); err != nil {
			return err
		}

		// Has the name been given to a new file? logrotate renames the old
		// file and creates a fresh one.
		if next, nextID, _, err := f.open(); err == nil {
			if nextID != id {
				// Send whatever reached the old file since the last
				// check, then move to the new one.
				if err := drain(); err != nil {
					next.Close()
					return err
				}
				file.Close()
				file, id, pos, skipping = next, nextID, 0, false
				if err := emit(Event{Kind: EventReset, Resume: fileCursor(id, 0)}); err != nil {
					return err
				}
				continue
			}
			next.Close()
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// toValidUTF8 replaces each run of invalid bytes with the Unicode
// replacement character.
func toValidUTF8(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	return strings.ToValidUTF8(string(b), "�")
}
