package logs

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func newTestFile(t *testing.T, content string) (*fileSource, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "app.log")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	src := newFileSource(Info{ID: "app", Label: "App", Kind: KindFile}, path)
	src.poll = 5 * time.Millisecond
	return src, path
}

func numbered(from, to int) string {
	var b strings.Builder
	for i := from; i <= to; i++ {
		fmt.Fprintf(&b, "line %d\n", i)
	}
	return b.String()
}

func texts(lines []Line) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l.Text
	}
	return out
}

func mustPage(t *testing.T, src Source, limit int, before string) Page {
	t.Helper()
	page, err := src.Page(context.Background(), limit, before)
	if err != nil {
		t.Fatalf("Page(%d, %q): %v", limit, before, err)
	}
	return page
}

func TestFilePageFromEnd(t *testing.T) {
	src, _ := newTestFile(t, numbered(1, 10))
	page := mustPage(t, src, 3, "")
	if got := strings.Join(texts(page.Lines), "|"); got != "line 8|line 9|line 10" {
		t.Errorf("lines = %s", got)
	}
	if page.NextBefore == "" || page.Tail == "" {
		t.Errorf("next_before = %q, tail = %q", page.NextBefore, page.Tail)
	}
	if page.NextBefore != page.Lines[0].Cursor {
		t.Error("next_before should be the first line's cursor")
	}
}

func TestFilePagingBackCoversEveryLineOnce(t *testing.T) {
	const total = 2500
	src, _ := newTestFile(t, numbered(1, total))

	var all []string
	before := ""
	for pages := 0; ; pages++ {
		if pages > total {
			t.Fatal("paging did not terminate")
		}
		page := mustPage(t, src, 300, before)
		all = append(texts(page.Lines), all...)
		if before != "" && page.Tail != "" {
			t.Error("tail must only be set on a page read from the end")
		}
		if page.NextBefore == "" {
			break
		}
		before = page.NextBefore
	}
	if len(all) != total {
		t.Fatalf("got %d lines, want %d", len(all), total)
	}
	for i, text := range all {
		if want := fmt.Sprintf("line %d", i+1); text != want {
			t.Fatalf("position %d: %q, want %q", i, text, want)
		}
	}
}

func TestFilePageEdgeCases(t *testing.T) {
	cases := []struct {
		name    string
		content string
		limit   int
		want    string
		more    bool
	}{
		{"empty file", "", 10, "", false},
		{"one line", "only\n", 10, "only", false},
		{"fewer lines than the limit", "a\nb\n", 10, "a|b", false},
		{"exactly the limit", "a\nb\n", 2, "a|b", false},
		{"blank lines are lines", "a\n\n\nb\n", 10, "a|||b", false},
		{"unfinished last line is left out", "a\nb\npartial", 10, "a|b", false},
		{"only an unfinished line", "partial", 10, "", false},
		{"windows line endings", "a\r\nb\r\n", 10, "a|b", false},
		{"more before", "a\nb\nc\n", 2, "b|c", true},
	}
	for _, c := range cases {
		src, _ := newTestFile(t, c.content)
		page := mustPage(t, src, c.limit, "")
		if got := strings.Join(texts(page.Lines), "|"); got != c.want {
			t.Errorf("%s: lines = %q, want %q", c.name, got, c.want)
		}
		if (page.NextBefore != "") != c.more {
			t.Errorf("%s: next_before = %q, want more=%v", c.name, page.NextBefore, c.more)
		}
		if page.Lines == nil {
			t.Errorf("%s: lines must be an empty list, not null", c.name)
		}
	}
}

func TestFileLimitIsClamped(t *testing.T) {
	src, _ := newTestFile(t, numbered(1, MaxLimit+500))
	if n := len(mustPage(t, src, 0, "").Lines); n != DefaultLimit {
		t.Errorf("limit 0 gave %d lines, want the default %d", n, DefaultLimit)
	}
	if n := len(mustPage(t, src, -5, "").Lines); n != DefaultLimit {
		t.Errorf("negative limit gave %d lines", n)
	}
	if n := len(mustPage(t, src, 1_000_000, "").Lines); n != MaxLimit {
		t.Errorf("huge limit gave %d lines, want the maximum %d", n, MaxLimit)
	}
}

func TestFileLongLinesAndBadBytes(t *testing.T) {
	long := strings.Repeat("é", MaxLineBytes) // twice MaxLineBytes in bytes
	src, _ := newTestFile(t, "before\n"+long+"\nbad \xff\xfe bytes\nescape \x1b[31m\n")
	page := mustPage(t, src, 10, "")
	if len(page.Lines) != 4 {
		t.Fatalf("got %d lines", len(page.Lines))
	}
	l := page.Lines[1]
	if !l.Truncated || len(l.Text) > MaxLineBytes || !strings.HasPrefix(long, l.Text) {
		t.Errorf("long line: truncated=%v, %d bytes", l.Truncated, len(l.Text))
	}
	if page.Lines[0].Truncated {
		t.Error("a short line is marked truncated")
	}
	if got := page.Lines[2].Text; got != "bad � bytes" {
		t.Errorf("invalid bytes: %q", got)
	}
	// Control characters are passed through as data, not interpreted.
	if got := page.Lines[3].Text; got != "escape \x1b[31m" {
		t.Errorf("escape sequence: %q", got)
	}
}

// A single line far longer than a page read scans must still come back, cut
// short, and paging must be able to continue before it.
func TestFileGiantLine(t *testing.T) {
	giant := strings.Repeat("x", maxPageScan+3*readChunk)
	src, _ := newTestFile(t, "first\n"+giant+"\nlast\n")

	page := mustPage(t, src, 1, "")
	if got := texts(page.Lines); len(got) != 1 || got[0] != "last" {
		t.Fatalf("lines = %v", got)
	}
	page = mustPage(t, src, 1, page.NextBefore)
	if len(page.Lines) != 1 || !page.Lines[0].Truncated || len(page.Lines[0].Text) != MaxLineBytes {
		t.Fatalf("giant line: %d lines, truncated=%v", len(page.Lines), len(page.Lines) > 0 && page.Lines[0].Truncated)
	}
	page = mustPage(t, src, 1, page.NextBefore)
	if got := texts(page.Lines); len(got) != 1 || got[0] != "first" {
		t.Fatalf("line before the giant one = %v", got)
	}
	if page.NextBefore != "" {
		t.Error("nothing precedes the first line")
	}
}

func TestFileCursorRejection(t *testing.T) {
	src, path := newTestFile(t, numbered(1, 10))
	page := mustPage(t, src, 3, "")
	good := page.NextBefore

	// A valid cursor with its offset moved into the middle of a line.
	id, off, err := parseFileCursor(good)
	if err != nil {
		t.Fatal(err)
	}
	midLine := fileCursor(id, off+2)
	pastEnd := fileCursor(id, 1<<40)
	otherFile := fileCursor(fileID{dev: id.dev, ino: id.ino + 1}, off)

	bad := map[string]error{
		"garbage":                 ErrBadCursor,
		"f_":                      ErrBadCursor,
		"f_1_2":                   ErrBadCursor,
		"f_1_2_3_4":               ErrBadCursor,
		"f_zz_1_1":                ErrBadCursor,
		"f_1_1_-5":                ErrBadCursor,
		"F_1_1_1":                 ErrBadCursor,
		"f_1_1_1 ":                ErrBadCursor,
		"f_1_1_1\n":               ErrBadCursor,
		"../../etc/passwd":        ErrBadCursor,
		"f_11111111111111111_1_1": ErrBadCursor, // 17 hex digits
		"f_1_1_ffffffffffffffff":  ErrBadCursor, // offset overflows a signed 64-bit value
		"j_aGVsbG8":               ErrBadCursor, // a journal cursor
		midLine:                   ErrBadCursor,
		pastEnd:                   ErrStale,
		otherFile:                 ErrStale,
	}
	for cursor, want := range bad {
		if _, err := src.Page(context.Background(), 3, cursor); !errors.Is(err, want) {
			t.Errorf("Page before %q: %v, want %v", cursor, err, want)
		}
	}

	// Rotation: the name now belongs to a new file, so the old cursor is stale.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(numbered(1, 10)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := src.Page(context.Background(), 3, good); !errors.Is(err, ErrStale) {
		t.Errorf("cursor from before rotation: %v, want ErrStale", err)
	}
}

func TestFileRefusesAnythingButARegularFile(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("do not serve\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.log")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo.log")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(dir, "dangling.log")
	os.Symlink(filepath.Join(dir, "nowhere"), dangling)

	for name, path := range map[string]string{
		"symlink":          link,
		"dangling symlink": dangling,
		"fifo":             fifo,
		"directory":        dir,
		"missing":          filepath.Join(dir, "absent.log"),
	} {
		src := newFileSource(Info{ID: "x", Kind: KindFile}, path)
		done := make(chan error, 1)
		go func() {
			_, err := src.Page(context.Background(), 10, "")
			done <- err
		}()
		select {
		case err := <-done:
			if !errors.Is(err, ErrUnavailable) {
				t.Errorf("%s: err = %v, want ErrUnavailable", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s: the read hung", name)
		}
		if err := src.Follow(context.Background(), "", func(Event) error { return nil }); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: Follow err = %v, want ErrUnavailable", name, err)
		}
	}
}

// follower collects the events of a running Follow.
type follower struct {
	t      *testing.T
	mu     sync.Mutex
	events []Event
	cancel context.CancelFunc
	done   chan error
}

func follow(t *testing.T, src Source, after string) *follower {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	f := &follower{t: t, cancel: cancel, done: make(chan error, 1)}
	t.Cleanup(cancel)
	go func() {
		f.done <- src.Follow(ctx, after, func(ev Event) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.events = append(f.events, ev)
			return nil
		})
	}()
	return f
}

// summary renders the events seen so far, such as "line a|reset|line b".
func (f *follower) summary() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	parts := make([]string, len(f.events))
	for i, ev := range f.events {
		if ev.Kind == EventLine {
			parts[i] = ev.Line.Text
		} else {
			parts[i] = "<" + ev.Kind + ">"
		}
	}
	return strings.Join(parts, "|")
}

func (f *follower) waitFor(want string) {
	f.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if f.summary() == want {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	f.t.Fatalf("events = %q, want %q", f.summary(), want)
}

func (f *follower) stop() error {
	f.cancel()
	select {
	case err := <-f.done:
		return err
	case <-time.After(2 * time.Second):
		f.t.Fatal("Follow did not stop when cancelled")
		return nil
	}
}

func appendTo(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func TestFollowNewLinesOnly(t *testing.T) {
	src, path := newTestFile(t, "old 1\nold 2\n")
	f := follow(t, src, "")
	time.Sleep(20 * time.Millisecond)
	if got := f.summary(); got != "" {
		t.Fatalf("lines that were already in the file were sent: %q", got)
	}
	appendTo(t, path, "new 1\n")
	f.waitFor("new 1")
	appendTo(t, path, "new 2\nnew 3\n")
	f.waitFor("new 1|new 2|new 3")
	if err := f.stop(); !errors.Is(err, context.Canceled) {
		t.Errorf("stop: %v", err)
	}
}

func TestFollowWaitsForACompleteLine(t *testing.T) {
	src, path := newTestFile(t, "")
	f := follow(t, src, mustPage(t, src, 1, "").Tail)
	appendTo(t, path, "half")
	time.Sleep(30 * time.Millisecond)
	if got := f.summary(); got != "" {
		t.Fatalf("an unfinished line was sent: %q", got)
	}
	appendTo(t, path, " and half\n")
	f.waitFor("half and half")
}

// A page's tail cursor, given to Follow, yields every line written after the
// page was read: none missed, none repeated.
func TestFollowFromTailHasNoGapAndNoRepeat(t *testing.T) {
	src, path := newTestFile(t, numbered(1, 5))
	page := mustPage(t, src, 10, "")
	// Lines written between the page read and the stream opening.
	appendTo(t, path, "line 6\nline 7\n")
	f := follow(t, src, page.Tail)
	f.waitFor("line 6|line 7")
	appendTo(t, path, "line 8\n")
	f.waitFor("line 6|line 7|line 8")

	// Each event's resume cursor continues from just after that event.
	f.mu.Lock()
	resume := f.events[1].Resume
	f.mu.Unlock()
	f.stop()
	g := follow(t, src, resume)
	g.waitFor("line 8")
}

func TestFollowRotationByRename(t *testing.T) {
	src, path := newTestFile(t, "old\n")
	f := follow(t, src, mustPage(t, src, 1, "").Tail)
	appendTo(t, path, "before rotation\n")
	f.waitFor("before rotation")

	// What logrotate does by default: rename the file, create a new one.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	f.waitFor("before rotation|<reset>")
	appendTo(t, path, "after rotation\n")
	f.waitFor("before rotation|<reset>|after rotation")
}

func TestFollowRotationByTruncation(t *testing.T) {
	src, path := newTestFile(t, numbered(1, 50))
	f := follow(t, src, mustPage(t, src, 1, "").Tail)
	appendTo(t, path, "before\n")
	f.waitFor("before")

	// What logrotate's copytruncate does: empty the same file.
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	f.waitFor("before|<reset>")
	appendTo(t, path, "after\n")
	f.waitFor("before|<reset>|after")
}

func TestFollowWithStaleCursorResets(t *testing.T) {
	src, path := newTestFile(t, numbered(1, 5))
	tail := mustPage(t, src, 10, "").Tail

	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("fresh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := follow(t, src, tail)
	f.waitFor("<reset>|fresh")
}

func TestFollowLongLineIsSentOnceCut(t *testing.T) {
	src, path := newTestFile(t, "")
	f := follow(t, src, mustPage(t, src, 1, "").Tail)
	appendTo(t, path, strings.Repeat("y", followRead*2+100)+"\nnormal\n")

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && !strings.HasSuffix(f.summary(), "normal") {
		time.Sleep(2 * time.Millisecond)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.events) != 2 {
		t.Fatalf("got %d events, want the long line once and then the normal one", len(f.events))
	}
	if long := f.events[0].Line; !long.Truncated || len(long.Text) != MaxLineBytes {
		t.Errorf("long line: truncated=%v, %d bytes", long.Truncated, len(long.Text))
	}
	if f.events[1].Line.Text != "normal" {
		t.Errorf("second event = %q", f.events[1].Line.Text)
	}
}

func TestFollowSkipsAheadWhenFarBehind(t *testing.T) {
	src, path := newTestFile(t, "")
	tail := mustPage(t, src, 1, "").Tail

	// More than the allowed lag arrives before the follower starts.
	line := strings.Repeat("z", 1023) + "\n"
	appendTo(t, path, strings.Repeat(line, followLag/1024+200))
	f := follow(t, src, tail)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && f.summary() != "<gap>" {
		time.Sleep(2 * time.Millisecond)
	}
	if got := f.summary(); got != "<gap>" {
		t.Fatalf("events = %.80q, want a single gap", got)
	}
	appendTo(t, path, "caught up\n")
	f.waitFor("<gap>|caught up")
}

func TestFollowStopsWhenEmitFails(t *testing.T) {
	src, path := newTestFile(t, "")
	tail := mustPage(t, src, 1, "").Tail
	gone := errors.New("client went away")
	done := make(chan error, 1)
	go func() {
		done <- src.Follow(context.Background(), tail, func(Event) error { return gone })
	}()
	appendTo(t, path, "x\n")
	select {
	case err := <-done:
		if !errors.Is(err, gone) {
			t.Errorf("err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Follow kept running after emit failed")
	}
}

func TestFollowBadCursor(t *testing.T) {
	src, _ := newTestFile(t, "a\n")
	err := src.Follow(context.Background(), "nonsense", func(Event) error { return nil })
	if !errors.Is(err, ErrBadCursor) {
		t.Errorf("err = %v", err)
	}
}
