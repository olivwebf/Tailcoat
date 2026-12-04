package logs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// entryJSON builds one line of `journalctl --output=json`.
func entryJSON(n int, message string) string {
	return fmt.Sprintf(`{"__CURSOR":"s=abc;i=%x;b=def;m=1;t=2;x=3","__REALTIME_TIMESTAMP":"%d","_SYSTEMD_UNIT":"myapp.service","PRIORITY":"6","MESSAGE":%q,"_PID":"42"}`,
		n, 1795521600000000+int64(n)*1000000, message)
}

func rawCursor(n int) string { return fmt.Sprintf("s=abc;i=%x;b=def;m=1;t=2;x=3", n) }

// fakeJournalctl stands in for the journalctl process.
type fakeJournalctl struct {
	mu       sync.Mutex
	calls    [][]string
	output   func(args []string) string
	startErr error
	waitErr  error
	// stream, if set, is returned as the output and left open, as in
	// follow mode.
	stream io.ReadCloser
}

func (f *fakeJournalctl) start(ctx context.Context, args []string) (io.ReadCloser, func() error, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{}, args...))
	f.mu.Unlock()
	if f.startErr != nil {
		return nil, nil, f.startErr
	}
	if f.stream != nil {
		go func() { <-ctx.Done(); f.stream.Close() }()
		return f.stream, func() error { return f.waitErr }, nil
	}
	return io.NopCloser(strings.NewReader(f.output(args))), func() error { return f.waitErr }, nil
}

func (f *fakeJournalctl) lastCall() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[len(f.calls)-1]
}

func newTestJournal(fake *fakeJournalctl) *journalSource {
	src := newJournalSource(Info{ID: "myapp", Label: "My app", Kind: KindJournal}, "myapp.service")
	src.start = fake.start
	return src
}

func hasArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

func TestJournalPageFromEnd(t *testing.T) {
	fake := &fakeJournalctl{output: func([]string) string {
		return entryJSON(1, "first") + "\n" + entryJSON(2, "second") + "\n" + entryJSON(3, "third") + "\n"
	}}
	src := newTestJournal(fake)
	page := mustPage(t, src, 3, "")

	if got := strings.Join(texts(page.Lines), "|"); got != "first|second|third" {
		t.Errorf("lines = %s", got)
	}
	l := page.Lines[0]
	if l.Time == nil || !l.Time.Equal(time.UnixMicro(1795521601000000)) {
		t.Errorf("time = %v", l.Time)
	}
	if l.Priority == nil || *l.Priority != 6 {
		t.Errorf("priority = %v", l.Priority)
	}
	if raw, err := parseJournalCursor(l.Cursor); err != nil || raw != rawCursor(1) {
		t.Errorf("cursor decodes to %q, %v", raw, err)
	}
	if page.Tail != page.Lines[2].Cursor {
		t.Error("tail should be the newest line's cursor")
	}
	if page.NextBefore != page.Lines[0].Cursor {
		t.Error("a full page should offer the oldest line's cursor as next_before")
	}

	args := fake.lastCall()
	for _, want := range []string{"--unit=myapp.service", "--output=json", "--output-fields=MESSAGE,PRIORITY", "--no-pager", "--quiet", "--lines=3"} {
		if !hasArg(args, want) {
			t.Errorf("journalctl was not given %s: %v", want, args)
		}
	}
	if hasArg(args, "--reverse") || hasArg(args, "--follow") {
		t.Errorf("unexpected arguments: %v", args)
	}
}

func TestJournalShortPageHasNoNextBefore(t *testing.T) {
	fake := &fakeJournalctl{output: func([]string) string { return entryJSON(1, "only") + "\n" }}
	page := mustPage(t, newTestJournal(fake), 50, "")
	if page.NextBefore != "" {
		t.Error("a short page means there is nothing earlier")
	}
	empty := &fakeJournalctl{output: func([]string) string { return "" }}
	page = mustPage(t, newTestJournal(empty), 50, "")
	if page.Lines == nil || len(page.Lines) != 0 || page.Tail != "" {
		t.Errorf("empty journal: %+v", page)
	}
}

func TestJournalPageBefore(t *testing.T) {
	// In reverse mode journalctl prints newest first, starting with the
	// entry the cursor names.
	fake := &fakeJournalctl{output: func([]string) string {
		return entryJSON(5, "five") + "\n" + entryJSON(4, "four") + "\n" + entryJSON(3, "three") + "\n" + entryJSON(2, "two") + "\n"
	}}
	src := newTestJournal(fake)
	page := mustPage(t, src, 3, journalCursor(rawCursor(5)))

	if got := strings.Join(texts(page.Lines), "|"); got != "two|three|four" {
		t.Errorf("lines = %s (the cursor's own entry must be left out, and order must be oldest first)", got)
	}
	if page.Tail != "" {
		t.Error("tail must only be set on a page read from the end")
	}
	args := fake.lastCall()
	for _, want := range []string{"--reverse", "--cursor=" + rawCursor(5), "--lines=4"} {
		if !hasArg(args, want) {
			t.Errorf("journalctl was not given %s: %v", want, args)
		}
	}
}

func TestJournalCursorRejection(t *testing.T) {
	fake := &fakeJournalctl{output: func([]string) string { return "" }}
	src := newTestJournal(fake)
	bad := []string{
		"garbage",
		"j_",
		"j_!!!",
		"f_1_1_1",                                // a file cursor
		journalCursor("has space"),               // whitespace
		journalCursor("new\nline"),               // newline
		journalCursor("nul\x00byte"),             //
		journalCursor("café"),                    // non-ASCII
		journalCursor(strings.Repeat("a", 2000)), // too long
		"j_" + strings.Repeat("A", 5000),
	}
	for _, cursor := range bad {
		if _, err := src.Page(context.Background(), 5, cursor); !errors.Is(err, ErrBadCursor) {
			t.Errorf("Page before %.30q: %v, want ErrBadCursor", cursor, err)
		}
		if err := src.Follow(context.Background(), cursor, func(Event) error { return nil }); !errors.Is(err, ErrBadCursor) {
			t.Errorf("Follow after %.30q: %v, want ErrBadCursor", cursor, err)
		}
	}
	if len(fake.calls) != 0 {
		t.Errorf("journalctl was started for a bad cursor: %v", fake.calls)
	}

	// A cursor that looks like an option is harmless: it is always passed
	// attached to its own option name.
	optionLike := journalCursor("--output=cat")
	if _, err := src.Page(context.Background(), 5, optionLike); err != nil {
		t.Fatal(err)
	}
	for _, a := range fake.lastCall() {
		if a == "--output=cat" {
			t.Errorf("a client-supplied cursor became a separate argument: %v", fake.lastCall())
		}
	}
	if !hasArg(fake.lastCall(), "--cursor=--output=cat") {
		t.Errorf("args = %v", fake.lastCall())
	}
}

func TestJournalUnavailable(t *testing.T) {
	for name, fake := range map[string]*fakeJournalctl{
		"cannot start":   {startErr: errors.New("journalctl not found")},
		"exits non-zero": {output: func([]string) string { return "" }, waitErr: errors.New("exit status 1")},
	} {
		if _, err := newTestJournal(fake).Page(context.Background(), 5, ""); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: err = %v, want ErrUnavailable", name, err)
		}
	}
}

func TestParseEntryVariants(t *testing.T) {
	cases := map[string]struct {
		json string
		ok   bool
		text string
	}{
		"plain":             {entryJSON(1, "hello"), true, "hello"},
		"multi-line":        {entryJSON(1, "a\nb"), true, "a\nb"},
		"binary message":    {`{"__CURSOR":"c","MESSAGE":[104,105,255]}`, true, "hi�"},
		"null message":      {`{"__CURSOR":"c","MESSAGE":null}`, true, ""},
		"no message":        {`{"__CURSOR":"c"}`, true, ""},
		"bad byte value":    {`{"__CURSOR":"c","MESSAGE":[104,999]}`, true, ""},
		"no cursor":         {`{"MESSAGE":"x"}`, false, ""},
		"empty cursor":      {`{"__CURSOR":"","MESSAGE":"x"}`, false, ""},
		"not json":          {`journalctl: some warning`, false, ""},
		"array, not object": {`[1,2,3]`, false, ""},
	}
	for name, c := range cases {
		line, _, ok := parseEntry([]byte(c.json))
		if ok != c.ok || (ok && line.Text != c.text) {
			t.Errorf("%s: ok=%v text=%q, want ok=%v text=%q", name, ok, line.Text, c.ok, c.text)
		}
	}

	long, _, ok := parseEntry([]byte(entryJSON(1, strings.Repeat("m", MaxLineBytes*2))))
	if !ok || !long.Truncated || len(long.Text) != MaxLineBytes {
		t.Errorf("long message: ok=%v truncated=%v len=%d", ok, long.Truncated, len(long.Text))
	}
	odd, _, ok := parseEntry([]byte(`{"__CURSOR":"c","MESSAGE":"x","PRIORITY":"9","__REALTIME_TIMESTAMP":"soon"}`))
	if !ok || odd.Priority != nil || odd.Time != nil {
		t.Errorf("out-of-range priority and bad timestamp should be dropped: %+v", odd)
	}
}

// A message too large for journalctl to print arrives as null. The entry is
// shown as cut short, not as an empty line with nothing missing.
func TestOversizedJournalMessageIsMarked(t *testing.T) {
	line, _, ok := parseEntry([]byte(`{"__CURSOR":"c","MESSAGE":null}`))
	if !ok || line.Text != "" || !line.Truncated {
		t.Errorf("a null message: %+v, %v", line, ok)
	}
	for name, entry := range map[string]string{"an empty message": `{"__CURSOR":"c","MESSAGE":""}`, "no message": `{"__CURSOR":"c"}`, "a short one": entryJSON(1, "hello")} {
		if line, _, ok := parseEntry([]byte(entry)); !ok || line.Truncated {
			t.Errorf("%s was marked as cut short: %+v", name, line)
		}
	}
}

func TestReadEntriesSkipsJunkAndOversize(t *testing.T) {
	huge := `{"__CURSOR":"big","MESSAGE":"` + strings.Repeat("x", maxEntryBytes) + `"}`
	in := entryJSON(1, "one") + "\n" + "not json\n" + huge + "\n\n" + entryJSON(2, "two")
	var got []string
	if err := readEntries(strings.NewReader(in), func(l Line, _ string) error {
		got = append(got, l.Text)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, "|") != "one|two" {
		t.Errorf("got %v", got)
	}
}

func TestJournalFollow(t *testing.T) {
	pr, pw := io.Pipe()
	fake := &fakeJournalctl{stream: pr}
	src := newTestJournal(fake)

	f := follow(t, src, journalCursor(rawCursor(7)))
	fmt.Fprintln(pw, entryJSON(8, "eight"))
	f.waitFor("eight")
	fmt.Fprintln(pw, entryJSON(9, "nine"))
	f.waitFor("eight|nine")

	args := fake.lastCall()
	for _, want := range []string{"--unit=myapp.service", "--follow", "--after-cursor=" + rawCursor(7), "--lines=all"} {
		if !hasArg(args, want) {
			t.Errorf("journalctl was not given %s: %v", want, args)
		}
	}
	f.mu.Lock()
	if f.events[0].Resume != f.events[0].Line.Cursor {
		t.Error("a journal event resumes from its own cursor")
	}
	f.mu.Unlock()

	if err := f.stop(); !errors.Is(err, context.Canceled) {
		t.Errorf("stop: %v", err)
	}
}

func TestJournalFollowFromNow(t *testing.T) {
	pr, _ := io.Pipe()
	fake := &fakeJournalctl{stream: pr}
	f := follow(t, newTestJournal(fake), "")
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		fake.mu.Lock()
		n := len(fake.calls)
		fake.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if args := fake.lastCall(); !hasArg(args, "--lines=0") || !hasArg(args, "--follow") {
		t.Errorf("args = %v", args)
	}
	f.stop()
}

// If journalctl stops by itself in follow mode, the follower must report it
// and not sit silent as though the log had gone quiet.
func TestJournalFollowEndsIfJournalctlExits(t *testing.T) {
	fake := &fakeJournalctl{output: func([]string) string { return entryJSON(1, "one") + "\n" }}
	err := newTestJournal(fake).Follow(context.Background(), "", func(Event) error { return nil })
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("err = %v, want ErrUnavailable", err)
	}
}

func TestSetFromConfig(t *testing.T) {
	// Covered through the config package's types in the api tests; here,
	// just the ordering and lookup.
	set := &Set{byID: map[string]Source{}}
	for _, info := range []Info{{ID: "b", Label: "B", Kind: KindFile}, {ID: "a", Label: "A", Kind: KindJournal}} {
		set.byID[info.ID] = newFileSource(info, "/nonexistent")
		set.order = append(set.order, info)
	}
	if got := set.List(); len(got) != 2 || got[0].ID != "b" || got[1].ID != "a" {
		t.Errorf("list = %+v, want config order", got)
	}
	if _, ok := set.Get("a"); !ok {
		t.Error("a not found")
	}
	if _, ok := set.Get("../a"); ok {
		t.Error("an unknown id was found")
	}
}
