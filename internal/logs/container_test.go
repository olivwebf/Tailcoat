package logs

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/olivwebf/tailcoat/internal/config"
)

// fakeContainers is a container log held in memory.
type fakeContainers struct {
	mu    sync.Mutex
	lines []ContainerLine // oldest first; TimeNS rising
	asks  []ContainerQuery
	err   error
}

func (f *fakeContainers) add(text string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lines = append(f.lines, ContainerLine{TimeNS: 1_000_000_000 + int64(len(f.lines))*1_000_003, Text: text})
}

func (f *fakeContainers) ContainerLogs(_ context.Context, q ContainerQuery) (ContainerResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asks = append(f.asks, q)
	if f.err != nil {
		return ContainerResult{}, f.err
	}
	res := ContainerResult{NowNS: 9_000_000_000}
	if q.AfterNS > 0 {
		for _, l := range f.lines {
			if l.TimeNS > q.AfterNS && len(res.Lines) < q.Limit {
				res.Lines = append(res.Lines, l)
			}
		}
		return res, nil
	}
	end := len(f.lines)
	if q.BeforeNS > 0 {
		for end > 0 && f.lines[end-1].TimeNS >= q.BeforeNS {
			end--
		}
	}
	start := end - q.Limit
	if start < 0 {
		start = 0
	}
	for i := start; i < end; i++ {
		l := f.lines[i]
		l.Depth = len(f.lines) - i
		res.Lines = append(res.Lines, l)
	}
	res.More = start > 0
	return res, nil
}

func containerSet(t *testing.T, r ContainerReader) Source {
	t.Helper()
	set := NewSet([]config.Log{{ID: "blog", Label: "Blog", Container: "blog-web-1"}}, r)
	src, ok := set.Get("blog")
	if !ok || src.Info().Kind != KindContainer || set.List()[0].Kind != "container" {
		t.Fatalf("source = %+v", set.List())
	}
	return src
}

func TestContainerPages(t *testing.T) {
	f := &fakeContainers{}
	for i := 1; i <= 25; i++ {
		f.add(fmt.Sprintf("line %d", i))
	}
	src := containerSet(t, f)
	ctx := context.Background()

	page, err := src.Page(ctx, 10, "")
	if err != nil || len(page.Lines) != 10 || page.Lines[0].Text != "line 16" || page.Lines[9].Text != "line 25" {
		t.Fatalf("last page: %+v %v", page, err)
	}
	if page.Lines[9].Time == nil || page.Lines[9].Time.UnixNano() != f.lines[24].TimeNS || page.Tail == "" || page.NextBefore != page.Lines[0].Cursor {
		t.Errorf("last page: time %v, tail %q, next %q", page.Lines[9].Time, page.Tail, page.NextBefore)
	}
	// The helper is asked by the source's ID, never by a container name.
	if q := f.asks[0]; q.LogID != "blog" || q.Limit != 10 || q.BeforeNS != 0 {
		t.Errorf("query = %+v", q)
	}

	// Backwards to the start. The cursor carries how far back the line
	// was, so the helper knows how far to reach.
	seen := 16
	for page.NextBefore != "" {
		page, err = src.Page(ctx, 10, page.NextBefore)
		if err != nil {
			t.Fatal(err)
		}
		q := f.asks[len(f.asks)-1]
		if q.BeforeNS == 0 || q.Depth == 0 {
			t.Errorf("paging query has no position: %+v", q)
		}
		for i := len(page.Lines) - 1; i >= 0; i-- {
			seen--
			if page.Lines[i].Text != fmt.Sprintf("line %d", seen) {
				t.Fatalf("expected line %d, got %q", seen, page.Lines[i].Text)
			}
		}
		if page.Tail != "" {
			t.Error("an earlier page has a tail cursor")
		}
	}
	if seen != 1 {
		t.Errorf("stopped at line %d", seen)
	}

	// An empty log still gives a place to follow from.
	empty := containerSet(t, &fakeContainers{})
	page, err = empty.Page(ctx, 10, "")
	if err != nil || len(page.Lines) != 0 || page.Tail != "c_9000000000_0" || page.NextBefore != "" {
		t.Errorf("empty log: %+v %v", page, err)
	}
}

func TestContainerCursors(t *testing.T) {
	src := containerSet(t, &fakeContainers{})
	for _, bad := range []string{
		"c_", "c_1", "c_1_", "c__1", "c_-5_1", "c_0_1", "c_1_-1", "c_abc_1", "c_1_abc", "c_1_2_3", "C_1_2",
		"c_99999999999999999999_1", "c_1_99999999", "c_1 _2", "c_1_2\n", "f_1_2_3", "j_abc", "../../etc/passwd", "c_1_2;rm",
	} {
		if _, err := src.Page(context.Background(), 10, bad); !errors.Is(err, ErrBadCursor) {
			t.Errorf("Page(%q): %v", bad, err)
		}
		if err := src.Follow(context.Background(), bad, func(Event) error { return nil }); !errors.Is(err, ErrBadCursor) {
			t.Errorf("Follow(%q): %v", bad, err)
		}
	}
	if ns, depth, err := parseContainerCursor(containerCursor(1795539015301483239, 20000)); err != nil || ns != 1795539015301483239 || depth != 20000 {
		t.Errorf("round trip: %d %d %v", ns, depth, err)
	}
}

func TestContainerUnavailable(t *testing.T) {
	ctx := context.Background()
	for name, src := range map[string]Source{
		"helper failing": containerSet(t, &fakeContainers{err: errors.New("helper: /run/tailcoat-helper/helper.sock: refused")}),
		"no reader":      containerSet(t, nil),
	} {
		if _, err := src.Page(ctx, 10, ""); !errors.Is(err, ErrUnavailable) || strings.Contains(err.Error(), "sock") {
			t.Errorf("%s: Page: %v", name, err)
		}
		if err := src.Follow(ctx, "", func(Event) error { return nil }); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: Follow: %v", name, err)
		}
		if err := src.Follow(ctx, "c_5_0", func(Event) error { return nil }); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: Follow from a cursor: %v", name, err)
		}
	}
}

func TestContainerFollow(t *testing.T) {
	// Every follower started below is stopped and waited for before the
	// poll interval is put back, since each reads it.
	var followers sync.WaitGroup
	old := containerPoll
	containerPoll = 10 * time.Millisecond
	t.Cleanup(func() {
		followers.Wait()
		containerPoll = old
	})

	f := &fakeContainers{}
	f.add("before one")
	f.add("before two")
	src := containerSet(t, f)
	page, _ := src.Page(context.Background(), 10, "")

	ctx, cancel := context.WithCancel(context.Background())
	events := make(chan Event, 64)
	done := make(chan error, 1)
	go func() {
		done <- src.Follow(ctx, page.Tail, func(ev Event) error { events <- ev; return nil })
	}()
	next := func() Event {
		t.Helper()
		select {
		case ev := <-events:
			return ev
		case <-time.After(3 * time.Second):
			t.Fatal("no event")
			return Event{}
		}
	}
	f.add("after one")
	f.add("after two")
	a, b := next(), next()
	if a.Kind != EventLine || a.Line.Text != "after one" || b.Line.Text != "after two" || a.Resume == "" || a.Line.Time == nil {
		t.Fatalf("events = %+v %+v", a, b)
	}

	// The helper stops answering for a while. The stream stays open and
	// carries on with nothing lost and nothing repeated.
	f.mu.Lock()
	f.err = errors.New("down")
	f.mu.Unlock()
	f.add("while down")
	time.Sleep(50 * time.Millisecond)
	f.mu.Lock()
	f.err = nil
	f.mu.Unlock()
	if ev := next(); ev.Line.Text != "while down" {
		t.Errorf("after the outage: %+v", ev)
	}
	select {
	case ev := <-events:
		t.Errorf("an extra event: %+v", ev)
	case <-time.After(60 * time.Millisecond):
	}

	// Resuming from an event's cursor continues just after it.
	cancel()
	<-done
	f.add("after the reconnect")
	ctx2, cancel2 := context.WithCancel(context.Background())
	t.Cleanup(cancel2)
	followers.Add(1)
	go func() {
		defer followers.Done()
		src.Follow(ctx2, a.Resume, func(ev Event) error {
			select {
			case events <- ev:
				return nil
			case <-ctx2.Done():
				return ctx2.Err()
			}
		})
	}()
	if ev := next(); ev.Line.Text != "after two" {
		t.Errorf("resumed at %q, want the line after the cursor", ev.Line.Text)
	}

	// With no cursor, following starts at the end: old lines do not come.
	ctx3, cancel3 := context.WithCancel(context.Background())
	t.Cleanup(cancel3)
	fresh := make(chan Event, 8)
	g := &fakeContainers{}
	g.add("old")
	fromEnd := containerSet(t, g)
	followers.Add(1)
	go func() {
		defer followers.Done()
		fromEnd.Follow(ctx3, "", func(ev Event) error {
			select {
			case fresh <- ev:
				return nil
			case <-ctx3.Done():
				return ctx3.Err()
			}
		})
	}()
	time.Sleep(40 * time.Millisecond)
	g.add("new")
	select {
	case ev := <-fresh:
		if ev.Line.Text != "new" {
			t.Errorf("first event with no cursor = %q", ev.Line.Text)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no event when following from the end")
	}
}

func TestContainerLinesAreCleaned(t *testing.T) {
	f := &fakeContainers{}
	f.add("bad \xff bytes\r")
	f.add(strings.Repeat("é", MaxLineBytes))
	page, err := containerSet(t, f).Page(context.Background(), 10, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page.Lines[0].Text, "\xff") || strings.HasSuffix(page.Lines[0].Text, "\r") {
		t.Errorf("line = %q", page.Lines[0].Text)
	}
	if len(page.Lines[1].Text) > MaxLineBytes || !page.Lines[1].Truncated {
		t.Errorf("long line: %d bytes, truncated=%v", len(page.Lines[1].Text), page.Lines[1].Truncated)
	}
}

// A followed log that cannot be read does not go on looking like a quiet
// one. After a while the stream ends with an error the client is shown.
func TestContainerFollowGivesUpOnALogItCannotRead(t *testing.T) {
	old := containerPoll
	containerPoll = time.Millisecond
	done := make(chan error, 1)
	t.Cleanup(func() {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
		containerPoll = old
	})

	f := &fakeContainers{}
	f.add("one")
	src := containerSet(t, f)
	page, _ := src.Page(context.Background(), 10, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started := make(chan struct{})
	go func() {
		close(started)
		done <- src.Follow(ctx, page.Tail, func(Event) error { return nil })
	}()
	<-started
	time.Sleep(5 * time.Millisecond)
	f.mu.Lock()
	f.err = errors.New("the reply was too large to read")
	f.mu.Unlock()
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Errorf("Follow ended with %v", err)
		}
		done <- err
	case <-time.After(3 * time.Second):
		t.Fatal("the stream stayed open, silent, on a log that could not be read")
	}
}
