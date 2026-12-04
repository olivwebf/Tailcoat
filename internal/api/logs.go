package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/olivwebf/tailcoat/internal/logs"
)

const (
	// maxCursorLen bounds a client-supplied cursor before it is parsed.
	maxCursorLen = 2048

	// Streams hold a connection and, for journal sources, a process, so
	// their number is bounded per device and in total.
	maxStreamsPerDevice = 4
	maxStreamsTotal     = 16
)

// These are variables so that tests can shorten them.
var (
	// streamWriteTimeout is how long one write to a stream may take
	// before the client is considered gone.
	streamWriteTimeout = 10 * time.Second

	// streamHeartbeat is how often a comment is sent on an idle stream,
	// to keep the connection open and to notice a client that has gone.
	streamHeartbeat = 15 * time.Second

	// streamRecheck is how often an open stream confirms that its device
	// is still on the tailnet. A stream is one long request, so the check made
	// when it started is not enough.
	streamRecheck = 2 * time.Second
)

// LogList is the body of GET /v1/logs.
type LogList struct {
	Logs []logs.Info `json:"logs"`
}

// streamLimiter counts open streams.
type streamLimiter struct {
	mu        sync.Mutex
	total     int
	perDevice map[string]int
}

func (l *streamLimiter) acquire(device string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxStreamsTotal || l.perDevice[device] >= maxStreamsPerDevice {
		return false
	}
	if l.perDevice == nil {
		l.perDevice = map[string]int{}
	}
	l.total++
	l.perDevice[device]++
	return true
}

func (l *streamLimiter) release(device string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.perDevice[device]--; l.perDevice[device] <= 0 {
		delete(l.perDevice, device)
	}
}

// A page of a log can be megabytes: a thousand lines of up to four
// kilobytes, held in memory from the reading until the client has taken the
// last byte. A client that asks for many and reads none of them could hold
// a gigabyte that way, at the ordinary request rate. So only a few pages
// are in progress at once, counted until the response has been written.
const (
	maxPagesPerDevice = 2
	maxPagesTotal     = 8
)

// pageLimiter counts log pages in progress.
type pageLimiter struct {
	mu        sync.Mutex
	total     int
	perDevice map[string]int
}

func (l *pageLimiter) acquire(device string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxPagesTotal || l.perDevice[device] >= maxPagesPerDevice {
		return false
	}
	if l.perDevice == nil {
		l.perDevice = map[string]int{}
	}
	l.total++
	l.perDevice[device]++
	return true
}

func (l *pageLimiter) release(device string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.perDevice[device]--; l.perDevice[device] <= 0 {
		delete(l.perDevice, device)
	}
}

// A download is the end of a log: at most this many lines and bytes, read a
// page at a time as the page itself would.
const (
	maxDownloadLines = 10 * logs.MaxLimit
	maxDownloadBytes = 8 << 20

	downloadReadTimeout  = 30 * time.Second
	downloadWriteTimeout = 2 * time.Minute
)

// downloadText reads back from the end of a log and returns its lines,
// oldest first, one to a line. A line that has a time begins with it. The
// text is the log's own, cut where a page would cut it and otherwise
// unchanged, except that a line break inside a line becomes a space, so that
// one line of the log is one line of the file.
func downloadText(ctx context.Context, src logs.Source) ([]byte, error) {
	var pages [][]logs.Line
	lines, size := 0, 0
	before := ""
	for lines < maxDownloadLines && size < maxDownloadBytes {
		page, err := src.Page(ctx, logs.MaxLimit, before)
		if err != nil {
			// What was read stands, if the log moved on under the
			// reading: it was rotated, or the older part is gone.
			if len(pages) > 0 && (errors.Is(err, logs.ErrStale) || errors.Is(err, logs.ErrBadCursor)) {
				break
			}
			return nil, err
		}
		pages = append(pages, page.Lines)
		lines += len(page.Lines)
		for _, l := range page.Lines {
			size += len(l.Text) + 32
		}
		if page.NextBefore == "" || len(page.Lines) == 0 {
			break
		}
		before = page.NextBefore
	}
	out := make([]byte, 0, size)
	for i := len(pages) - 1; i >= 0; i-- {
		for _, l := range pages[i] {
			if l.Time != nil {
				out = l.Time.UTC().AppendFormat(out, "2006-01-02T15:04:05.000Z")
				out = append(out, ' ')
			}
			for j := 0; j < len(l.Text); j++ {
				if c := l.Text[j]; c == '\n' || c == '\r' {
					out = append(out, ' ')
				} else {
					out = append(out, c)
				}
			}
			out = append(out, '\n')
		}
	}
	return out, nil
}

// registerLogs adds the log endpoints to mux.
func registerLogs(mux *http.ServeMux, set *logs.Set, log *slog.Logger) {
	limiter := &streamLimiter{}
	pages := &pageLimiter{}

	mux.HandleFunc("GET /v1/logs", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, LogList{Logs: set.List()})
	})

	mux.HandleFunc("GET /v1/logs/{id}", func(w http.ResponseWriter, r *http.Request) {
		src, ok := set.Get(r.PathValue("id"))
		if !ok {
			writeError(w, http.StatusNotFound, "not_found", "no such log")
			return
		}
		q := r.URL.Query()
		limit := 0
		if raw := q.Get("limit"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 {
				writeError(w, http.StatusBadRequest, "bad_request", "limit must be a positive whole number")
				return
			}
			limit = n
		}
		before := q.Get("before")
		if len(before) > maxCursorLen {
			writeError(w, http.StatusBadRequest, "bad_request", "cursor is not valid")
			return
		}

		device := deviceKey(r.Context())
		if !pages.acquire(device) {
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many log pages are being read at once; try again shortly")
			return
		}
		// Released when this function returns, which is after the
		// response has been written or has failed.
		defer pages.release(device)

		page, err := src.Page(r.Context(), limit, before)
		if err != nil {
			writeLogError(w, log, src.Info().ID, err)
			return
		}
		writeJSON(w, http.StatusOK, page)
	})

	// The end of a log as a text file, for keeping or sending to someone.
	// It carries nothing a device could not already read a page at a
	// time, and like a page it names the log by ID alone.
	mux.HandleFunc("GET /v1/logs/{id}/download", func(w http.ResponseWriter, r *http.Request) {
		src, ok := set.Get(r.PathValue("id"))
		if !ok {
			writeError(w, http.StatusNotFound, "not_found", "no such log")
			return
		}
		// Another site may send a browser to one of the page's addresses,
		// which is how a link to the page works. It must not be able to
		// make the browser save a file.
		if s := r.Header.Get("Sec-Fetch-Site"); s != "" && s != "same-origin" && s != "none" {
			writeError(w, http.StatusForbidden, "forbidden", "a log is downloaded from the page itself")
			return
		}
		// The whole file is held in memory until it is sent, as a page
		// is, so it is counted as one.
		device := deviceKey(r.Context())
		if !pages.acquire(device) {
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many logs are being read at once; try again shortly")
			return
		}
		defer pages.release(device)

		ctx, cancel := context.WithTimeout(r.Context(), downloadReadTimeout)
		defer cancel()
		text, err := downloadText(ctx, src)
		if err != nil {
			writeLogError(w, log, src.Info().ID, err)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Content-Disposition", `attachment; filename="`+src.Info().ID+"-"+time.Now().UTC().Format("20060102-150405")+`.log"`)
		h.Set("Content-Length", strconv.Itoa(len(text)))
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		// A slow connection may need longer than the server allows an
		// ordinary answer.
		http.NewResponseController(w).SetWriteDeadline(time.Now().Add(downloadWriteTimeout))
		w.WriteHeader(http.StatusOK)
		w.Write(text)
	})

	mux.HandleFunc("GET /v1/logs/{id}/stream", func(w http.ResponseWriter, r *http.Request) {
		src, ok := set.Get(r.PathValue("id"))
		if !ok {
			writeError(w, http.StatusNotFound, "not_found", "no such log")
			return
		}
		// A reconnecting client may send the last cursor it saw in the
		// standard Last-Event-ID header instead of the query.
		after := r.URL.Query().Get("after")
		if after == "" {
			after = r.Header.Get("Last-Event-ID")
		}
		if len(after) > maxCursorLen {
			writeError(w, http.StatusBadRequest, "bad_request", "cursor is not valid")
			return
		}

		deviceID := ""
		if d := deviceKey(r.Context()); d != "" {
			deviceID = d
		}
		if !limiter.acquire(deviceID) {
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many log streams are open")
			return
		}
		defer limiter.release(deviceID)

		serveStream(w, r, src, after)
	})
}

// serveStream follows a log and writes it as Server-Sent Events until the
// client goes away, the device leaves the tailnet, or the source fails.
func serveStream(w http.ResponseWriter, r *http.Request, src logs.Source, after string) {
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	events := make(chan logs.Event, 64)
	followErr := make(chan error, 1)
	go func() {
		followErr <- src.Follow(ctx, after, func(ev logs.Event) error {
			select {
			case events <- ev:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()

	rc := http.NewResponseController(w)
	write := func(s string) bool {
		// Push the write deadline forward on every write. The server's
		// general write timeout would otherwise end the stream after a
		// few seconds.
		//
		// The deadline has to reach past the next heartbeat, not just
		// past this write. Over HTTP/2 a write deadline is a timer that
		// resets the stream when it expires, whether or not a write is
		// under way, so a deadline that lapsed during a quiet spell
		// would cut off an idle stream.
		rc.SetWriteDeadline(time.Now().Add(streamHeartbeat + streamWriteTimeout))
		if _, err := w.Write([]byte(s)); err != nil {
			return false
		}
		return rc.Flush() == nil
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if !write(": stream open\n\n") {
		return
	}

	heartbeat := time.NewTicker(streamHeartbeat)
	defer heartbeat.Stop()
	recheck := time.NewTicker(streamRecheck)
	defer recheck.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-events:
			if !write(formatEvent(ev)) {
				return
			}
		case <-heartbeat.C:
			if !write(": keep-alive\n\n") {
				return
			}
		case <-recheck.C:
			if !stillAllowed(r.Context()) {
				return
			}
		case err := <-followErr:
			// The headers have gone, so the failure is reported as a
			// final event. Events queued before it are sent first.
			for {
				select {
				case ev := <-events:
					if !write(formatEvent(ev)) {
						return
					}
					continue
				default:
				}
				break
			}
			if ctx.Err() == nil {
				code, message := logErrorCode(err)
				data, _ := json.Marshal(errorDetail{Code: code, Message: message})
				write("event: error\ndata: " + string(data) + "\n\n")
			}
			return
		}
	}
}

// formatEvent renders one event in Server-Sent Events form. The id line is
// the cursor to resume from. JSON encoding escapes newlines, so the data is
// always a single line.
func formatEvent(ev logs.Event) string {
	s := "event: " + ev.Kind + "\n"
	if ev.Resume != "" {
		s += "id: " + ev.Resume + "\n"
	}
	data := []byte("{}")
	if ev.Kind == logs.EventLine {
		data, _ = json.Marshal(ev.Line)
	}
	return s + "data: " + string(data) + "\n\n"
}

// logErrorCode maps a source's error to the protocol's error code and a
// message that carries nothing internal.
func logErrorCode(err error) (code, message string) {
	switch {
	case errors.Is(err, logs.ErrBadCursor):
		return "bad_request", "cursor is not valid"
	case errors.Is(err, logs.ErrStale):
		return "conflict", "the log was rotated; read from the end again"
	case errors.Is(err, logs.ErrUnavailable):
		return "unavailable", "the log cannot be read right now"
	}
	return "internal", "could not read the log"
}

func writeLogError(w http.ResponseWriter, log *slog.Logger, id string, err error) {
	code, message := logErrorCode(err)
	status := map[string]int{
		"bad_request": http.StatusBadRequest,
		"conflict":    http.StatusConflict,
		"unavailable": http.StatusServiceUnavailable,
		"internal":    http.StatusInternalServerError,
	}[code]
	if status >= 500 {
		log.Warn("log read failed", "log", id, "err", fmt.Sprint(err))
	}
	writeError(w, status, code, message)
}
