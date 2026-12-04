package tailnet

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"
)

// A log stream runs until its request's context ends. If Shutdown did not
// end it, the agent would wait out its whole shutdown deadline, and exit
// with an error, whenever a page had a live tail open.
func TestShutdownEndsOpenStreams(t *testing.T) {
	g, _ := newGate(t)
	srv := g.Server(http.NotFoundHandler(), slog.New(slog.NewTextHandler(io.Discard, nil)))

	entered := make(chan struct{})
	ended := make(chan struct{})
	// The gate's own checks are tested elsewhere; this is the stream alone.
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(entered)
		<-r.Context().Done()
		close(ended)
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()

	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/stream")
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream never started")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	if err := srv.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown with a stream open: %v after %v", err, time.Since(start))
	}
	select {
	case <-ended:
	default:
		t.Error("Shutdown returned but the stream's handler is still running")
	}
	if err := <-served; err != http.ErrServerClosed {
		t.Errorf("Serve returned %v", err)
	}
}
