package push

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	// Subject tells a push service how to reach whoever runs the sender,
	// which the standard requires. It is the project's address: the
	// owner's own is not given to anyone.
	Subject = "https://github.com/olivwebf/tailcoat"

	sendTimeout = 20 * time.Second
	// keepFor is how long a push service holds a message for a device
	// that is switched off or out of reach.
	keepFor = 24 * time.Hour
	// queueLen is how many messages can wait to be sent. Alerts fire a
	// few at a time at most.
	queueLen = 64
	// sendAtOnce is how many requests are made at the same time.
	sendAtOnce = 8
	// flushFor is how long the sender goes on after the agent is told to
	// stop, to send what is waiting.
	flushFor = 5 * time.Second
)

// Message is one notification.
type Message struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	// Tag names what the notification is about. A later one with the
	// same tag takes the earlier one's place on the device.
	Tag string `json:"tag,omitempty"`
	// Urgent asks the push service to wake a sleeping device for it.
	Urgent bool `json:"-"`
}

// ErrGone means the push service says the subscription no longer exists:
// the browser was uninstalled, or its permission was withdrawn.
var ErrGone = errors.New("the browser is no longer subscribed")

// Sender delivers messages to every subscription in a store.
type Sender struct {
	Store *Store
	Log   *slog.Logger
	// Client makes the requests. Nil means one that connects only to
	// public addresses and follows no redirect.
	Client *http.Client
	// Now is the clock. Nil means time.Now.
	Now func() time.Time

	once  sync.Once
	queue chan Message

	mu      sync.Mutex
	failing map[string]bool
}

func (s *Sender) init() {
	s.once.Do(func() {
		s.queue = make(chan Message, queueLen)
		s.failing = map[string]bool{}
		if s.Client == nil {
			s.Client = newClient()
		}
		if s.Now == nil {
			s.Now = time.Now
		}
	})
}

// newClient returns the client notifications are sent with.
func newClient() *http.Client {
	dialer := &net.Dialer{
		Timeout: 10 * time.Second,
		// This runs once a name has been resolved, on the address
		// about to be connected to.
		Control: func(network, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !publicAddr(ap.Addr()) || ap.Port() != 443 {
				return errors.New("not a public address")
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: sendTimeout,
		// A push service has no reason to send the agent elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			// No proxy: the check above is on the address connected
			// to, and must be the push service's.
			Proxy:                 nil,
			DialContext:           dialer.DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2:     true,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			MaxIdleConns:          8,
			IdleConnTimeout:       90 * time.Second,
		},
	}
}

// Notify queues a message for every subscription. It never waits: if the
// queue is full the message is dropped and the log says so.
func (s *Sender) Notify(m Message) {
	s.init()
	select {
	case s.queue <- m:
	default:
		s.Log.Warn("a notification was not sent: too many are waiting")
	}
}

// Run sends what is queued until ctx ends, and then for a few seconds more
// if anything is still waiting.
func (s *Sender) Run(ctx context.Context) {
	s.init()
	// A message being sent when the agent is told to stop is not cut
	// off: sending has its own context, which ends a little later.
	sending, cancel := context.WithCancel(context.Background())
	defer cancel()
	for {
		select {
		case <-ctx.Done():
			time.AfterFunc(flushFor, cancel)
			for {
				select {
				case m := <-s.queue:
					s.broadcast(sending, m)
				default:
					return
				}
			}
		case m := <-s.queue:
			s.broadcast(sending, m)
		}
	}
}

// broadcast sends one message to every subscription.
func (s *Sender) broadcast(ctx context.Context, m Message) {
	subs := s.Store.List()
	slots := make(chan struct{}, sendAtOnce)
	var wg sync.WaitGroup
	for _, sub := range subs {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			err := s.Send(ctx, sub, m)
			s.report(sub, err)
		}()
	}
	wg.Wait()
}

// report logs how a send went: a failure once, until that subscription
// works again.
func (s *Sender) report(sub Subscription, err error) {
	id := sub.ID()
	if errors.Is(err, ErrGone) {
		s.Store.Remove(id)
		s.Log.Info("a device no longer receives notifications: its browser is not subscribed any more", "login", sub.Login, "node", sub.Node)
		err = nil
	}
	s.mu.Lock()
	was := s.failing[id]
	if err == nil {
		delete(s.failing, id)
	} else {
		s.failing[id] = true
	}
	s.mu.Unlock()
	if err != nil && !was {
		s.Log.Warn("a notification could not be sent", "login", sub.Login, "node", sub.Node, "err", err)
	}
}

// Send delivers one message to one subscription, trying a second time if
// the push service could not be reached or was briefly unable.
func (s *Sender) Send(ctx context.Context, sub Subscription, m Message) error {
	s.init()
	err := s.send(ctx, sub, m)
	var again retryable
	if errors.As(err, &again) {
		select {
		case <-ctx.Done():
			return err
		case <-time.After(2 * time.Second):
		}
		err = s.send(ctx, sub, m)
	}
	return err
}

// retryable is a failure that may not happen a second time.
type retryable struct{ error }

func (s *Sender) send(ctx context.Context, sub Subscription, m Message) error {
	origin, err := checkEndpoint(sub.Endpoint, s.Store.known)
	if err != nil {
		return err
	}
	public, auth, err := sub.keys()
	if err != nil {
		return err
	}
	payload, err := json.Marshal(m)
	if err != nil {
		return err
	}
	body, err := Encrypt(payload, public, auth)
	if err != nil {
		return err
	}
	who, err := authorization(s.Store.key, origin, Subject, s.Now())
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.Endpoint, strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("TTL", fmt.Sprint(int(keepFor.Seconds())))
	req.Header.Set("Authorization", who)
	if m.Urgent {
		req.Header.Set("Urgency", "high")
	} else {
		req.Header.Set("Urgency", "normal")
	}
	if m.Tag != "" {
		// Of two undelivered messages about the same thing, the push
		// service keeps the later.
		req.Header.Set("Topic", EndpointID("topic:"+m.Tag))
	}
	resp, err := s.Client.Do(req)
	if err != nil {
		// The error names the address, which is not to be logged.
		return retryable{errors.New("the push service could not be reached")}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return ErrGone
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return retryable{fmt.Errorf("the push service answered %d", resp.StatusCode)}
	}
	return fmt.Errorf("the push service refused the message (%d)", resp.StatusCode)
}
