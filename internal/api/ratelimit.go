package api

import (
	"sync"
	"time"
)

const (
	// requestRate is how many requests a second one device may make,
	// sustained. A page showing a dashboard makes one or two.
	requestRate = 10

	// requestBurst is how many it may make at once after being idle, as
	// when the page opens and loads every section's data together.
	requestBurst = 40

	// maxRequestBody bounds the body of any request.
	// The only bodies in the protocol are a few hundred bytes.
	maxRequestBody = 64 << 10

	// rateLimiterIdle is how long a device's allowance is remembered
	// after its last request. By then it is back to a full burst, so
	// forgetting it changes nothing.
	rateLimiterIdle = time.Minute
)

// rateLimiter gives each device a token bucket: requestBurst tokens,
// refilled at requestRate a second, one spent per request.
//
// It exists so that one device, or whoever has stolen one, cannot
// keep the agent busy at the expense of the others or of the server. Some
// requests cost more than they look: the service list runs systemctl.
type rateLimiter struct {
	rate  float64
	burst float64
	now   func() time.Time

	mu      sync.Mutex
	buckets map[string]*bucket
	swept   time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

func newRateLimiter(rate, burst float64) *rateLimiter {
	return &rateLimiter{rate: rate, burst: burst, now: time.Now, buckets: map[string]*bucket{}}
}

// allow reports whether the device may make a request now, and spends a
// token if so.
func (l *rateLimiter) allow(deviceID string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()

	// Forget devices that have been quiet. The map can then hold no more
	// entries than there are devices active within the last minute.
	if now.Sub(l.swept) >= rateLimiterIdle {
		for id, b := range l.buckets {
			if now.Sub(b.at) >= rateLimiterIdle {
				delete(l.buckets, id)
			}
		}
		l.swept = now
	}

	b := l.buckets[deviceID]
	if b == nil {
		b = &bucket{tokens: l.burst, at: now}
		l.buckets[deviceID] = b
	}
	if elapsed := now.Sub(b.at).Seconds(); elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
	}
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
