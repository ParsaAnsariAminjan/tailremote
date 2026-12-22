package main

import (
	"math"
	"sync"
	"time"
)

// limiter is a small in-memory token-bucket rate limiter keyed by string
// (client IP or host ID). It is deliberately dependency-free.
type limiter struct {
	mu     sync.Mutex
	m      map[string]*bucket
	burst  float64
	perSec float64
}

type bucket struct {
	tokens float64
	last   time.Time
}

// newLimiter allows `burst` events at once and then one event per `every`.
func newLimiter(burst int, every time.Duration) *limiter {
	return &limiter{
		m:      make(map[string]*bucket),
		burst:  float64(burst),
		perSec: 1 / every.Seconds(),
	}
}

func (l *limiter) Allow(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.m[key]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	b.tokens = math.Min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.perSec)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// sweep drops buckets that have been idle long enough to be full again.
func (l *limiter) sweep(maxIdle time.Duration) {
	cutoff := time.Now().Add(-maxIdle)
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, b := range l.m {
		if b.last.Before(cutoff) {
			delete(l.m, k)
		}
	}
}
