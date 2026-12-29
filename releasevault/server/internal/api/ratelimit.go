package api

import (
	"sync"
	"time"
)

// LoginLimiter provides an in-memory sliding-window brute-force guard per client IP.
type LoginLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	attempts    map[string][]time.Time
}

func NewLoginLimiter(maxFailures int, window time.Duration) *LoginLimiter {
	if maxFailures <= 0 {
		maxFailures = 10
	}
	if window <= 0 {
		window = 5 * time.Minute
	}
	return &LoginLimiter{
		maxFailures: maxFailures,
		window:      window,
		attempts:    make(map[string][]time.Time),
	}
}

func (l *LoginLimiter) Allow(key string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-l.window)
	valid := l.pruneKeyLocked(key, cutoff)
	if len(valid) < l.maxFailures {
		return true, 0
	}
	retryAfter := int(valid[0].Add(l.window).Sub(now).Seconds()) + 1
	if retryAfter < 1 {
		retryAfter = 1
	}
	return false, retryAfter
}

func (l *LoginLimiter) RecordFailure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := time.Now()
	if len(l.attempts) > 1024 {
		cutoff := now.Add(-l.window)
		for k := range l.attempts {
			l.pruneKeyLocked(k, cutoff)
		}
	}
	valid := l.pruneKeyLocked(key, now.Add(-l.window))
	l.attempts[key] = append(valid, now)
}

func (l *LoginLimiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.attempts, key)
}

func (l *LoginLimiter) pruneKeyLocked(key string, cutoff time.Time) []time.Time {
	list := l.attempts[key]
	if len(list) == 0 {
		return nil
	}
	out := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			out = append(out, ts)
		}
	}
	if len(out) == 0 {
		delete(l.attempts, key)
		return nil
	}
	l.attempts[key] = out
	return out
}
