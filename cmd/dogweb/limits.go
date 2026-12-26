/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"net/netip"
	"sync"
	"time"
)

// limiter is a token bucket for each address: rate a second, burst at once,
// and with start and end, at most running at the same time.
type limiter struct {
	rate, burst float64
	running     int

	mu     sync.Mutex
	pruned time.Time
	m      map[netip.Addr]*bucket
}

type bucket struct {
	tokens  float64
	last    time.Time
	running int
}

func newLimiter(rate, burst float64, running int) *limiter {
	return &limiter{rate: rate, burst: burst, running: running, m: map[netip.Addr]*bucket{}}
}

func (l *limiter) take(key netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.takeLocked(key, now) != nil
}

// start is take for something that runs until end.
func (l *limiter) start(key netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := l.m[key]; b != nil && b.running >= l.running {
		return false
	}
	b := l.takeLocked(key, now)
	if b == nil {
		return false
	}
	b.running++
	return true
}

func (l *limiter) end(key netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.m[key].running--
}

func (l *limiter) takeLocked(key netip.Addr, now time.Time) *bucket {
	if now.Sub(l.pruned) > time.Minute {
		l.pruned = now
		for k, b := range l.m {
			if b.running == 0 && l.level(b, now) >= l.burst {
				delete(l.m, k)
			}
		}
	}
	b := l.m[key]
	if b == nil {
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	b.tokens, b.last = l.level(b, now), now
	if b.tokens < 1 {
		return nil
	}
	b.tokens--
	return b
}

func (l *limiter) level(b *bucket, now time.Time) float64 {
	return min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
}

// clientKey is what the limits count a client as: its address, or the /64 it
// is in, since an IPv6 client has all of that to choose from.
func clientKey(a netip.Addr) netip.Addr {
	if a = a.Unmap().WithZone(""); a.Is6() {
		return netip.PrefixFrom(a, 64).Masked().Addr()
	}
	return a
}
