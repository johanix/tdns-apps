/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"net/netip"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	l, now := newLimiter(1, 3, 2), time.Now()
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	if !l.start(a, now) || !l.start(a, now) {
		t.Fatal("two at once are refused")
	}
	if l.start(a, now) {
		t.Error("a third at once is let through")
	}
	l.end(a)
	if !l.start(a, now) {
		t.Error("refused after one has ended")
	}
	l.end(a)
	if l.start(a, now) {
		t.Error("a fourth in no time is let through")
	}
	if !l.start(b, now) {
		t.Error("one client's limit stops another")
	}
	if !l.start(a, now.Add(time.Second)) {
		t.Error("refused after a second")
	}
	l.end(a)
	l.end(a)
	l.end(b)
	l.take(b, now.Add(time.Hour))
	if len(l.m) != 1 {
		t.Errorf("%d clients are remembered after an hour", len(l.m))
	}
}

func TestClientKey(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1": "192.0.2.1", "::ffff:192.0.2.1": "192.0.2.1",
		"2001:db8:1:2:3::4": "2001:db8:1:2::", "2001:db8:1:2::9": "2001:db8:1:2::",
	} {
		if got := clientKey(netip.MustParseAddr(in)); got.String() != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
