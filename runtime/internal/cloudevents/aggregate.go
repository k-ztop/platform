// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-30
// Purpose: Aggregation of repeated events into one event per window (decision and enforcement event volume).

package cloudevents

import (
	"maps"
	"sync"
	"time"
)

// Repeated events (TTA-4 5.5.1·5.5.2 draft, EV-1·EV-7 안): the caller decides which events may
// be summed (plain permits of grade O) and their key (the PDP: subject, resource, action, result,
// policy revision, PEP, session; the PEP Agent: subject, resource, action, mode, session). The
// first event of a key in a window is written in full by the caller; the same events after it in
// the window are only counted, and when the window ends one more event carries the count
// (data.aggregate {count, first_time, last_time, window_s}, the first event's data and
// extensions otherwise). Measured in the events table: 2 KB per decision (dev04 2026-10-30) and
// 1.2 KB per enforcement (2026-11-02); with both for every request, 1,000 requests a second are
// about 285 GB a day, for the one-year floor of access records.

// aggregateTick: how often finished windows are written.
var aggregateTick = time.Second

// maxOpenWindows: open windows kept at most (about 1 KB each); a new key beyond it is written in
// full instead of being counted.
var maxOpenWindows = 100_000

type aggEntry struct {
	start, last time.Time
	count       int // events after the first in this window
	data        map[string]any
	ext         map[string]string
}

// Aggregator sums repeated events per key and window (see above).
type Aggregator struct {
	mu     sync.Mutex
	window time.Duration
	open   map[string]*aggEntry
	ended  []*aggEntry // windows a new event replaced before the tick wrote them
	emit   func(data map[string]any, ext map[string]string)
	now    func() time.Time
	stop   chan struct{}
	done   chan struct{}
}

// NewAggregator starts one: emit writes a window's event (its data a copy of the first event's
// with "aggregate" set, its extensions the first event's, for the caller to trim).
func NewAggregator(window time.Duration, emit func(data map[string]any, ext map[string]string)) *Aggregator {
	a := &Aggregator{window: window, open: map[string]*aggEntry{}, emit: emit, now: time.Now, stop: make(chan struct{}), done: make(chan struct{})}
	go a.loop()
	return a
}

// Add: true when the event was counted into an open window (not to be written now).
func (a *Aggregator) Add(key string, data map[string]any, ext map[string]string) bool {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if e, ok := a.open[key]; ok {
		if now.Sub(e.start) < a.window {
			e.count++
			e.last = now
			return true
		}
		if e.count > 0 {
			a.ended = append(a.ended, e)
		}
	} else if len(a.open) >= maxOpenWindows {
		return false
	}
	a.open[key] = &aggEntry{start: now, last: now, data: data, ext: ext}
	return false
}

// flush writes the windows that ended (all of them with force).
func (a *Aggregator) flush(force bool) {
	now := a.now()
	a.mu.Lock()
	out := a.ended
	a.ended = nil
	for k, e := range a.open {
		if force || now.Sub(e.start) >= a.window {
			delete(a.open, k)
			if e.count > 0 {
				out = append(out, e)
			}
		}
	}
	a.mu.Unlock()
	for _, e := range out {
		d := maps.Clone(e.data)
		d["aggregate"] = map[string]any{"count": e.count, "first_time": e.start.UTC().Format(time.RFC3339Nano),
			"last_time": e.last.UTC().Format(time.RFC3339Nano), "window_s": int(a.window / time.Second)}
		a.emit(d, maps.Clone(e.ext))
	}
}

func (a *Aggregator) loop() {
	defer close(a.done)
	t := time.NewTicker(aggregateTick)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			a.flush(false)
		case <-a.stop:
			a.flush(true)
			return
		}
	}
}

// Close writes every open window and stops.
func (a *Aggregator) Close() {
	select {
	case <-a.stop:
	default:
		close(a.stop)
	}
	<-a.done
}
