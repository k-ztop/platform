// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-30
// Purpose: Aggregation of repeated permit decisions into one event per window (decision event volume).

package server

import (
	"maps"
	"strings"
	"sync"
	"time"
)

// Repeated permits (draft): with Publisher.Aggregate set, a permit of grade O
// without obligations or trust exceptions is written in full the first time its key (subject,
// resource, action, result, reason codes, model cell, policy revision, PEP, session) is seen in a
// window; the same decisions after it in the window are only counted, and when the window ends one
// more event of the same kind carries the count (data.aggregate {count, first_time, last_time,
// window_s}). Denials, step-up, conditional permits, trust exceptions and C·S grade decisions are
// always written one by one. The summed decisions have no decision id or token jti of their own:
// the window's event carries the first decision's id (its data is that decision's, with the count),
// so the evidence lookup by decision id finds the first one.
// Measured 2 KB per decision in the events table (dev04 2026-10-30): at 1,000 decisions a second
// that is 180 GB a day, for the one-year floor of access records.

// aggregateTick: how often finished windows are written.
var aggregateTick = time.Second

// maxOpenWindows: open windows kept at most (about 1 KB each); a new key beyond it is written in
// full instead of being counted.
var maxOpenWindows = 100_000

type aggEntry struct {
	start, last time.Time
	count       int // decisions after the first in this window
	data        map[string]any
	ext         map[string]string
}

type aggregator struct {
	mu     sync.Mutex
	window time.Duration
	open   map[string]*aggEntry
	ended  []*aggEntry // windows a new decision replaced before the tick wrote them
	emit   func(data map[string]any, ext map[string]string)
	now    func() time.Time
	stop   chan struct{}
	done   chan struct{}
}

func newAggregator(window time.Duration, emit func(map[string]any, map[string]string)) *aggregator {
	a := &aggregator{window: window, open: map[string]*aggEntry{}, emit: emit, now: time.Now, stop: make(chan struct{}), done: make(chan struct{})}
	go a.loop()
	return a
}

// aggregable: a plain permit of grade O.
func aggregable(data map[string]any) bool {
	if data["outcome"] != "allow" || data["result"] != "permit" {
		return false
	}
	if g, _ := data["n2sf_grade"].(string); g != "" && g != "O" {
		return false
	}
	if o, _ := data["obligations"].([]any); len(o) > 0 {
		return false
	}
	_, exc := data["trust_exceptions"]
	return !exc
}

func aggKey(data map[string]any, ext map[string]string) string {
	part := func(v any) string {
		switch x := v.(type) {
		case map[string]any:
			return str(x["type"]) + ":" + str(x["id"])
		case []string:
			return strings.Join(x, ",")
		case nil:
			return ""
		default:
			return str(x)
		}
	}
	cell := ""
	if m, ok := data["matrix_cell"].(map[string]any); ok {
		cell = part(m["level"]) + "/" + strings.Join(toStrings(m["subject_classes"]), ",")
	}
	return strings.Join([]string{part(data["actor"]), part(data["target"]), part(data["action"]), part(data["result"]),
		part(data["reason_codes"]), part(data["site"]), cell, ext["policyrev"], ext["pepid"], ext["sessionid"]}, "|")
}

func toStrings(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			out = append(out, str(e))
		}
		return out
	}
	return nil
}

// add: true when the decision was counted into an open window (not to be written now).
func (a *aggregator) add(data map[string]any, ext map[string]string) bool {
	k := aggKey(data, ext)
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if e, ok := a.open[k]; ok {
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
	a.open[k] = &aggEntry{start: now, last: now, data: data, ext: ext}
	return false
}

// flush writes the windows that ended (all of them with force).
func (a *aggregator) flush(force bool) {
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
		delete(d, "decision_token_jti")
		d["aggregate"] = map[string]any{"count": e.count, "first_time": e.start.UTC().Format(time.RFC3339Nano),
			"last_time": e.last.UTC().Format(time.RFC3339Nano), "window_s": int(a.window / time.Second)}
		// decisionid (required on decision events, rules.v1): the window's first decision, whose
		// data this event repeats with the count
		ext := map[string]string{"subject": e.ext["subject"], "sessionid": e.ext["sessionid"], "policyrev": e.ext["policyrev"], "pepid": e.ext["pepid"],
			"decisionid": e.ext["decisionid"]}
		a.emit(d, ext)
	}
}

func (a *aggregator) loop() {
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

func (a *aggregator) close() {
	select {
	case <-a.stop:
	default:
		close(a.stop)
	}
	<-a.done
}
