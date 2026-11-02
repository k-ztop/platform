// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-30
// Purpose: Tests for the aggregation of repeated events into one event per window.

package cloudevents

import (
	"sync"
	"testing"
	"time"
)

// A window ends: its count is written, and the next decision opens a new window (also when the
// tick has not come yet).
func TestAggregatorWindows(t *testing.T) {
	var mu sync.Mutex
	var out []map[string]any
	now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	a := &Aggregator{window: time.Minute, open: map[string]*aggEntry{}, now: func() time.Time { return now },
		emit: func(d map[string]any, _ map[string]string) { mu.Lock(); out = append(out, d); mu.Unlock() }}
	k := func(d map[string]any) string { return d["actor"].(map[string]any)["id"].(string) }
	data := map[string]any{"outcome": "allow", "result": "permit", "actor": map[string]any{"type": "user", "id": "u"}}
	if a.Add(k(data), data, nil) || !a.Add(k(data), data, nil) || !a.Add(k(data), data, nil) {
		t.Fatal("first written, the next two counted")
	}
	now = now.Add(61 * time.Second)
	if a.Add(k(data), data, nil) {
		t.Fatal("after the window: written again")
	}
	a.flush(false)
	if len(out) != 1 || out[0]["aggregate"].(map[string]any)["count"] != 2 {
		t.Fatalf("ended window: %v", out)
	}
	now = now.Add(61 * time.Second)
	a.flush(false)
	if len(out) != 1 {
		t.Errorf("a window without repeats writes nothing more: %v", out)
	}
	old := maxOpenWindows
	maxOpenWindows = 1
	defer func() { maxOpenWindows = old }()
	other := map[string]any{"outcome": "allow", "result": "permit", "actor": map[string]any{"type": "user", "id": "v"}}
	a.Add(k(data), data, nil)
	for range 2 {
		if a.Add(k(other), other, nil) {
			t.Error("beyond the open windows: written in full")
		}
	}
}
