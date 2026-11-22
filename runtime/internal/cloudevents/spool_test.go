// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests that spooled event batches are delivered later, also across a restart.

package cloudevents

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// RT-17: batches that ztop-events cannot take wait in the spool and are delivered later,
// also across a restart of the publisher.
func TestSpoolDeliversLater(t *testing.T) {
	var up atomic.Bool
	var got atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !up.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		got.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	dir := t.TempDir()
	p := New(ts.URL, "default", "pep-agent", "a-0", ts.Client(), nil)
	if err := p.EnableSpool(dir, 0, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	p.Publish(p.Event("enforcement", map[string]any{"x": 1}, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p.Close(ctx)
	if p.Spooled() != 1 || p.Dropped() != 0 {
		t.Fatalf("spooled %d dropped %d, want 1 0", p.Spooled(), p.Dropped())
	}
	// A new publisher on the same spool delivers once ztop-events is back.
	up.Store(true)
	p2 := New(ts.URL, "default", "pep-agent", "a-0", ts.Client(), nil)
	if err := p2.EnableSpool(dir, 0, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	defer p2.Close(ctx)
	end := time.Now().Add(3 * time.Second)
	for p2.Spooled() > 0 && time.Now().Before(end) {
		time.Sleep(20 * time.Millisecond)
	}
	if p2.Spooled() != 0 || got.Load() != 1 {
		t.Errorf("after recovery: spooled %d delivered %d", p2.Spooled(), got.Load())
	}
}
