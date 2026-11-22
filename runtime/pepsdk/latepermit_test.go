// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Test that the SDK asks a late permit again and does not cache it (PCH-T22).

package pepsdk

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestLatePermitIsAskedAgain(t *testing.T) { // PCH-T22
	var c *Client
	var calls atomic.Int32
	pdp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			c.Invalidate("user", "u-1") // a CAEP signal or F5 reevaluate while the PDP decides
			_, _ = w.Write([]byte(`{"decision":true,"context":{"decision_id":"d-1","ttl":300}}`))
			return
		}
		_, _ = w.Write([]byte(`{"decision":false,"context":{"decision_id":"d-2","reason_codes":["DENY_RISK"]}}`))
	}))
	defer pdp.Close()
	var err error
	if c, err = New(Config{PDP: pdp.URL}); err != nil {
		t.Fatal(err)
	}
	req := Request{Subject: Entity{Type: "user", ID: "u-1"}, Resource: Entity{Type: "web_page", ID: "/s"}, Action: Action{Name: "read"}}
	d, err := c.Evaluate(context.Background(), req)
	if err != nil || d.Decision || calls.Load() != 2 {
		t.Fatalf("decision %v err %v after %d calls, want the second answer (deny)", d.Decision, err, calls.Load())
	}
	// the next request asks the PDP again: nothing was cached
	if _, _ = c.Evaluate(context.Background(), req); calls.Load() != 3 {
		t.Fatal("a decision asked across an invalidation was cached")
	}
}

// A permit read on a context older than a revision given to NoteContextRevision is asked again
// and not cached while the PDP still reads the old one (decision context_revisions, PCH-T22).
func TestOldContextRevision(t *testing.T) {
	var calls, rev atomic.Int64
	rev.Store(4)
	pdp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		fmt.Fprintf(w, `{"decision":true,"context":{"decision_id":"d-1","ttl":300,"context_snapshot_id":"s",`+
			`"context_revisions":[{"entity_type":"user","entity_id":"u-1","revision":%d}]}}`, rev.Load())
	}))
	defer pdp.Close()
	c, err := New(Config{PDP: pdp.URL})
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Subject: Entity{Type: "user", ID: "u-1"}, Resource: Entity{Type: "web_page", ID: "/s"}, Action: Action{Name: "read"}}
	d, _ := c.Evaluate(context.Background(), req)
	if len(d.Context.ContextRevisions) != 1 || d.Context.ContextSnapshotID != "s" || d.Context.Extra != nil {
		t.Fatalf("context revisions not read: %+v", d.Context)
	}
	c.NoteContextRevision("user", "u-1", 5)
	c.Invalidate("user", "u-1")
	calls.Store(0)
	_, _ = c.Evaluate(context.Background(), req)
	if calls.Load() != 2 {
		t.Fatalf("old revision: %d PDP calls, want 2", calls.Load())
	}
	calls.Store(0)
	_, _ = c.Evaluate(context.Background(), req)
	if calls.Load() != 2 {
		t.Fatalf("old revision was cached: %d calls, want 2 again", calls.Load())
	}
	rev.Store(5)
	calls.Store(0)
	_, _ = c.Evaluate(context.Background(), req)
	_, _ = c.Evaluate(context.Background(), req)
	if calls.Load() != 1 {
		t.Fatalf("current revision: %d calls, want 1 (then cached)", calls.Load())
	}
}

// A permit late twice is not used: deny POLICY_CONTEXT_INCOMPLETE (PCH-T22, as the PDP does).
func TestPermitLateTwiceIsDenied(t *testing.T) {
	var c *Client
	var calls atomic.Int32
	pdp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		c.Invalidate("user", "u-1")
		_, _ = w.Write([]byte(`{"decision":true,"context":{"decision_id":"d-1","ttl":300}}`))
	}))
	defer pdp.Close()
	c, _ = New(Config{PDP: pdp.URL})
	req := Request{Subject: Entity{Type: "user", ID: "u-1"}, Resource: Entity{Type: "web_page", ID: "/s"}, Action: Action{Name: "read"}}
	d, err := c.Evaluate(context.Background(), req)
	if err != nil || d.Decision || !d.Has(DenyContextChanged) || calls.Load() != 2 {
		t.Fatalf("late twice: %+v err %v after %d calls", d, err, calls.Load())
	}
}

// Batch evaluations check late permits too: a late one is asked again on its own and not cached.
func TestBatchLatePermitIsAskedAgain(t *testing.T) {
	var c *Client
	var batch, single atomic.Int32
	pdp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/access/v1/evaluations" {
			batch.Add(1)
			c.Invalidate("user", "u-1") // a signal while the PDP decides the batch
			_, _ = w.Write([]byte(`{"evaluations":[{"decision":true,"context":{"decision_id":"d-1","ttl":300}},` +
				`{"decision":true,"context":{"decision_id":"d-2","ttl":300}}]}`))
			return
		}
		single.Add(1)
		_, _ = w.Write([]byte(`{"decision":false,"context":{"decision_id":"d-3","reason_codes":["DENY_RISK"]}}`))
	}))
	defer pdp.Close()
	c, _ = New(Config{PDP: pdp.URL})
	c.Invalidate("user", "nobody") // the first invalidation ever makes every snapshot stale; start after it
	u1 := Request{Subject: Entity{Type: "user", ID: "u-1"}, Resource: Entity{Type: "web_page", ID: "/s"}, Action: Action{Name: "read"}}
	u2 := Request{Subject: Entity{Type: "user", ID: "u-2"}, Resource: Entity{Type: "web_page", ID: "/s"}, Action: Action{Name: "read"}}
	ds, err := c.Evaluations(context.Background(), []Request{u1, u2})
	if err != nil || ds[0].Decision || !ds[1].Decision || single.Load() != 1 {
		t.Fatalf("batch: u-1 %v u-2 %v err %v, single asks %d", ds[0].Decision, ds[1].Decision, err, single.Load())
	}
	// u-2 was not touched and is cached; u-1's late permit was not
	if _, _ = c.Evaluations(context.Background(), []Request{u2}); batch.Load() != 1 {
		t.Fatal("u-2 permit not cached")
	}
}

// A permit is kept at most 300 s whatever ttl the PDP gives.
func TestPermitCacheIsBounded(t *testing.T) {
	pdp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"decision":true,"context":{"decision_id":"d-1","ttl":86400}}`))
	}))
	defer pdp.Close()
	c, _ := New(Config{PDP: pdp.URL})
	req := Request{Subject: Entity{Type: "user", ID: "u-1"}, Resource: Entity{Type: "web_page", ID: "/s"}, Action: Action{Name: "read"}}
	_, _ = c.Evaluate(context.Background(), req)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.cache {
		if d := time.Until(e.expires); d > MaxCacheTTL {
			t.Fatalf("kept %s", d)
		}
	}
}
