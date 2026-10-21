// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Test that the SDK asks a late permit again and does not cache it.

package pepsdk

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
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
	c.Evaluate(context.Background(), req)
	if calls.Load() != 2 {
		t.Fatalf("old revision: %d PDP calls, want 2", calls.Load())
	}
	calls.Store(0)
	c.Evaluate(context.Background(), req)
	if calls.Load() != 2 {
		t.Fatalf("old revision was cached: %d calls, want 2 again", calls.Load())
	}
	rev.Store(5)
	calls.Store(0)
	c.Evaluate(context.Background(), req)
	c.Evaluate(context.Background(), req)
	if calls.Load() != 1 {
		t.Fatalf("current revision: %d calls, want 1 (then cached)", calls.Load())
	}
}
