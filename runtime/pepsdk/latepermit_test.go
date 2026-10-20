// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Test that the SDK asks a late permit again and does not cache it.

package pepsdk

import (
	"context"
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
