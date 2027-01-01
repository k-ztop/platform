// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-12-25
// Purpose: Tests for decisions while the PDP is away: C and S denied, anything else decided by the local PDP.

package pepsdk

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestCutOffGrades(t *testing.T) {
	var localCalls atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		localCalls.Add(1)
		_, _ = w.Write([]byte(`{"decision":true,"context":{"decision_id":"d-local","reason_codes":["ALLOW_POLICY"],"ttl":300}}`))
	}))
	defer local.Close()
	away := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer away.Close()
	ctx := context.Background()
	grade := func(g string) Request {
		r := Request{Subject: Entity{Type: "user", ID: "u-1"}, Resource: Entity{Type: "web_page", ID: "/doc"}, Action: Action{Name: "read"}}
		if g != "" {
			r.Resource.Properties = map[string]any{"n2sf_grade": g}
		}
		return r
	}
	for _, mode := range []string{FailDeny, FailAllow, FailCache} {
		c, err := New(Config{PDP: away.URL, LocalPDP: local.URL, Failsafe: mode})
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range []string{"C", "S"} {
			before := localCalls.Load()
			d, err := c.Evaluate(ctx, grade(g))
			if err != nil || d.Decision || !d.Has(DenyUnavailable) || d.Source != "offline" || localCalls.Load() != before {
				t.Errorf("%s grade %s: %+v %v (local asked %d times)", mode, g, d, err, localCalls.Load()-before)
			}
		}
		for _, g := range []string{"O", ""} {
			before := localCalls.Load()
			for range 2 { // not cached: asked each time, so the PDP decides again once it is back
				d, err := c.Evaluate(ctx, grade(g))
				if err != nil || !d.Decision || d.Context.DecisionID != "d-local" || d.Source != "offline" {
					t.Errorf("%s grade %q: %+v %v", mode, g, d, err)
				}
			}
			if localCalls.Load() != before+2 {
				t.Errorf("%s grade %q: local asked %d times, want 2", mode, g, localCalls.Load()-before)
			}
		}
		// a batch follows the same rule per request
		ds, err := c.Evaluations(ctx, []Request{grade("O"), grade("C")})
		if err != nil || len(ds) != 2 || !ds[0].Decision || ds[1].Decision {
			t.Errorf("%s batch: %+v %v", mode, ds, err)
		}
	}
	// the local PDP is away too: failsafe as without one
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	c, _ := New(Config{PDP: away.URL, LocalPDP: gone.URL, Failsafe: FailAllow})
	if d, _ := c.Evaluate(ctx, grade("O")); !d.Decision || !d.Has(AllowFailsafe) {
		t.Errorf("both away, failsafe allow, grade O: %+v", d)
	}
	if d, _ := c.Evaluate(ctx, grade("S")); d.Decision {
		t.Errorf("both away, failsafe allow, grade S: %+v", d)
	}
}

// The PDP goes away, or answers that it is cut off from the centre: the cached permits for C, S
// and requests without a grade are dropped at once; the cached grade O permit stays.
func TestCutOffDropsCachedHighRiskPermits(t *testing.T) {
	for _, how := range []string{"no answer", "DENY_GRADE_DISCONNECTED"} {
		var state atomic.Int32 // 0 up, 1 away, 2 cut off from the centre
		pdp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			switch state.Load() {
			case 1:
				w.WriteHeader(http.StatusBadGateway)
			case 2:
				_, _ = w.Write([]byte(`{"decision":false,"context":{"decision_id":"d","reason_codes":["DENY_GRADE_DISCONNECTED"],"ttl":0}}`))
			default:
				_, _ = w.Write([]byte(`{"decision":true,"context":{"decision_id":"d","reason_codes":["ALLOW_POLICY"],"ttl":300}}`))
			}
		}))
		ctx := context.Background()
		req := func(sub, g string) Request {
			r := Request{Subject: Entity{Type: "user", ID: sub}, Resource: Entity{Type: "web_page", ID: "/doc"}, Action: Action{Name: "read"}}
			if g != "" {
				r.Resource.Properties = map[string]any{"n2sf_grade": g}
			}
			return r
		}
		c, err := New(Config{PDP: pdp.URL})
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range []string{"C", "S", "", "O"} {
			if d, _ := c.Evaluate(ctx, req("u-1", g)); !d.Decision {
				t.Fatalf("%s grade %q: %+v", how, g, d)
			}
			if d, _ := c.Evaluate(ctx, req("u-1", g)); d.Source != "cache" {
				t.Fatalf("%s grade %q not cached: %+v", how, g, d)
			}
		}
		if how == "no answer" {
			state.Store(1)
		} else {
			state.Store(2)
		}
		_, _ = c.Evaluate(ctx, req("u-2", "C")) // this one has to ask and finds the centre away
		for _, g := range []string{"C", "S", ""} {
			if d, _ := c.Evaluate(ctx, req("u-1", g)); d.Decision || d.Source == "cache" {
				t.Errorf("%s grade %q still served from the cache: %+v", how, g, d)
			}
		}
		if d, _ := c.Evaluate(ctx, req("u-1", "O")); !d.Decision || d.Source != "cache" {
			t.Errorf("%s grade O: %+v", how, d)
		}
		pdp.Close()
	}
}
