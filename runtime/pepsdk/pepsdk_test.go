// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for the Go PEP SDK client against a fake PDP.

package pepsdk

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// fakePDP permits read with a watermark obligation (ttl 60) and denies the rest (ttl 0).
type fakePDP struct {
	calls atomic.Int32
	down  atomic.Bool
	batch bool // serve /access/v1/evaluations
}

func (f *fakePDP) decide(q map[string]any) map[string]any {
	act, _ := q["action"].(map[string]any)
	if act["name"] == "read" {
		return map[string]any{"decision": true, "context": map[string]any{"decision_id": "d-1", "ttl": 60,
			"policy_revision": "default:base@3", "obligations": []any{map[string]any{"type": "watermark", "params": map[string]any{"text": "x"}}},
			"risk_score": 12}}
	}
	return map[string]any{"decision": false, "context": map[string]any{"decision_id": "d-2", "ttl": 0,
		"reason_codes": []any{"DENY_STEP_UP"}, "obligations": []any{map[string]any{"type": "step_up", "params": map[string]any{"acr_values": "loa3"}}}}}
}

func (f *fakePDP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.calls.Add(1)
	if f.down.Load() {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	b, _ := io.ReadAll(r.Body)
	var body map[string]any
	if json.Unmarshal(b, &body) != nil {
		http.Error(w, "bad", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/access/v1/evaluation":
		if sub, _ := body["subject"].(map[string]any); sub["type"] == "" {
			http.Error(w, "subject is required", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(f.decide(body))
	case "/access/v1/evaluations":
		if !f.batch {
			http.NotFound(w, r)
			return
		}
		var out []any
		for _, it := range body["evaluations"].([]any) {
			out = append(out, f.decide(it.(map[string]any)))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"evaluations": out})
	default:
		http.NotFound(w, r)
	}
}

func req(action, grade string) Request {
	return Request{Subject: Entity{Type: "user", ID: "u-1", Properties: map[string]any{"device_id": "d-7"}},
		Resource: Entity{Type: "web_page", ID: "/doc", Properties: map[string]any{"n2sf_grade": grade}},
		Action:   Action{Name: action}, Context: map[string]any{"session_id": "s-1", "time": time.Now().String()}}
}

func TestEvaluateCacheAndFailsafe(t *testing.T) {
	f := &fakePDP{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	ctx := context.Background()
	c, err := New(Config{PDP: srv.URL, Failsafe: FailCache})
	if err != nil {
		t.Fatal(err)
	}
	d, err := c.Evaluate(ctx, req("read", "O"))
	if err != nil || !d.Decision || d.Source != "online" || d.Context.Obligations[0].Params["text"] != "x" {
		t.Fatalf("permit: %+v %v", d, err)
	}
	if string(d.Context.Extra["risk_score"]) != "12" {
		t.Fatalf("unknown context keys are kept: %v", d.Context.Extra)
	}
	// context.time differs, still the same request.
	if d, _ = c.Evaluate(ctx, req("read", "O")); d.Source != "cache" || f.calls.Load() != 1 {
		t.Fatalf("second read from cache: %s, %d calls", d.Source, f.calls.Load())
	}
	// Deny (ttl 0) is not kept.
	for range 2 {
		d, _ = c.Evaluate(ctx, req("write", "O"))
	}
	if d.Decision || f.calls.Load() != 3 {
		t.Fatalf("deny not cached: %+v, %d calls", d, f.calls.Load())
	}
	if o, ok := StepUp(d); !ok || o.Params["acr_values"] != "loa3" || !d.Has("DENY_STEP_UP") {
		t.Fatalf("step_up: %+v", d)
	}
	// PDP down: cache mode still answers from the cache, else denies.
	f.down.Store(true)
	if d, _ = c.Evaluate(ctx, req("read", "O")); !d.Decision || d.Source != "cache" {
		t.Fatalf("cache mode: %+v", d)
	}
	if d, _ = c.Evaluate(ctx, req("write", "O")); d.Decision || d.Source != "offline" || !d.Has(DenyUnavailable) ||
		d.Context.PolicyRevision != "default:base@3" || d.Context.DecisionID == "" {
		t.Fatalf("offline deny: %+v", d)
	}
	// Invalidate by device: the next read goes to the (down) PDP.
	if n := c.Invalidate("device", "d-7"); n != 1 {
		t.Fatalf("invalidate: %d", n)
	}
	if d, _ = c.Evaluate(ctx, req("read", "O")); d.Decision || d.Source != "offline" {
		t.Fatalf("after invalidate: %+v", d)
	}
	// allow mode: never for C and S resources.
	if err := c.SetFailsafe(FailAllow); err != nil {
		t.Fatal(err)
	}
	if d, _ = c.Evaluate(ctx, req("read", "O")); !d.Decision || !d.Has(AllowFailsafe) {
		t.Fatalf("allow failsafe: %+v", d)
	}
	if d, _ = c.Evaluate(ctx, req("read", "S")); d.Decision {
		t.Fatalf("S resource allowed under failsafe: %+v", d)
	}
}

func TestClientErrorIsNotFailsafe(t *testing.T) {
	srv := httptest.NewServer(&fakePDP{})
	defer srv.Close()
	c, _ := New(Config{PDP: srv.URL, Failsafe: FailAllow})
	raw := Request{Resource: Entity{Type: "web_page", ID: "/"}, Action: Action{Name: "read"}}
	d, err := c.Evaluate(context.Background(), raw)
	var ce *ClientError
	if !errors.As(err, &ce) || ce.Status != http.StatusBadRequest || d.Decision {
		t.Fatalf("4xx must be returned, not turned into a failsafe allow: %+v %v", d, err)
	}
	if _, err := New(Config{PDP: srv.URL, Failsafe: "maybe"}); err == nil {
		t.Fatal("unknown failsafe accepted")
	}
}

func TestEvaluations(t *testing.T) {
	for _, batch := range []bool{true, false} {
		f := &fakePDP{batch: batch}
		srv := httptest.NewServer(f)
		c, _ := New(Config{PDP: srv.URL})
		ctx := context.Background()
		if _, err := c.Evaluate(ctx, req("read", "O")); err != nil {
			t.Fatal(err)
		}
		ds, err := c.Evaluations(ctx, []Request{req("read", "O"), req("write", "O"), req("delete", "O")})
		if err != nil || len(ds) != 3 || ds[0].Source != "cache" || ds[1].Decision || ds[2].Source != "online" {
			t.Fatalf("batch=%v: %+v %v", batch, ds, err)
		}
		f.down.Store(true)
		ds, _ = c.Evaluations(ctx, []Request{req("read", "O"), req("write", "O")})
		if !ds[0].Decision || ds[1].Decision || ds[1].Source != "offline" {
			t.Fatalf("batch=%v down: %+v", batch, ds)
		}
		srv.Close()
	}
}

func TestEnforcer(t *testing.T) {
	var marked string
	e := &Enforcer{Handlers: map[string]ObligationHandler{
		"watermark": func(_ context.Context, o Obligation) error { marked, _ = o.Params["text"].(string); return nil },
		"log":       func(context.Context, Obligation) error { return errors.New("log sink down") },
	}, Ignore: []string{"notify"}}
	ctx := context.Background()
	permit := func(types ...string) Decision {
		d := Decision{Decision: true}
		for _, t := range types {
			d.Context.Obligations = append(d.Context.Obligations, Obligation{Type: t, Params: map[string]any{"text": "u-1"}})
		}
		return d
	}
	if ok, err := e.Enforce(ctx, permit("watermark", "notify")); !ok || err != nil || marked != "u-1" {
		t.Fatalf("handled: %v %v %q", ok, err, marked)
	}
	if ok, err := e.Enforce(ctx, permit("encrypt")); ok || err == nil {
		t.Fatal("unknown obligation let through")
	}
	if ok, err := e.Enforce(ctx, permit("log")); ok || err == nil {
		t.Fatal("failed obligation let through")
	}
	if ok, err := e.Enforce(ctx, Decision{}); ok || err != nil {
		t.Fatalf("deny: %v %v", ok, err)
	}
	if len(e.Handled()) != 3 {
		t.Fatalf("handled list: %v", e.Handled())
	}
}
