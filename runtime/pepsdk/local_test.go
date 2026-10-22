// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: Tests of Listen against a fake local PEP Agent: reevaluate drops the cache and blocks permits read on an older context.

package pepsdk

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeAgent is the local command path of a PEP Agent: it hands queued commands to the polling
// application and records the answers.
type fakeAgent struct {
	mu      sync.Mutex
	queue   []Command
	caps    string
	answers chan map[string]any
	left    atomic.Bool
}

func (f *fakeAgent) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /pep/v1/local/commands", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.caps = r.URL.Query().Get("caps")
		out := f.queue
		f.queue = nil
		f.mu.Unlock()
		if out == nil {
			time.Sleep(50 * time.Millisecond) // a short long poll
			out = []Command{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"commands": out})
	})
	mux.HandleFunc("POST /pep/v1/local/commands/{id}/result", func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		m["command_id"] = r.PathValue("id")
		f.answers <- m
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE /pep/v1/local/apps/{app}", func(w http.ResponseWriter, _ *http.Request) {
		f.left.Store(true)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func (f *fakeAgent) send(c Command) {
	f.mu.Lock()
	f.queue = append(f.queue, c)
	f.mu.Unlock()
}

func TestListenReevaluateDropsCacheAndOldContext(t *testing.T) {
	var risk atomic.Int64 // 0: permit on revision 4, 1: the PDP still read revision 4, 2: deny on revision 5
	var calls atomic.Int32
	pdp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		switch risk.Load() {
		case 2:
			_, _ = w.Write([]byte(`{"decision":false,"context":{"decision_id":"d-3","ttl":0,"reason_codes":["DENY_RISK"],"context_revisions":[{"entity_type":"user","entity_id":"u-1","revision":5}]}}`))
		default:
			_, _ = w.Write([]byte(`{"decision":true,"context":{"decision_id":"d-1","ttl":300,"context_revisions":[{"entity_type":"user","entity_id":"u-1","revision":4}]}}`))
		}
	}))
	defer pdp.Close()
	ag := &fakeAgent{answers: make(chan map[string]any, 4)}
	agent := httptest.NewServer(ag.handler())
	defer agent.Close()

	c, _ := New(Config{PDP: pdp.URL})
	got := make(chan Command, 1)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- c.Listen(ctx, ListenConfig{Agent: agent.URL, App: "sdk-app", Wait: time.Second,
			OnReevaluate: func(_ context.Context, cmd Command) { got <- cmd }})
	}()

	r := req("read", "S")
	if d, _ := c.Evaluate(context.Background(), r); !d.Decision || d.Source != "online" {
		t.Fatalf("first: %+v", d)
	}
	if d, _ := c.Evaluate(context.Background(), r); d.Source != "cache" {
		t.Fatalf("cached: %+v", d)
	}

	risk.Store(1) // the risk rose: PCH sends reevaluate with the new revision, the PDP has not caught up
	ag.send(Command{ID: "c-1", Type: "reevaluate", TargetType: "user", TargetID: "u-1", Params: map[string]any{"context_revision": 5}})
	a := <-ag.answers
	cmd := <-got
	if a["ok"] != true || a["app"] != "sdk-app" || !strings.Contains(a["detail"].(string), "dropped 1") || cmd.ContextRevision() != 5 {
		t.Fatalf("answer %v, callback %+v", a, cmd)
	}
	calls.Store(0)
	if d, _ := c.Evaluate(context.Background(), r); d.Decision || !d.Has(DenyContextChanged) || calls.Load() != 2 {
		t.Fatalf("a permit on the old context was used: %+v after %d calls", d, calls.Load())
	}
	risk.Store(2)
	if d, _ := c.Evaluate(context.Background(), r); d.Decision || !d.Has("DENY_RISK") || d.Source != "online" {
		t.Fatalf("new decision: %+v", d)
	}
	ag.mu.Lock()
	caps := ag.caps
	ag.mu.Unlock()
	if caps != "reevaluate" {
		t.Fatalf("caps %q", caps)
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Listen returned %v", err)
	}
	if !ag.left.Load() {
		t.Fatal("Listen did not leave the agent")
	}
}

func TestListenSessionCommands(t *testing.T) {
	ag := &fakeAgent{answers: make(chan map[string]any, 4)}
	agent := httptest.NewServer(ag.handler())
	defer agent.Close()
	c, _ := New(Config{PDP: "http://127.0.0.1:9"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = c.Listen(ctx, ListenConfig{Agent: agent.URL, App: "app", Wait: time.Second, Ends: []string{"revoke_session"},
			OnCommand: func(_ context.Context, cmd Command) CommandResult {
				if cmd.TargetID == "s-gone" {
					return CommandResult{ErrorCode: "unknown_session"}
				}
				return CommandResult{OK: true, Ended: 1}
			}})
	}()
	ag.send(Command{ID: "c-1", Type: "revoke_session", TargetType: "session", TargetID: "s-1"})
	if a := <-ag.answers; a["ok"] != true || a["ended"] != float64(1) {
		t.Fatalf("revoke_session: %v", a)
	}
	ag.send(Command{ID: "c-2", Type: "revoke_session", TargetType: "session", TargetID: "s-gone"})
	if a := <-ag.answers; a["ok"] != false || a["error_code"] != "unknown_session" {
		t.Fatalf("unknown session: %v", a)
	}
	ag.send(Command{ID: "c-3", Type: "wipe_device", TargetType: "device", TargetID: "d-1"})
	if a := <-ag.answers; a["ok"] != false || a["error_code"] != "unsupported_capability" {
		t.Fatalf("unknown command: %v", a)
	}
	// release_control reaches OnCommand with the control it lifts (an application keeping its own)
	ag.send(Command{ID: "c-4", Type: "release_control", ControlID: "ctl-1", ControlRevision: 2})
	if a := <-ag.answers; a["ok"] != true {
		t.Fatalf("release_control: %v", a)
	}
	ag.mu.Lock()
	caps := ag.caps
	ag.mu.Unlock()
	if caps != "reevaluate,revoke_session" {
		t.Fatalf("caps %q", caps)
	}
}

func TestListenNeedsAgentAndApp(t *testing.T) {
	c, _ := New(Config{PDP: "http://127.0.0.1:9"})
	if err := c.Listen(context.Background(), ListenConfig{App: "a"}); err == nil {
		t.Fatal("no agent URL accepted")
	}
}
