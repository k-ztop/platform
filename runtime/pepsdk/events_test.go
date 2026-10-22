// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-22
// Purpose: Tests for the enforcement events (F3) the SDK sends for the decisions it returns.

package pepsdk

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sync"
	"testing"
	"time"
)

// sink is ztop-events: it keeps every event of the batches posted to /events/v1.
type sink struct {
	mu     sync.Mutex
	events []map[string]any
	ctype  string
}

func (s *sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/events/v1" {
		http.NotFound(w, r)
		return
	}
	b, _ := io.ReadAll(r.Body)
	var batch []map[string]any
	if json.Unmarshal(b, &batch) != nil {
		http.Error(w, "bad", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.events, s.ctype = append(s.events, batch...), r.Header.Get("Content-Type")
	s.mu.Unlock()
}

func (s *sink) wait(t *testing.T, n int) []map[string]any {
	t.Helper()
	for i := 0; i < 50; i++ {
		s.mu.Lock()
		got := append([]map[string]any(nil), s.events...)
		s.mu.Unlock()
		if len(got) >= n {
			return got
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("fewer than %d events", n)
	return nil
}

// Each decision returned is one kr.ztop.enforcement.v1 like the PEP Agent's: online, then the
// cached one; a deny; the failsafe one offline.
func TestEventsForDecisions(t *testing.T) {
	f := &fakePDP{}
	pdp := httptest.NewServer(f)
	defer pdp.Close()
	s := &sink{}
	ev := httptest.NewServer(s)
	defer ev.Close()
	c, err := New(Config{PDP: pdp.URL, Failsafe: FailDeny, Events: &Events{URL: ev.URL, Tenant: "default", PepID: "pep-app-1"}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_, _ = c.Evaluate(ctx, req("read", "S"))
	_, _ = c.Evaluate(ctx, req("read", "S")) // cache
	_, _ = c.Evaluate(ctx, req("write", "O"))
	f.down.Store(true)
	_, _ = c.Evaluate(ctx, req("write", "O")) // failsafe
	got := s.wait(t, 4)
	if s.ctype != "application/cloudevents-batch+json" {
		t.Errorf("content type %q", s.ctype)
	}
	uuid := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	want := []struct{ mode, outcome string }{{"online", "allow"}, {"cache", "allow"}, {"online", "deny"}, {"offline", "deny"}}
	for i, w := range want {
		e := got[i]
		d := e["data"].(map[string]any)
		if e["type"] != "kr.ztop.enforcement.v1" || e["pepid"] != "pep-app-1" || e["tenantid"] != "default" || e["sessionid"] != "s-1" ||
			!uuid.MatchString(e["id"].(string)) || d["mode"] != w.mode || d["outcome"] != w.outcome || d["result"] != "enforced" ||
			d["pep_type"] != "app" || d["tenant_id"] != "default" {
			t.Errorf("event %d: %v", i, e)
		}
	}
	first := got[0]["data"].(map[string]any)
	if got[0]["decisionid"] != "d-1" || first["n2sf_grade"] != "S" || first["obligations_applied"].([]any)[0] != "watermark" ||
		first["actor"].(map[string]any)["id"] != "u-1" || first["target"].(map[string]any)["id"] != "/doc" || first["action"] != "read" {
		t.Errorf("permit event: %v", got[0])
	}
	if r := got[2]["data"].(map[string]any)["reason_codes"].([]any); len(r) != 1 || r[0] != "DENY_STEP_UP" {
		t.Errorf("deny reasons: %v", r)
	}
}

// Through the local PEP Agent, which reports the decisions it got from the PDP: only the SDK's
// own (cache, failsafe) go.
func TestEventsSkipOnline(t *testing.T) {
	f := &fakePDP{}
	pdp := httptest.NewServer(f)
	defer pdp.Close()
	s := &sink{}
	ev := httptest.NewServer(s)
	defer ev.Close()
	c, _ := New(Config{PDP: pdp.URL, Events: &Events{URL: ev.URL, Tenant: "default", PepID: "p", SkipOnline: true}})
	ctx := context.Background()
	_, _ = c.Evaluate(ctx, req("read", "O"))
	_, _ = c.Evaluate(ctx, req("read", "O"))
	fctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c.cfg.Events.Flush(fctx) // sent at once, not on the next tick
	got := s.wait(t, 1)
	s.mu.Lock()
	n := len(s.events)
	s.mu.Unlock()
	if n != 1 || got[0]["data"].(map[string]any)["mode"] != "cache" {
		t.Fatalf("%d events: %v", n, got)
	}
	if _, err := New(Config{PDP: pdp.URL, Events: &Events{URL: ev.URL}}); err == nil {
		t.Fatal("events without tenant and PEP id accepted")
	}
}
