// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Tests of the PDP's PCH readers: ContextClient (policy context query) and F2 stale handling.

package server_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/pdp/server"
)

func TestContextClient(t *testing.T) {
	until := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	var asked map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/context/v1/query" {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &asked)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schema_version": "1.0", "snapshot_id": "s1", "tenant_id": "default", "resolved_at": time.Now(), "catalog_revision": "c",
			"entity_revisions": []any{},
			"values": []any{
				map[string]any{"attribute": "risk.score", "value": map[string]any{"score": 85}, "observed_at": time.Now(), "usable_until": until,
					"quality": map[string]any{"status": "complete", "confidence": 0.9}, "selected_sources": []string{"siem-virtual"}, "revision": 3},
				map[string]any{"attribute": "device.posture", "value": map[string]any{"managed": true}, "observed_at": time.Now(), "usable_until": until,
					"quality": map[string]any{"status": "unknown", "confidence": 0}, "selected_sources": []string{"edr"}, "revision": 3},
			},
			"missing": []any{map[string]any{"attribute": "n2sf.clearance", "reason": "STALE"}},
		})
	}))
	defer ts.Close()
	c := &server.ContextClient{URL: ts.URL, Tenant: "default", HTTP: ts.Client(), MaxAge: map[string]int{"risk.score": 60}}
	r, err := c.Lookup(context.Background(), "user", "u-1", []string{"risk.score", "device.posture", "n2sf.clearance"})
	if err != nil {
		t.Fatal(err)
	}
	if r.Values["risk.score"].(map[string]any)["score"] != 85.0 || !r.Until["risk.score"].Equal(until) || r.Meta["risk.score"].Source != "siem-virtual" {
		t.Fatalf("value: %+v", r)
	}
	if _, used := r.Values["device.posture"]; used || r.Missing["device.posture"] != "QUALITY_INSUFFICIENT" {
		t.Fatalf("unknown quality used: %+v", r)
	}
	if r.Missing["n2sf.clearance"] != "STALE" {
		t.Fatalf("missing reason: %+v", r.Missing)
	}
	// UseUnknownQuality (the installed PDP): the value of an older path is used as F2 does.
	c.UseUnknownQuality = true
	r, _ = c.Lookup(context.Background(), "user", "u-1", []string{"risk.score", "device.posture", "n2sf.clearance"})
	if v, used := r.Values["device.posture"]; !used || v.(map[string]any)["managed"] != true || r.Missing["device.posture"] != "" || r.Meta["device.posture"].Source != "edr" {
		t.Fatalf("unknown quality with UseUnknownQuality: %+v", r)
	}
	attrs, _ := asked["attributes"].([]any)
	if asked["tenant_id"] != "default" || len(attrs) != 3 || attrs[0].(map[string]any)["max_age_seconds"] != 60.0 {
		t.Fatalf("query sent: %v", asked)
	}
}

func TestF2StaleAsMissing(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"values": []any{
			map[string]any{"name": "risk.score", "value": map[string]any{"score": 5}, "source": "risk-rules", "observed_at": time.Now(), "stale": true},
			map[string]any{"name": "n2sf.clearance", "value": "S", "source": "seed", "observed_at": time.Now()},
		}})
	}))
	defer ts.Close()
	strict := &server.PIPClient{URL: ts.URL, HTTP: ts.Client(), StaleAsMissing: true}
	r, _ := strict.Lookup(context.Background(), "user", "u-1", []string{"risk.score", "n2sf.clearance"})
	if _, ok := r.Values["risk.score"]; ok || r.Missing["risk.score"] != "STALE" || r.Meta["n2sf.clearance"].Source != "seed" {
		t.Fatalf("strict: %+v", r)
	}
	old := &server.PIPClient{URL: ts.URL, HTTP: ts.Client()}
	r, _ = old.Lookup(context.Background(), "user", "u-1", []string{"risk.score"})
	if _, ok := r.Values["risk.score"]; !ok || !r.Meta["risk.score"].Stale {
		t.Fatalf("without the flag the stale value is used as before: %+v", r)
	}
}

// T22: a permit decided on context that changed meanwhile is decided again; context that keeps
// changing ends in a deny. The decision names the snapshot and revisions it used.
func TestLatePermitRedecided(t *testing.T) {
	for _, c := range []struct {
		name      string
		revisions []int64 // revision answered by each query, in order
		want      string
		wantRev   float64
	}{
		{"stable", []int64{4, 4}, "permit", 4},
		{"changed once", []int64{4, 5, 5, 5}, "permit", 5},
		{"keeps changing", []int64{4, 5, 6, 7}, "deny", 0},
	} {
		n := 0
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			rev := c.revisions[min(n, len(c.revisions)-1)]
			n++
			_ = json.NewEncoder(w).Encode(map[string]any{"snapshot_id": "snap-" + string(rune('a'+n)), "entity_revisions": []any{map[string]any{"revision": rev}},
				"values": []any{map[string]any{"attribute": "risk.score", "value": map[string]any{"score": 10}, "observed_at": time.Now(),
					"usable_until": time.Now().Add(time.Minute), "quality": map[string]any{"status": "complete"}, "selected_sources": []string{"s"}}},
				"missing": []any{}})
		}))
		pip := &server.ContextClient{URL: ts.URL, Tenant: "default", HTTP: ts.Client()}
		srv := server.New(server.Config{Tenant: "default", PublicBase: "https://default.test", Insecure: true, PIP: pip, Peps: server.NewPepRegistry()})
		srv.SetBundle(riskBundle(t))
		api := httptest.NewServer(srv)
		body := `{"subject":{"type":"user","id":"u-1","properties":{"acr":"loa2"}},"resource":{"type":"web_page","id":"/x","properties":{"n2sf_grade":"O"}},"action":{"name":"read"}}`
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, api.URL+"/access/v1/evaluation", strings.NewReader(body))
		res, err := api.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var d map[string]any
		_ = json.NewDecoder(res.Body).Decode(&d)
		res.Body.Close()
		api.Close()
		ts.Close()
		ctx, _ := d["context"].(map[string]any)
		if ctx["result"] != c.want {
			t.Errorf("%s: %v", c.name, ctx)
			continue
		}
		if c.want == "permit" {
			revs, _ := ctx["context_revisions"].([]any)
			if len(revs) != 1 || revs[0].(map[string]any)["revision"] != c.wantRev || ctx["context_snapshot_id"] == "" {
				t.Errorf("%s: revisions %v", c.name, ctx)
			}
		} else if codes, _ := ctx["reason_codes"].([]any); len(codes) == 0 || codes[0] != "POLICY_CONTEXT_INCOMPLETE" {
			t.Errorf("%s: reason %v", c.name, ctx)
		}
	}
}
