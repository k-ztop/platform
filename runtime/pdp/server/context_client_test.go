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
