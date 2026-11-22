// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: Tests that the PDP asks each entity for its own required_context and denies on a missing required value.

package server_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/pdp/server"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

// recordPIP is a mapPIP that keeps the names asked per entity.
type recordPIP struct {
	mapPIP
	mu    sync.Mutex
	asked map[string][]string
}

func (p *recordPIP) Lookup(ctx context.Context, et, id string, names []string) (server.F2Result, error) {
	p.mu.Lock()
	if _, ok := p.asked[et+"/"+id]; !ok { // the first read; the revision check after a permit reads again
		p.asked[et+"/"+id] = append([]string(nil), names...)
	}
	p.mu.Unlock()
	return p.mapPIP.Lookup(ctx, et, id, names)
}

func (p *recordPIP) Attributes(ctx context.Context, et, id string, names []string) (map[string]any, error) {
	r, err := p.Lookup(ctx, et, id, names)
	return r.Values, err
}

const reqctxRego = `package p
import rego.v1

# METADATA
# custom:
#   required_context:
#     - {name: dev.os, entity: device, required: true}
default decision := {"allow": false, "reason_codes": ["DENY_NO_POLICY"]}
decision := {"allow": true, "ttl": 60} if {
  input.attributes["hr.zone"] == "a"
  input.entity_attributes.device["dev.os"] == "linux"
}
`

func reqctxBundle(t *testing.T) *policy.Bundle {
	t.Helper()
	model := map[string]any{
		"framework": "custom", "model_version": 1,
		"levels":          []any{map[string]any{"name": "lo", "n2sf_grades": []any{"O"}}},
		"subject_classes": []any{map[string]any{"name": "user", "kind": "human"}},
		"matrix":          map[string]any{"user": map[string]any{"lo": map[string]any{"min_loa": "loa1", "risk_unavailable": "open"}}},
		"allow":           map[string]any{"policy_set": "base"},
	}
	content, _ := json.Marshal(map[string]any{
		"policy_sets": map[string]any{"base": map[string]any{"policies": []any{"p"}, "combining": "deny-overrides"}},
		"policies":    map[string]any{"p": map[string]any{"spec": map[string]any{"engine": "opa", "language": "rego", "source": map[string]any{"inline": reqctxRego}}}},
		"models":      map[string]any{"m": model},
		"sites":       map[string]any{"all": map[string]any{"default": true, "resources": map[string]any{}, "model_ref": map[string]any{"name": "m"}}},
	})
	b, err := policy.Load(context.Background(), "default:tenant@1", content)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decideOnce(t *testing.T, pip server.AttributeSource, b *policy.Bundle) map[string]any {
	t.Helper()
	srv := server.New(server.Config{Tenant: fixtures.Tenant, PublicBase: "https://default.test", Insecure: true, PIP: pip, Peps: server.NewPepRegistry()})
	srv.SetBundle(b)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	body, _ := json.Marshal(map[string]any{
		"subject":  map[string]any{"type": "user", "id": "u-1", "properties": map[string]any{"acr": "loa1", "device_id": "d-1"}},
		"resource": map[string]any{"type": "web_page", "id": "/x", "properties": map[string]any{"n2sf_grade": "O"}},
		"action":   map[string]any{"name": "read"}, "context": map[string]any{"pep_id": "pep-a"}})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/access/v1/evaluation", strings.NewReader(string(body)))
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var d map[string]any
	_ = json.NewDecoder(res.Body).Decode(&d)
	c, _ := d["context"].(map[string]any)
	return c
}

// The device is asked for its own required_context (and posture, risk, response state), not for
// the subject's names; the subject is not asked for the device's.
func TestDeviceRequiredContext(t *testing.T) {
	b := reqctxBundle(t)
	pip := &recordPIP{mapPIP: mapPIP{"user/u-1": {"hr.zone": "a"}, "device/d-1": {"dev.os": "linux"}}, asked: map[string][]string{}}
	if c := decideOnce(t, pip, b); c["result"] != "permit" {
		t.Fatalf("decision %v", c)
	}
	dev, subj := pip.asked["device/d-1"], pip.asked["user/u-1"]
	if !slices.Contains(dev, "dev.os") || slices.Contains(dev, "hr.zone") || !slices.Contains(dev, policy.AttrPosture) {
		t.Errorf("device asked %v", dev)
	}
	if !slices.Contains(subj, "hr.zone") || slices.Contains(subj, "dev.os") {
		t.Errorf("subject asked %v", subj)
	}
	// the required device value is missing: evaluation error, not a policy left with undefined
	pip = &recordPIP{mapPIP: mapPIP{"user/u-1": {"hr.zone": "a"}, "device/d-1": {}}, asked: map[string][]string{}}
	c := decideOnce(t, pip, b)
	rc, _ := c["reason_codes"].([]any)
	if c["result"] != "error" || len(rc) == 0 || rc[0] != policy.EvalAttributeMissing {
		t.Fatalf("missing device value: %v", c)
	}
}

// ContextClient: a name only one entity asks for carries entity_types; a PCH that refuses the
// member (before it existed) is asked the union, and not asked with selectors again.
func TestContextClientEntitySelectors(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	old := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var q map[string]any
		_ = json.Unmarshal(b, &q)
		mu.Lock()
		bodies = append(bodies, q)
		mu.Unlock()
		if old && strings.Contains(string(b), "entity_types") {
			http.Error(w, "unknown member", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"schema_version": "1.0", "snapshot_id": "s1", "entity_revisions": []any{},
			"values": []any{map[string]any{"entity": map[string]any{"type": "device", "id": "d-1"}, "attribute": "dev.os", "value": "linux",
				"observed_at": time.Now(), "usable_until": time.Now().Add(time.Minute), "quality": map[string]any{"status": "complete"}}},
			"missing": []any{}})
	}))
	defer ts.Close()
	c := &server.ContextClient{URL: ts.URL, Tenant: "default", HTTP: ts.Client(), MaxAge: map[string]int{"risk.score": 300}}
	ls := []server.EntityLookup{
		{Type: "user", ID: "u-1", Names: []string{"risk.score", "hr.zone"}},
		{Type: "device", ID: "d-1", Names: []string{"risk.score", "dev.os"}, MaxAge: map[string]int{"dev.os": 60, "risk.score": 600}},
	}
	rs, err := c.LookupMany(context.Background(), ls)
	if err != nil || rs[1].Values["dev.os"] != "linux" {
		t.Fatalf("%v %+v", err, rs)
	}
	attrs := map[string]map[string]any{}
	for _, a := range bodies[0]["attributes"].([]any) {
		m := a.(map[string]any)
		attrs[m["name"].(string)] = m
	}
	if attrs["risk.score"]["entity_types"] != nil || attrs["risk.score"]["max_age_seconds"] != 300.0 {
		t.Errorf("shared name: %v", attrs["risk.score"])
	}
	if et, _ := attrs["hr.zone"]["entity_types"].([]any); len(et) != 1 || et[0] != "user" {
		t.Errorf("hr.zone: %v", attrs["hr.zone"])
	}
	if et, _ := attrs["dev.os"]["entity_types"].([]any); len(et) != 1 || et[0] != "device" || attrs["dev.os"]["max_age_seconds"] != 60.0 {
		t.Errorf("dev.os: %v", attrs["dev.os"])
	}
	// an older PCH
	old = true
	c2 := &server.ContextClient{URL: ts.URL, Tenant: "default", HTTP: ts.Client()}
	bodies = nil
	if rs, err = c2.LookupMany(context.Background(), ls); err != nil || rs[1].Values["dev.os"] != "linux" || len(bodies) != 2 {
		t.Fatalf("fallback: %v %d", err, len(bodies))
	}
	bodies = nil
	if _, err = c2.LookupMany(context.Background(), ls); err != nil || len(bodies) != 1 {
		t.Fatalf("after fallback: %v %d queries", err, len(bodies))
	}
}
