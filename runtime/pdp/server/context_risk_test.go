// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Tests that a device's risk score never stands in for the subject's missing one (PCH M3, D140, PCH-T15/T21).

package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/k-ztop/platform/runtime/pdp/server"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

// mapPIP answers F2 from fixed values; absent names are NO_SOURCE.
type mapPIP map[string]map[string]any

func (m mapPIP) Attributes(ctx context.Context, et, id string, names []string) (map[string]any, error) {
	r, err := m.Lookup(ctx, et, id, names)
	return r.Values, err
}

func (m mapPIP) Lookup(_ context.Context, et, id string, names []string) (server.F2Result, error) {
	r := server.F2Result{Values: map[string]any{}, Missing: map[string]string{}}
	for _, n := range names {
		if v, ok := m[et+"/"+id][n]; ok {
			r.Values[n] = v
		} else {
			r.Missing[n] = "NO_SOURCE"
		}
	}
	return r, nil
}

func riskBundle(t *testing.T) *policy.Bundle {
	t.Helper()
	model := map[string]any{
		"framework": "custom", "model_version": 1,
		"levels":          []any{map[string]any{"name": "hi", "n2sf_grades": []any{"C", "S"}}, map[string]any{"name": "lo", "n2sf_grades": []any{"O"}}},
		"subject_classes": []any{map[string]any{"name": "user", "kind": "human"}},
		"matrix": map[string]any{"user": map[string]any{
			"lo": map[string]any{"min_loa": "loa1", "risk": map[string]any{"step_up": 40, "deny": 70}, "risk_unavailable": "open"},
			"hi": map[string]any{"min_loa": "loa1", "risk": map[string]any{"step_up": 40, "deny": 70}, "risk_unavailable": "deny"},
		}},
		"allow": map[string]any{"policy_set": "base"},
	}
	content, _ := json.Marshal(map[string]any{
		"policy_sets": map[string]any{"base": map[string]any{"policies": []any{"p"}, "combining": "deny-overrides"}},
		"policies": map[string]any{"p": map[string]any{"spec": map[string]any{"engine": "opa", "language": "rego",
			"source": map[string]any{"inline": "package p\nimport rego.v1\ndecision := {\"allow\": true, \"ttl\": 60}\n"}}}},
		"models": map[string]any{"m": model},
		"sites":  map[string]any{"all": map[string]any{"default": true, "resources": map[string]any{}, "model_ref": map[string]any{"name": "m"}}},
	})
	b, err := policy.Load(context.Background(), "default:tenant@1", content)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDeviceRiskNeverStandsInForSubject(t *testing.T) {
	peps := server.NewPepRegistry()
	if err := peps.Set([]byte(`[{"name":"pep-a","attribute_contract":[{"name":"subject.properties.acr"},{"name":"subject.properties.device_id"}]}]`)); err != nil {
		t.Fatal(err)
	}
	risk := func(n float64) map[string]any { return map[string]any{"score": n} }
	for _, c := range []struct {
		name       string
		user, dev  map[string]any
		grade      string
		wantResult string
		wantCode   string
	}{
		// The test server case of 2026-10-20: no risk for the user, the device's baseline rule gives 0.
		{"user missing, device 0, S (risk_unavailable deny)", map[string]any{}, map[string]any{"risk.score": risk(0)}, "S", "error", policy.EvalAttributeMissing},
		{"user known 10, device 0, S", map[string]any{"risk.score": risk(10)}, map[string]any{"risk.score": risk(0)}, "S", "permit", "ALLOW_POLICY"},
		{"user known 10, device 80, S: the riskier counts", map[string]any{"risk.score": risk(10)}, map[string]any{"risk.score": risk(80)}, "S", "deny", policy.DenyRisk},
		{"user missing, device 80, S: still denied", map[string]any{}, map[string]any{"risk.score": risk(80)}, "S", "deny", policy.DenyRisk},
		{"user missing, device 0, O (risk_unavailable open)", map[string]any{}, map[string]any{"risk.score": risk(0)}, "O", "permit", "ALLOW_POLICY"},
	} {
		pip := mapPIP{"user/u-1": c.user, "device/d-1": c.dev}
		srv := server.New(server.Config{Tenant: fixtures.Tenant, PublicBase: "https://default.test", Insecure: true, PIP: pip, Peps: peps})
		srv.SetBundle(riskBundle(t))
		ts := httptest.NewServer(srv)
		body, _ := json.Marshal(map[string]any{
			"subject":  map[string]any{"type": "user", "id": "u-1", "properties": map[string]any{"acr": "loa2", "device_id": "d-1"}},
			"resource": map[string]any{"type": "web_page", "id": "/x", "properties": map[string]any{"n2sf_grade": c.grade}},
			"action":   map[string]any{"name": "read"}, "context": map[string]any{"pep_id": "pep-a"}})
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/access/v1/evaluation", strings.NewReader(string(body)))
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var d map[string]any
		_ = json.NewDecoder(res.Body).Decode(&d)
		_ = res.Body.Close()
		ts.Close()
		ctx, _ := d["context"].(map[string]any)
		codes, _ := ctx["reason_codes"].([]any)
		if ctx["result"] != c.wantResult || len(codes) == 0 || codes[0] != c.wantCode {
			t.Errorf("%s: %v %v, want %s %s", c.name, ctx["result"], codes, c.wantResult, c.wantCode)
		}
	}
}

// T19: a policy that reads a newly registered attribute works without engine changes: the bundle
// lists what its policies read (required_context) and the PDP asks the PCH for it.
func TestRequiredContextFromPolicy(t *testing.T) {
	rego := "package p\nimport rego.v1\ndefault decision := {\"allow\": false, \"reason_codes\": [\"DENY_NO_POLICY\"]}\n" +
		"decision := {\"allow\": true, \"ttl\": 60} if input.attributes[\"hr.contract_active\"] == true\n"
	model := map[string]any{
		"framework": "custom", "model_version": 1,
		"levels":          []any{map[string]any{"name": "lo", "n2sf_grades": []any{"O"}}},
		"subject_classes": []any{map[string]any{"name": "user", "kind": "human"}},
		"matrix":          map[string]any{"user": map[string]any{"lo": map[string]any{"min_loa": "loa1", "risk_unavailable": "open"}}},
		"allow":           map[string]any{"policy_set": "base"},
	}
	content, _ := json.Marshal(map[string]any{
		"policy_sets": map[string]any{"base": map[string]any{"policies": []any{"p"}, "combining": "deny-overrides"}},
		"policies":    map[string]any{"p": map[string]any{"spec": map[string]any{"engine": "opa", "language": "rego", "source": map[string]any{"inline": rego}}}},
		"models":      map[string]any{"m": model},
		"sites":       map[string]any{"all": map[string]any{"default": true, "resources": map[string]any{}, "model_ref": map[string]any{"name": "m"}}},
	})
	b, err := policy.Load(context.Background(), "default:tenant@1", content)
	if err != nil {
		t.Fatal(err)
	}
	if got := b.RequiredContext(); len(got) != 1 || got[0] != "hr.contract_active" {
		t.Fatalf("required context %v", got)
	}
	for _, c := range []struct {
		val  any
		want string
	}{{true, "permit"}, {false, "deny"}, {nil, "deny"}} {
		user := map[string]any{}
		if c.val != nil {
			user["hr.contract_active"] = c.val
		}
		srv := server.New(server.Config{Tenant: fixtures.Tenant, PublicBase: "https://default.test", Insecure: true, PIP: mapPIP{"user/u-1": user}, Peps: server.NewPepRegistry()})
		srv.SetBundle(b)
		ts := httptest.NewServer(srv)
		body, _ := json.Marshal(map[string]any{
			"subject":  map[string]any{"type": "user", "id": "u-1", "properties": map[string]any{"acr": "loa1"}},
			"resource": map[string]any{"type": "web_page", "id": "/x", "properties": map[string]any{"n2sf_grade": "O"}},
			"action":   map[string]any{"name": "read"}, "context": map[string]any{"pep_id": "pep-a"}})
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/access/v1/evaluation", strings.NewReader(string(body)))
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var d map[string]any
		_ = json.NewDecoder(res.Body).Decode(&d)
		_ = res.Body.Close()
		ts.Close()
		if ctx, _ := d["context"].(map[string]any); ctx["result"] != c.want {
			t.Errorf("hr.contract_active=%v: %v, want %s", c.val, ctx, c.want)
		}
	}
}
