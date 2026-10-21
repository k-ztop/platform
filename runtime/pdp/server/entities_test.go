// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: PCH-T21: the same attribute name on the user and the device stays two values in the policy input.

package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/k-ztop/platform/runtime/pdp/server"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

// The policy reads the user's hr.zone and the device's own hr.zone and net.zone; the device's
// values never appear as the user's under the same name (input.attributes).
func TestT21EntitiesKeptApart(t *testing.T) {
	rego := "package p\nimport rego.v1\ndefault decision := {\"allow\": false, \"reason_codes\": [\"DENY_NO_POLICY\"]}\n" +
		"decision := {\"allow\": true, \"ttl\": 60} if ok\n" +
		"ok if {\n" +
		"  input.attributes[\"hr.zone\"] == input.entity_attributes.subject[\"hr.zone\"]\n" +
		"  input.entity_attributes.device[\"hr.zone\"] == \"b\"\n" +
		"  input.entity_attributes.device[\"net.zone\"] == \"x\"\n" +
		"  not input.attributes[\"net.zone\"]\n" +
		"}\n" +
		"ok if input.attributes[\"hr.zone\"] == \"b\"\n" // the device's value taken as the user's would permit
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
	if got := b.RequiredContext(); !slices.Equal(got, []string{"hr.zone", "net.zone"}) {
		t.Fatalf("required context %v", got)
	}
	device := map[string]any{"hr.zone": "b", "net.zone": "x"}
	for _, c := range []struct {
		name string
		user map[string]any
		want string
	}{
		{"user a, device b", map[string]any{"hr.zone": "a"}, "permit"},
		// the user has no hr.zone: the device's b does not stand in (both sides undefined: deny)
		{"user without the name", map[string]any{}, "deny"},
	} {
		srv := server.New(server.Config{Tenant: fixtures.Tenant, PublicBase: "https://default.test", Insecure: true,
			PIP: mapPIP{"user/u-1": c.user, "device/d-1": device}, Peps: server.NewPepRegistry()})
		srv.SetBundle(b)
		ts := httptest.NewServer(srv)
		body, _ := json.Marshal(map[string]any{
			"subject":  map[string]any{"type": "user", "id": "u-1", "properties": map[string]any{"acr": "loa1", "device_id": "d-1"}},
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
			t.Errorf("%s: %v, want %s", c.name, ctx, c.want)
		}
	}
}
