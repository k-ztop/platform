// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for policies evaluated by an external AuthZEN engine.

package policy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	modelv1 "github.com/k-ztop/spec/gen/go/model/v1"
)

// RT-21: a policy with engine external is evaluated by the AuthZEN adapter; without the engine
// the bundle is refused; a broken engine is an evaluation error (deny).
func TestExternalAuthZENEngine(t *testing.T) {
	down := false
	pdp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down {
			w.WriteHeader(503)
			return
		}
		var q map[string]any
		_ = json.NewDecoder(r.Body).Decode(&q)
		allow := q["action"].(map[string]any)["name"] == "read"
		_ = json.NewEncoder(w).Encode(map[string]any{"decision": allow, "context": map[string]any{"reason_codes": map[bool][]string{true: {"ALLOW_POLICY"}, false: {"DENY_GROUP"}}[allow]}})
	}))
	defer pdp.Close()
	inline, _ := json.Marshal(map[string]any{"type": "authzen", "url": "http://127.0.0.1" + strings.TrimPrefix(pdp.URL, "http://127.0.0.1")})
	content, _ := json.Marshal(map[string]any{
		"policy_set": map[string]any{"policies": []any{"ext"}, "combining": "deny-overrides"},
		"policies":   map[string]any{"ext": map[string]any{"spec": map[string]any{"engine": "external", "language": "authzen", "source": map[string]any{"inline": string(inline)}}}},
	})
	if _, err := Load(context.Background(), "default:ps@1", content); err == nil || !strings.Contains(err.Error(), "no authzen engine") {
		t.Fatalf("without engine: %v", err)
	}
	b, err := LoadWith(context.Background(), "default:ps@1", content, LoadOptions{External: map[string]EngineFactory{"authzen": AuthZENFactory(nil)}})
	if err != nil {
		t.Fatal(err)
	}
	ask := func(action string) Result {
		r, err := b.Decide(context.Background(), Input{Request: map[string]any{
			"subject": map[string]any{"type": "user", "id": "u-1"}, "resource": map[string]any{"type": "doc", "id": "d"},
			"action": map[string]any{"name": action}}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := ask("read"); !r.Allow {
		t.Fatalf("read: %v", r.ReasonCodes)
	}
	if r := ask("write"); r.Allow || r.ReasonCodes[0] != "DENY_GROUP" {
		t.Fatalf("write: %v", r.ReasonCodes)
	}
	down = true
	if r := ask("read"); r.Allow || r.ReasonCodes[0] != EvalPolicyError {
		t.Fatalf("engine down: %v", r.ReasonCodes)
	}
}

func TestValidateEngines(t *testing.T) {
	src := "x"
	cedar := modelv1.PolicySpec{Engine: modelv1.PolicyEngineCedar, Language: "cedar", Source: modelv1.PolicySource{Inline: &src}}
	if is := ValidatePolicy(cedar, ""); len(is) != 1 || is[0].Code != "engine_unavailable" {
		t.Fatalf("cedar: %v", is)
	}
	bad := `{"type":"authzen","url":"http://example.org"}`
	ext := modelv1.PolicySpec{Engine: modelv1.PolicyEngineExternal, Language: "authzen", Source: modelv1.PolicySource{Inline: &bad}}
	if is := ValidatePolicy(ext, ""); len(is) != 1 || is[0].Code != "external_config" {
		t.Fatalf("plain http external: %v", is)
	}
	good := `{"type":"provider","provider":"cedar-engine","endpoint":"cedar.internal:9443","server_name":"cedar.internal"}`
	ext.Source.Inline = &good
	if is := ValidatePolicy(ext, ""); len(is) != 0 {
		t.Fatalf("provider: %v", is)
	}
}
