// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-11-23
// Purpose: Test that a policy set bundle takes the four combining rules of the spec and nothing else.

package policy

import (
	"context"
	"encoding/json"
	"testing"
)

func TestPolicySetBundleCombining(t *testing.T) {
	allow := "package c.a\n\nimport rego.v1\n\ndecision := {\"allow\": true, \"reason_codes\": [\"ALLOW_POLICY\"], \"obligations\": [], \"ttl\": 60} if input.action.name == \"read\"\n"
	content := func(c string) []byte {
		b, _ := json.Marshal(map[string]any{
			"policy_set": map[string]any{"policies": []string{"a"}, "combining": c},
			"policies":   map[string]any{"a": map[string]any{"version": 1, "spec": map[string]any{"engine": "opa", "language": "rego", "source": map[string]any{"inline": allow}}}},
		})
		return b
	}
	req := map[string]any{"subject": map[string]any{"type": "user", "id": "u"}, "resource": map[string]any{"type": "file", "id": "/f"}, "action": map[string]any{"name": "read"}}
	for _, c := range []string{DenyOverrides, PermitOverrides, FirstApplicable, AllMustPermit} {
		b, err := Load(context.Background(), "t:s@1", content(c))
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		res, err := b.Decide(context.Background(), Input{Request: req})
		if err != nil || !res.Allow {
			t.Fatalf("%s: allow=%v err=%v reasons=%v", c, res.Allow, err, res.ReasonCodes)
		}
	}
	if _, err := Load(context.Background(), "t:s@1", content("majority")); err == nil {
		t.Fatal("combining majority was accepted")
	}
}
