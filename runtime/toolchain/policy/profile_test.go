// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for policy profile parent chains and merging.

package policy_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

func withProfiles(t *testing.T, chain []any, profiles map[string]any) (*policy.Bundle, error) {
	t.Helper()
	c := fixtures.BundleContent()
	c["policy_set"].(map[string]any)["profile_chain"] = chain
	c["profiles"] = profiles
	raw, _ := json.Marshal(c)
	return policy.Load(context.Background(), fixtures.Revision, raw)
}

// RT-07: a profile brings its parent chain first; its own keys win; grade rules merge per field.
func TestProfileParent(t *testing.T) {
	b, err := withProfiles(t, []any{"site"}, map[string]any{
		"base": map[string]any{"domain": "n2sf", "thresholds": map[string]any{"risk_deny": 70, "decision_ttl_max": 300},
			"grade_rules": map[string]any{"S": map[string]any{"min_clearance": "S", "min_acr": "loa2"}}},
		"org": map[string]any{"domain": "n2sf", "parent": "base", "thresholds": map[string]any{"risk_deny": 60}},
		"site": map[string]any{"domain": "n2sf", "parent": "org",
			"grade_rules": map[string]any{"S": map[string]any{"min_acr": "loa3"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	risk := func(n float64) map[string]any { return map[string]any{"risk.score": map[string]any{"score": n}} }
	contract := []string{"subject.properties.acr", "subject.properties.clearance", "subject.properties.groups"}
	// risk 65: under base's 70 but over org's 60 - the child's value applies.
	r, _ := b.Decide(context.Background(), policy.Input{Request: fixtures.Request("alice", "public", "read", true), Attributes: risk(65), Contract: contract})
	if r.Allow || r.ReasonCodes[0] != policy.DenyRisk {
		t.Errorf("inherited risk_deny 60: %v %v", r.Allow, r.ReasonCodes)
	}
	// alice: clearance S (from base), loa2 < site's loa3 -> step-up, not a grade deny.
	req := fixtures.Request("alice", "secret", "read", true)
	r, _ = b.Decide(context.Background(), policy.Input{Request: req, Attributes: risk(5), Contract: contract})
	if r.Allow || r.ReasonCodes[0] != policy.StepUpRequired {
		t.Errorf("grade rule merged per field: %v %v", r.Allow, r.ReasonCodes)
	}
	r, _ = b.Decide(context.Background(), policy.Input{Request: fixtures.Request("carol", "public", "read", true), Attributes: risk(5), Contract: contract})
	if !r.Allow || r.TTL != 300 {
		t.Errorf("ttl max from the grandparent: %v ttl %d", r.Allow, r.TTL)
	}
}

func TestProfileRejected(t *testing.T) {
	cases := map[string]map[string]any{
		"cycle": {"a": map[string]any{"domain": "n2sf", "parent": "b"}, "b": map[string]any{"domain": "n2sf", "parent": "a"}},
		"typo":  {"a": map[string]any{"domain": "n2sf", "thresholds": map[string]any{"risk_dney": 70}}},
		"range": {"a": map[string]any{"domain": "n2sf", "thresholds": map[string]any{"risk_deny": 170}}},
		"grade": {"a": map[string]any{"domain": "n2sf", "grade_rules": map[string]any{"X": map[string]any{"min_acr": "loa2"}}}},
		"loa":   {"a": map[string]any{"domain": "n2sf", "grade_rules": map[string]any{"C": map[string]any{"min_acr": "loa9"}}}},
	}
	for name, ps := range cases {
		_, err := withProfiles(t, []any{"a"}, ps)
		if err == nil {
			t.Errorf("%s: bundle accepted", name)
		} else if name == "cycle" && !strings.Contains(err.Error(), "cycle") {
			t.Errorf("cycle: %v", err)
		}
	}
}
