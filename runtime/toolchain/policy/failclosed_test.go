// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Tests that a bundle without a policy model denies graded resources (fails closed).

package policy_test

import (
	"context"
	"slices"
	"testing"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

// A bundle without a policy model fails closed for graded resources (sample run 4 on test server: a
// C file opened with loa1 and a device that was not compliant): without a grade rule C and S are
// denied (DENY_NO_MODEL); with one, the meta-policy floors apply whatever the profile says.
func TestLegacyBundleFailsClosed(t *testing.T) {
	decide := func(b *policy.Bundle, subject, resource string, attrs map[string]any) policy.Result {
		t.Helper()
		req := fixtures.Request(subject, resource, "read", true)
		r, err := b.Decide(context.Background(), policy.Input{Request: req, Attributes: attrs,
			Contract: []string{"subject.properties.acr", "subject.properties.amr", "subject.properties.clearance", "subject.properties.device_id"}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	risk := map[string]any{"score": float64(5)}
	posture := func(c string) map[string]any { return map[string]any{"managed": true, "compliance": c} }

	// no profiles at all (the test server tenant bundle default:default@4)
	none, err := withProfiles(t, []any{}, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	for _, res := range []string{"salary", "secret"} {
		r := decide(none, "bob", res, map[string]any{policy.AttrRisk: risk, policy.AttrClearance: "C", policy.AttrPosture: posture("noncompliant")})
		if r.Allow || !slices.Contains(r.ReasonCodes, policy.DenyNoModel) {
			t.Errorf("%s without a model or grade rule: %v %v, want DENY_NO_MODEL", res, r.Allow, r.ReasonCodes)
		}
	}
	if r := decide(none, "bob", "public", map[string]any{policy.AttrRisk: risk}); !r.Allow {
		t.Errorf("O page follows the policy: %v", r.ReasonCodes)
	}

	// a profile that asks too little for C: the floors (clearance C, loa3, compliant device) hold
	weak, err := withProfiles(t, []any{"weak"}, map[string]any{"weak": map[string]any{"domain": "n2sf",
		"grade_rules": map[string]any{"C": map[string]any{"min_acr": "loa1"}, "S": map[string]any{"min_acr": "loa1"}}}})
	if err != nil {
		t.Fatal(err)
	}
	good := map[string]any{policy.AttrRisk: risk, policy.AttrClearance: "C", policy.AttrPosture: posture("compliant")}
	cases := []struct {
		name, subject, resource, code string
		attrs                         map[string]any
		allow                         bool
	}{
		{"C loa2 is lifted to loa3", "gina", "salary", policy.StepUpRequired, good, false},
		{"C without a device", "bob", "salary", "DENY_DEVICE", good, false},
		{"C clearance below C", "alice", "salary", policy.DenyGrade, map[string]any{policy.AttrRisk: risk, policy.AttrClearance: "S", policy.AttrPosture: posture("compliant")}, false},
		{"C device not compliant", "carol", "salary", "DENY_DEVICE", map[string]any{policy.AttrRisk: risk, policy.AttrClearance: "C", policy.AttrPosture: posture("noncompliant")}, false},
		{"C everything met", "carol", "salary", policy.AllowPolicy, good, true},
		{"S loa1 is lifted to loa2", "bob", "secret", policy.StepUpRequired, map[string]any{policy.AttrRisk: risk, policy.AttrClearance: "S"}, false},
	}
	for _, c := range cases {
		r := decide(weak, c.subject, c.resource, c.attrs)
		if r.Allow != c.allow || !slices.Contains(r.ReasonCodes, c.code) {
			t.Errorf("%s: %v %v, want %v %s", c.name, r.Allow, r.ReasonCodes, c.allow, c.code)
		}
	}
}
