// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for trust exceptions in policy bundles.

package policy_test

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

func withExceptions(t *testing.T, ex map[string]any) (*policy.Bundle, error) {
	t.Helper()
	c := fixtures.BundleContent()
	c["trust_exceptions"] = ex
	raw, _ := json.Marshal(c)
	return policy.Load(context.Background(), fixtures.Revision, raw)
}

func exc(subject, resType, resID string, steps ...string) map[string]any {
	s := []any{}
	for _, x := range steps {
		s = append(s, x)
	}
	return map[string]any{
		"subject":     map[string]any{"type": "user", "id": subject},
		"resources":   []any{map[string]any{"type": resType, "id": resID}},
		"reason":      "test",
		"valid_from":  "2026-10-18T00:00:00Z",
		"valid_until": "2026-10-19T00:00:00Z",
		"conditions":  map[string]any{"skip_steps": s},
	}
}

// KF-PDP-10: a Published exception waives the risk stage for its subject and resources only,
// inside its validity, and never the grade.
func TestTrustException(t *testing.T) {
	b, err := withExceptions(t, map[string]any{
		"te-dave":    exc("u-dave", "web_page", "/demo/secret", policy.StepRiskThreshold),
		"te-mallory": exc("u-mallory", "web_page", "/demo/public", policy.StepRiskThreshold),
		"te-salary":  exc("u-mallory", "file", "/hr/salary", policy.StepRiskThreshold),
	})
	if err != nil {
		t.Fatal(err)
	}
	in := time.Date(2026, 10, 18, 9, 0, 0, 0, time.UTC)
	decide := func(subject, resource string, now time.Time) policy.Result {
		risk := map[string]any{}
		if s := fixtures.Subjects[subject]; s.Risk >= 0 {
			risk["risk.score"] = map[string]any{"score": float64(s.Risk)}
		}
		r, err := b.Decide(context.Background(), policy.Input{Request: fixtures.Request(subject, resource, "read", true),
			Attributes: risk, Now: now,
			Contract: []string{"subject.properties.acr", "subject.properties.clearance", "subject.properties.groups"}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := decide("dave", "secret", in); !r.Allow || !slices.Contains(r.ReasonCodes, policy.TrustExceptionApplied) ||
		!slices.Equal(r.Exceptions, []string{"te-dave"}) {
		t.Errorf("dave/secret inside validity: %v %v %v", r.Allow, r.ReasonCodes, r.Exceptions)
	}
	if r := decide("dave", "secret", in.Add(15*time.Hour-90*time.Second)); !r.Allow || r.TTL != 90 {
		t.Errorf("90 s before valid_until: ttl %d, want 90 (capped by the exception)", r.TTL)
	}
	if r := decide("dave", "secret", in.Add(24*time.Hour)); r.Allow || r.ReasonCodes[0] != policy.EvalAttributeMissing {
		t.Errorf("dave/secret at valid_until: %v %v, want EVAL_ATTRIBUTE_MISSING", r.Allow, r.ReasonCodes)
	}
	if r := decide("dave", "secret", in.Add(-10*time.Hour)); r.Allow {
		t.Errorf("dave/secret before valid_from: %v", r.ReasonCodes)
	}
	if r := decide("mallory", "public", in); !r.Allow {
		t.Errorf("mallory risk 90 with exception: %v", r.ReasonCodes)
	}
	if r := decide("mallory", "secret", in); r.Allow {
		t.Errorf("exception must not cover another resource: %v", r.ReasonCodes)
	}
	if r := decide("bob", "public", in); slices.Contains(r.ReasonCodes, policy.TrustExceptionApplied) {
		t.Errorf("exception must not cover another subject: %v", r.ReasonCodes)
	}
	if r := decide("mallory", "salary", in); r.Allow || r.ReasonCodes[0] != policy.EvalAttributeMissing {
		t.Errorf("grade is never skipped (mallory has no clearance): %v %v", r.Allow, r.ReasonCodes)
	}
	if r := decide("alice", "salary", in); r.Allow || r.ReasonCodes[0] != policy.DenyGrade {
		t.Errorf("clearance S on a C file: %v %v, want DENY_GRADE", r.Allow, r.ReasonCodes)
	}
}

func TestTrustExceptionRejected(t *testing.T) {
	bad := map[string]map[string]any{
		"grade step": exc("u-dave", "web_page", "/demo/secret", "n2sf_grade"),
		"no steps":   exc("u-dave", "web_page", "/demo/secret"),
		"wildcard":   exc("u-dave", "web_page", "/demo/*", policy.StepRiskThreshold),
		"no subject": exc("", "web_page", "/demo/secret", policy.StepRiskThreshold),
	}
	rev := exc("u-dave", "web_page", "/demo/secret", policy.StepRiskThreshold)
	rev["valid_until"] = "2026-10-17T00:00:00Z"
	bad["until before from"] = rev
	for name, e := range bad {
		if _, err := withExceptions(t, map[string]any{"te": e}); err == nil {
			t.Errorf("%s: bundle should be rejected", name)
		}
	}
}

// Policy model v0.2 4.2 ⑤: a permit's ttl stops at the earliest end of validity of the
// attributes it used.
func TestAttributeExpiryCapsTTL(t *testing.T) {
	b, err := withExceptions(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 18, 9, 0, 0, 0, time.UTC)
	in := policy.Input{Request: fixtures.Request("carol", "secret", "read", true), Now: now,
		Attributes: map[string]any{"risk.score": map[string]any{"score": 5.0}},
		Contract:   []string{"subject.properties.acr", "subject.properties.clearance", "subject.properties.groups"}}
	r, err := b.Decide(context.Background(), in)
	if err != nil || !r.Allow || r.TTL != 300 {
		t.Fatalf("without expiry: %v %v ttl %d", err, r.ReasonCodes, r.TTL)
	}
	in.AttributesUntil = now.Add(42 * time.Second)
	if r, _ := b.Decide(context.Background(), in); !r.Allow || r.TTL != 42 {
		t.Errorf("risk valid for 42 s: ttl %d, want 42", r.TTL)
	}
}

// Policy model v0.2 4.2: evaluation errors deny with EVAL_* instead of failing the request.
func TestEvaluationErrors(t *testing.T) {
	b, err := withExceptions(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	contract := []string{"subject.properties.acr", "subject.properties.clearance", "subject.properties.groups"}
	r, err := b.Decide(context.Background(), policy.Input{Request: fixtures.Request("dave", "secret", "read", true),
		Attributes: map[string]any{}, Missing: map[string]string{"risk.score": "EXPIRED"}, Contract: contract})
	if err != nil || r.Allow || r.ReasonCodes[0] != policy.EvalAttributeExpired || r.TTL != 0 {
		t.Errorf("expired risk on S: %v %v %v ttl %d, want EVAL_ATTRIBUTE_EXPIRED", err, r.Allow, r.ReasonCodes, r.TTL)
	}

	c := fixtures.BundleContent()
	src := "package ztop.broken\nimport rego.v1\ndecision := {\"allow\": true} if { 1 / to_number(input.action.name) > 0 }\n"
	c["policies"].(map[string]any)["broken"] = map[string]any{"version": 1, "spec": map[string]any{
		"engine": "opa", "language": "rego", "source": map[string]any{"inline": src}}}
	ps := c["policy_set"].(map[string]any)
	ps["policies"] = append(ps["policies"].([]any), "broken")
	raw, _ := json.Marshal(c)
	bb, err := policy.Load(context.Background(), fixtures.Revision, raw)
	if err != nil {
		t.Fatal(err)
	}
	r, err = bb.Decide(context.Background(), policy.Input{Request: fixtures.Request("alice", "public", "read", true),
		Attributes: map[string]any{"risk.score": map[string]any{"score": 5.0}}, Contract: contract})
	if err != nil || r.Allow || r.ReasonCodes[0] != policy.EvalPolicyError || r.EvalError == "" {
		t.Errorf("policy runtime error: %v %v %v %q, want EVAL_POLICY_ERROR", err, r.Allow, r.ReasonCodes, r.EvalError)
	}
}
