// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for LoA mapping rules in policy bundles.

package policy_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

func TestLoaMapping(t *testing.T) {
	c := fixtures.BundleContent()
	c["loa_mappings"] = map[string]any{"builtin": map[string]any{"rules": []any{
		map[string]any{"amr_any": []any{"hwk"}, "loa": "loa3"},
		map[string]any{"amr_all": []any{"pwd", "otp"}, "loa": "loa2"},
		map[string]any{"amr_all": []any{"pwd", "swk"}, "loa": "loa2"},
		map[string]any{"amr_any": []any{"pwd"}, "loa": "loa1"},
	}}} // spec examples/mgmt/resources/loa_mapping.yaml (builtin), the default seed of the C path
	raw, _ := json.Marshal(c)
	b, err := policy.Load(context.Background(), fixtures.Revision, raw)
	if err != nil {
		t.Fatal(err)
	}
	decide := func(acr string, amr ...string) policy.Result {
		req := fixtures.Request("carol", "secret", "read", true) // S page with min_acr loa3
		p := req["subject"].(map[string]any)["properties"].(map[string]any)
		p["acr"] = acr
		a := []any{}
		for _, x := range amr {
			a = append(a, x)
		}
		p["amr"] = a
		r, err := b.Decide(context.Background(), policy.Input{Request: req, Attributes: map[string]any{
			"risk.score": map[string]any{"score": 5.0}}, Contract: []string{
			"subject.properties.acr", "subject.properties.amr", "subject.properties.clearance", "subject.properties.groups"}})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := decide("2", "pwd", "hwk"); !r.Allow {
		t.Errorf("IdP acr 2 + hwk should map to loa3 and permit: %v", r.ReasonCodes)
	}
	if r := decide("2", "pwd", "otp"); r.Allow || r.ReasonCodes[0] != policy.StepUpRequired {
		t.Errorf("pwd+otp = loa2 should need step-up: %v %v", r.Allow, r.ReasonCodes)
	}
	// test server ztop-kctest (2026-10-19): a browser login without an LoA sub-flow gives acr "1";
	// the amr of the steps (default.reference.value) decides the level.
	if r := decide("1", "pwd", "hwk"); !r.Allow {
		t.Errorf("KC-04 relay step with reference hwk should map to loa3: %v", r.ReasonCodes)
	}
	if r := decide("1", "pwd", "swk"); r.Allow {
		t.Errorf("KC-03 software-key certificate is loa2, not enough for loa3: %v", r.ReasonCodes)
	}
	if r := decide("1"); r.Allow {
		t.Errorf("acr 1 without amr (steps without reference values) must not satisfy loa3: %v", r.ReasonCodes)
	}
	if r := decide("weird"); r.Allow {
		t.Errorf("unmapped acr must not satisfy loa3: %v", r.ReasonCodes)
	}
	if r := decide("loa3"); !r.Allow {
		t.Errorf("K-ZTOP level kept as is: %v", r.ReasonCodes)
	}
}

func load(t *testing.T, thresholds map[string]any) *policy.Bundle {
	t.Helper()
	c := fixtures.BundleContent()
	p := c["profiles"].(map[string]any)["n2sf-conformance"].(map[string]any)
	th := p["thresholds"].(map[string]any)
	for k, v := range thresholds {
		th[k] = v
	}
	raw, _ := json.Marshal(c)
	b, err := policy.Load(context.Background(), fixtures.Revision, raw)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decideWith(t *testing.T, b *policy.Bundle, subject, resource string, attrs map[string]any) policy.Result {
	t.Helper()
	r, err := b.Decide(context.Background(), policy.Input{Request: fixtures.Request(subject, resource, "read", true),
		Attributes: attrs, Contract: []string{"subject.properties.acr", "subject.properties.clearance", "subject.properties.groups"}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// P-4: without a risk score C and S close, O follows the policy; "open" keeps the old behaviour.
func TestRiskUnavailable(t *testing.T) {
	b := load(t, nil)
	if r := decideWith(t, b, "carol", "secret", nil); r.Allow || r.ReasonCodes[0] != policy.EvalAttributeMissing {
		t.Errorf("S without risk: %v %v, want EVAL_ATTRIBUTE_MISSING", r.Allow, r.ReasonCodes)
	}
	if r := decideWith(t, b, "carol", "public", nil); !r.Allow {
		t.Errorf("O without risk: %v", r.ReasonCodes)
	}
	open := load(t, map[string]any{"risk_unavailable": "open"})
	if r := decideWith(t, open, "carol", "secret", nil); !r.Allow {
		t.Errorf("risk_unavailable=open: %v", r.ReasonCodes)
	}
}

// P-2: a score in the step-up band asks for one level above the grade minimum, once.
func TestRiskStepUpBand(t *testing.T) {
	b := load(t, map[string]any{"risk_step_up": 40})
	risk := func(n float64) map[string]any { return map[string]any{"risk.score": map[string]any{"score": n}} }
	r := decideWith(t, b, "alice", "public", risk(50)) // O, no grade minimum -> loa2; alice is loa2
	if !r.Allow {
		t.Errorf("loa2 session at risk 50 on O should pass (base loa1 -> loa2): %v", r.ReasonCodes)
	}
	r = decideWith(t, b, "bob", "public", risk(50)) // bob is loa1
	if r.Allow || r.ReasonCodes[0] != policy.StepUpRequired {
		t.Errorf("loa1 session at risk 50: %v %v, want step-up to loa2", r.Allow, r.ReasonCodes)
	}
	if r := decideWith(t, b, "bob", "public", risk(10)); !r.Allow {
		t.Errorf("risk 10 below the band: %v", r.ReasonCodes)
	}
}

// A LoaMapping with spec.idp applies to subject tokens that issuer entry verified;
// the built-in one (idp empty) to the others, and to an IdP without a mapping of its own.
func TestLoaMappingPerIdP(t *testing.T) {
	c := fixtures.BundleContent()
	c["loa_mappings"] = map[string]any{
		"builtin": map[string]any{"rules": []any{
			map[string]any{"amr_any": []any{"hwk"}, "loa": "loa3"},
			map[string]any{"amr_any": []any{"pwd"}, "loa": "loa1"},
		}},
		"partner": map[string]any{"idp": "partner", "rules": []any{
			map[string]any{"acr": "2", "amr_all": []any{"pwd", "otp"}, "loa": "loa3"},
			map[string]any{"amr_any": []any{"pwd"}, "loa": "loa1"},
		}},
	}
	raw, _ := json.Marshal(c)
	b, err := policy.Load(context.Background(), fixtures.Revision, raw)
	if err != nil {
		t.Fatal(err)
	}
	decide := func(idp, acr string, amr ...string) policy.Result {
		req := fixtures.Request("carol", "secret", "read", true) // S page with min_acr loa3
		a := []any{}
		for _, x := range amr {
			a = append(a, x)
		}
		r, err := b.Decide(context.Background(), policy.Input{Request: req, Attributes: map[string]any{
			"risk.score": map[string]any{"score": 5.0}}, Contract: []string{"subject.properties.clearance", "subject.properties.groups"},
			Verified: map[string]any{"acr": acr, "amr": a}, VerifiedIdP: idp})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := decide("partner", "2", "pwd", "otp", "mfa"); !r.Allow {
		t.Errorf("partner acr 2 + otp should be loa3 by the partner mapping: %v", r.ReasonCodes)
	}
	if r := decide("", "2", "pwd", "otp", "mfa"); r.Allow {
		t.Errorf("the built-in mapping has no otp rule: a realm token must not reach loa3: %v", r.ReasonCodes)
	}
	if r := decide("partner", "1", "pwd", "hwk"); r.Allow {
		t.Errorf("the partner mapping replaces the built-in one (hwk is not loa3 there): %v", r.ReasonCodes)
	}
	if r := decide("", "1", "pwd", "hwk"); !r.Allow {
		t.Errorf("built-in hwk = loa3 for realm tokens: %v", r.ReasonCodes)
	}
	if r := decide("corp", "1", "pwd", "hwk"); r.Allow {
		t.Errorf("an external IdP without its own mapping must not use the realm's rules: %v", r.ReasonCodes)
	}
	// an acr spelled like a K-ZTOP level is not taken from an external issuer as it is
	if r := decide("partner", "loa3", "pwd"); r.Allow {
		t.Errorf("partner acr loa3 with pwd only must go through the partner rules (loa1): %v", r.ReasonCodes)
	}
	if r := decide("corp", "loa3", "pwd", "hwk"); r.Allow {
		t.Errorf("corp acr loa3 without a corp mapping must be dropped: %v", r.ReasonCodes)
	}
	if r := decide("", "loa3"); !r.Allow {
		t.Errorf("realm (or PEP) acr loa3 is kept as before: %v", r.ReasonCodes)
	}
}
