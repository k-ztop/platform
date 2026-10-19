// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Policy model fixture for the NIST scenario conformance cases.

package fixtures

// Policy model fixture (policy model v0.2 8.5, NIST SP 1800-35): a small tenant bundle with a
// model whose S cell falls back to restricted access for a device that is not managed (C-6,
// BYOD) and whose C cell falls back to restricted access from outside the internal network
// (H-6), KR-35. The device condition on C has no fallback (C-4, meta-policy).

// ModelRevision is the revision of the model fixture.
const ModelRevision = "default:nist-fixture@1"

// ModelPEP reports the obligation types it carries out; LimitedPEP carries out none.
const (
	ModelPEP   = "pep-restrict"
	LimitedPEP = "pep-limited"
)

const modelRego = `package ztop.fixture.actions

import rego.v1

decision := {"allow": true, "reason_codes": ["ALLOW_POLICY"], "obligations": [], "ttl": 300} if {
	input.action.name in {"read", "download"}
}
`

// ModelBundleContent is the tenant bundle body: policy set, model, default site.
func ModelBundleContent() map[string]any {
	restrictS := map[string]any{"when": []any{"device"}, "actions": []any{"read"},
		"obligations": []any{map[string]any{"type": "download_block"}, map[string]any{"type": "watermark"}}}
	restrictC := map[string]any{"when": []any{"network"}, "obligations": []any{map[string]any{"type": "download_block"}}}
	return map[string]any{
		"policy_sets": map[string]any{"fixture-base": map[string]any{"policies": []any{"fixture-actions"}, "combining": "deny-overrides"}},
		"policies": map[string]any{"fixture-actions": map[string]any{"version": 1, "spec": map[string]any{
			"engine": "opa", "language": "rego", "source": map[string]any{"inline": modelRego}}}},
		"models": map[string]any{"nist-fixture": map[string]any{
			"title": map[string]any{"en": "testkit model"}, "framework": "nist", "model_version": 1,
			"levels": []any{
				map[string]any{"name": "C", "n2sf_grades": []any{"C"}},
				map[string]any{"name": "S", "n2sf_grades": []any{"S"}},
				map[string]any{"name": "O", "n2sf_grades": []any{"O"}},
			},
			"subject_classes": []any{map[string]any{"name": "user", "kind": "human"}},
			"default_class":   "user",
			"matrix": map[string]any{"user": map[string]any{
				"C": map[string]any{"min_loa": "loa3", "device": map[string]any{"trust": "compliant"},
					"network": map[string]any{"zones": []any{"internal"}, "remote": "deny"}, "restricted": restrictC,
					"risk_unavailable": "open", "failsafe": "deny"},
				"S": map[string]any{"min_loa": "loa2", "device": map[string]any{"trust": "managed"}, "restricted": restrictS,
					"risk_unavailable": "open", "failsafe": "deny"},
				"O": map[string]any{"min_loa": "loa1"},
			}},
			"allow": map[string]any{"policy_set": "fixture-base", "combining": "deny-overrides"},
		}},
		"sites": map[string]any{"default": map[string]any{"default": true, "resources": map[string]any{}, "model_ref": map[string]any{"name": "nist-fixture"}}},
	}
}

// ModelRequest builds a request on a resource of grade g from network zone z with the device
// d-fixture, through pep.
func ModelRequest(subject, grade, action, zone, pep string) map[string]any {
	return map[string]any{
		"subject": map[string]any{"type": "user", "id": subject, "properties": map[string]any{
			"issuer": Issuer, "acr": "loa3", "amr": []any{"pwd", "hwk"}, "device_id": "d-fixture"}},
		"resource": map[string]any{"type": "web_page", "id": "/fixture/" + grade, "properties": map[string]any{"n2sf_grade": grade}},
		"action":   map[string]any{"name": action},
		"context":  map[string]any{"time": "2026-10-18T09:00:00Z", "pep_id": pep, "session_id": "s-" + subject, "network_zone": zone},
	}
}

// ModelAttributes gives each fixture subject a device posture: u-byod a personal device (not
// managed), u-noncompliant a managed device that is not compliant, u-good a compliant one.
func ModelAttributes() []Attribute {
	var out []Attribute
	for id, p := range map[string]map[string]any{
		"u-byod":         {"device_id": "d-fixture", "managed": false, "compliance": "unknown"},
		"u-noncompliant": {"device_id": "d-fixture", "managed": true, "compliance": "noncompliant"},
		"u-good":         {"device_id": "d-fixture", "managed": true, "compliance": "compliant"},
	} {
		out = append(out, Attribute{map[string]string{"type": "user", "id": id}, "device.posture", p, "pip.seed"})
	}
	return out
}

// ModelPeps registers the two PEPs of the model fixture with their capabilities.
func ModelPeps() []map[string]any {
	contract := []any{}
	for _, n := range []string{"issuer", "acr", "amr", "device_id"} {
		contract = append(contract, map[string]any{"name": "subject.properties." + n, "source": "idp_assertion"})
	}
	return []map[string]any{
		{"name": ModelPEP, "attribute_contract": contract, "capabilities": []any{"download_block", "watermark"}},
		{"name": LimitedPEP, "attribute_contract": contract, "capabilities": []any{}},
	}
}
