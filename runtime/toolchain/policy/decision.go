// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Renders a decision result as the F1 response body.

package policy

// Decision renders a result as the F1 response body (data-model/decision.v1.schema.json).
// token is the decision token for a permit, empty otherwise.
func (r Result) Decision(decisionID, revision, token string) map[string]any {
	obl := make([]any, 0, len(r.Obligations))
	for _, o := range r.Obligations {
		obl = append(obl, o)
	}
	ctx := map[string]any{
		"decision_id":     decisionID,
		"reason_codes":    r.ReasonCodes,
		"obligations":     obl,
		"policy_revision": revision,
		"ttl":             r.TTL,
		"result":          r.Outcome(),
	}
	if r.Allow && token != "" {
		ctx["decision_token"] = token
	}
	return map[string]any{"decision": r.Allow, "context": ctx}
}

// ObligationTypes lists the obligation types (the token's obl claim).
func (r Result) ObligationTypes() []string {
	out := []string{}
	for _, o := range r.Obligations {
		if t, ok := o["type"].(string); ok {
			out = append(out, t)
		}
	}
	return out
}
