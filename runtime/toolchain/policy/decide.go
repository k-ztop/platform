// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Fixed trust algorithm stages and reason codes used to decide access requests.

package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// Reason codes used by the fixed stages (data-model/catalog/reason_codes.yaml).
const (
	AllowPolicy  = "ALLOW_POLICY"
	DenyGrade    = "DENY_GRADE"
	DenyRisk     = "DENY_RISK"
	DenyNoPolicy = "DENY_NO_POLICY"
	// DenyNoModel: a C or S resource and a bundle without a policy model and without a grade rule
	// for that grade - the PDP fails closed.
	DenyNoModel    = "DENY_NO_MODEL"
	StepUpRequired = "STEP_UP_REQUIRED"
	// Evaluation errors are denials (policy model v0.2 4.2): an unknown or expired attribute and
	// a policy that cannot be evaluated (XACML Indeterminate).
	EvalAttributeMissing = "EVAL_ATTRIBUTE_MISSING"
	EvalAttributeExpired = "EVAL_ATTRIBUTE_EXPIRED"
	EvalPolicyError      = "EVAL_POLICY_ERROR"
	// DenyTokenInvalid: the subject token the PEP passed does not verify.
	DenyTokenInvalid = "DENY_TOKEN_INVALID" //nolint:gosec // a reason code, not a credential
)

// Attribute names the fixed stages read from the PIP (F2).
const (
	AttrRisk      = "risk.score"
	AttrClearance = "n2sf.clearance" // KR-3 (draft name)
	AttrPosture   = "device.posture" // device entity (subject.properties.device_id)
)

// Result of one decision.
type Result struct {
	Allow       bool
	ReasonCodes []string
	Obligations []map[string]any
	TTL         int    // seconds; 0 for every deny and step-up
	Grade       string // resource n2sf_grade (O when absent)
	Acr         string // assurance level the decision used (loa1~loa3 after LoaMapping, contract applied)
	Matched     []string
	Exceptions  []string // trust exceptions that covered the request (names)
	EvalError   string   // why a policy could not be evaluated (EVAL_POLICY_ERROR), for the log
	// Policy model decisions: where the request landed and each formula step.
	Model        string
	ModelVersion int
	Site         string
	Level        string
	Classes      []string
	Stages       []Stage
}

// Outcome is the four-state result (decision.v1 DecisionResult, D127): permit,
// permit_conditional, pending (step-up or approval first), deny or error (EVAL_*).
func (r Result) Outcome() string {
	switch {
	case r.Allow && len(r.Obligations) > 0:
		return "permit_conditional"
	case r.Allow:
		return "permit"
	}
	for _, c := range r.ReasonCodes {
		switch c {
		case StepUpRequired, ApprovalRequired:
			return "pending"
		case EvalAttributeMissing, EvalAttributeExpired, EvalPolicyError:
			return "error"
		}
	}
	return "deny"
}

// Input of one decision.
type Input struct {
	Request    map[string]any // AuthZEN request {subject, resource, action, context}
	Attributes map[string]any // F2 values of the subject by attribute name
	// Entities are the values per entity as read ("subject", "device"), input.entity_attributes:
	// a policy that needs one entity's value reads it there, never the other's under the same
	// name. Attributes stays the combined view of the fixed stages.
	Entities map[string]map[string]any
	// Contract lists the request property paths the calling PEP may supply for C/S decisions
	// (Pep.spec.attribute_contract names, e.g. "subject.properties.acr"). Properties outside it
	// are removed before a C or S resource is decided.
	Contract []string
	// Now is the decision time for trust exception validity (zero: the current time).
	Now time.Time
	// AttributesUntil is the earliest end of validity of the F2 values in Attributes (zero: no
	// limit). A permit's ttl never reaches past it (policy model v0.2 4.2 ⑤).
	AttributesUntil time.Time
	// Missing gives the F2 reason (NO_SOURCE, EXPIRED, …) for attributes not in Attributes.
	Missing map[string]string
	// EntityMissing gives the reasons per entity ("subject", "device") for names not in Entities.
	EntityMissing map[string]map[string]string
	// DeviceAssurance is how the subject's device was identified: "" by its id (a
	// certificate, the Agent, a gateway header), DeviceAssuranceLow by a MAC found among the managed
	// devices (meets the device condition up to S, never for C: DEVICE_ID_WEAK), DeviceUnmanaged
	// for a MAC no managed device has (no device: DEVICE_NOT_MANAGED).
	DeviceAssurance string
	// Capabilities are the obligation types the calling PEP can carry out (Pep.spec.capabilities);
	// nil = unknown, not checked. With a policy model, a permit carrying another type is a deny.
	Capabilities []string
	// RiskIncomplete is the reason the subject's own risk score is unavailable (NO_SOURCE,
	// EXPIRED, STALE ...), even when Attributes carries its device's score. risk_unavailable
	// applies then: a device's score never stands in for the subject's missing one (D140,
	// RFC 0001 3.11). Empty = the subject's risk is known.
	RiskIncomplete string
	// Verified are subject properties from a token the PDP verified itself (RT-25: issuer, acr,
	// amr, auth_time, ClaimMapping results). They are set after the attribute contract filter:
	// the PEP did not assert them.
	Verified map[string]any
	// VerifiedIdP is the name of the external issuer entry that verified the subject token
	// (idtoken Result.Issuer); "" for no token or a token of the tenant realm (the caller maps
	// the realm's entry to ""). With a name, only the LoaMappings whose spec.idp names it apply,
	// to any acr (also one spelled like a K-ZTOP level); without such a mapping the acr is
	// dropped: an external issuer's assurance is never read through the realm's rules.
	VerifiedIdP string
}

var gradeRank = map[string]int{"O": 0, "S": 1, "C": 2}

var acrRank = map[string]int{"loa1": 1, "loa2": 2, "loa3": 3}

// Decide runs the Trust Algorithm on one request.
func (b *Bundle) Decide(ctx context.Context, in Input) (Result, error) {
	req := in.Request
	if b.models != nil {
		now := in.Now
		if now.IsZero() {
			now = time.Now()
		}
		return b.decideModel(ctx, in, req, now), nil
	}
	grade := str(path(req, "resource", "properties", "n2sf_grade"))
	if grade == "" {
		grade = "O"
	}
	if grade == "C" || grade == "S" {
		req = filterContract(req, in.Contract)
	}
	if len(in.Verified) > 0 {
		req = withProperties(req, in.Verified)
	}
	req = b.normalizeLoa(req, in.VerifiedIdP)
	input := map[string]any{}
	for k, v := range req {
		input[k] = v
	}
	input["attributes"] = in.Attributes
	input["entity_attributes"] = entityAttributes(in)
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	excs, skip, excUntil := b.exceptionsFor(req, now)
	if len(excs) > 0 {
		steps := make([]any, 0, len(skip))
		for _, s := range []string{StepRiskThreshold, StepDevicePosture} {
			if skip[s] {
				steps = append(steps, s)
			}
		}
		input["trust_exception"] = map[string]any{"skip_steps": steps}
	}

	// ① policy rules, after the attributes they declare required (design 01 7)
	res := Result{Grade: grade, Acr: str(path(req, "subject", "properties", "acr")), Exceptions: excs}
	if code, why := requiredMissing(b.policies, in); code != "" {
		return denyMissing(res, code, why), nil
	}
	rule, matched, err := rulesOf(ctx, b.policies, b.Combining, input)
	res.Matched = matched
	if err != nil {
		// Indeterminate is a deny, not a failed request (policy model v0.2 4.2): the PEP must
		// not fall back to its failsafe because a policy is broken.
		r := deny(res, EvalPolicyError)
		r.EvalError = err.Error()
		return r, nil //nolint:nilerr // the error is carried in the result

	}

	// ② N2SF grade and ③ risk: hard denies, step-up cannot fix them. A bundle without a policy
	// model fails closed for C and S: without a grade rule the grade is not judged at all, so
	// deny; with one, the floors of the meta-policy apply whatever the profile says (C: clearance
	// C, loa3 and a compliant device; S: clearance S, loa2) - policy model v0.2 6.2.
	gr, haveRule := b.gradeRule(grade)
	if (grade == "C" || grade == "S") && !haveRule {
		return deny(res, DenyNoModel), nil
	}
	if r := gr; r.MinClearance != "" {
		cl := str(in.Attributes[AttrClearance])
		if cl == "" {
			cl = str(path(req, "subject", "properties", "clearance"))
		}
		if cl == "" {
			return deny(res, unknown(in.Missing[AttrClearance])), nil
		}
		if c, known := gradeRank[cl]; !known || c < gradeRank[r.MinClearance] {
			return deny(res, DenyGrade), nil
		}
	}
	if grade == "C" {
		// the top grade needs a compliant device; a trust exception does not waive it
		if code, why := deviceCheck(req, in, &Device{Trust: "compliant"}); code != "" {
			return denyMissing(res, code, why), nil
		}
	}
	// A trust exception may waive the risk stage (risk_threshold), never the grade.
	score, haveRisk := riskScore(in.Attributes[AttrRisk])
	skipRisk := skip[StepRiskThreshold]
	switch {
	case skipRisk:
	case haveRisk && score >= b.riskDeny():
		return deny(res, DenyRisk), nil
	case (!haveRisk || in.RiskIncomplete != "") && (grade == "C" || grade == "S") && b.riskUnavailable() != "open":
		// No risk score of the subject (PIP down, no source or expired): C and S resources close
		// (P-4, draft default) as an evaluation error.
		return deny(res, unknown(riskMissing(in))), nil
	}

	// rule outcome
	if !rule.applicable {
		return deny(res, DenyNoPolicy), nil
	}
	if !rule.allow {
		res.ReasonCodes = rule.reasons
		res.Obligations = rule.obligations
		if len(res.ReasonCodes) == 0 {
			res.ReasonCodes = []string{DenyNoPolicy}
		}
		return res, nil
	}

	// ④ obligations: grade minimum assurance turns a permit into a step-up.
	acr := str(path(req, "subject", "properties", "acr"))
	if gr.MinAcr != "" && acrRank[acr] < acrRank[gr.MinAcr] {
		return stepUp(res, gr.MinAcr), nil
	}
	// Elevated risk below the deny threshold asks for one level above the grade minimum
	// (P-2, only when the profile sets thresholds.risk_step_up). The target is fixed by the
	// grade, so a session that re-authenticated to it is not asked again.
	if su := b.profile.Thresholds.RiskStepUp; su != nil && !skipRisk && haveRisk && score >= *su {
		base := "loa1"
		if gr.MinAcr != "" {
			base = gr.MinAcr
		}
		if want := levelAbove(base); want != "" && acrRank[acr] < acrRank[want] {
			return stepUp(res, want), nil
		}
	}
	res.Allow = true
	res.ReasonCodes = rule.reasons
	if len(res.ReasonCodes) == 0 {
		res.ReasonCodes = []string{AllowPolicy}
	}
	if len(excs) > 0 {
		res.ReasonCodes = union(res.ReasonCodes, []string{TrustExceptionApplied})
	}
	res.Obligations = rule.obligations
	res.TTL = rule.ttl
	if res.TTL <= 0 {
		res.TTL = DefaultTTL
	}
	if m := b.profile.Thresholds.DecisionTTLMax; m != nil && *m > 0 && res.TTL > *m {
		res.TTL = *m
	}
	// A permit must not outlive what it relied on: the trust exception's valid_until and the
	// validity of the attributes used. Neither the PEP cache nor the decision token keeps it longer.
	if len(excs) > 0 {
		res.TTL = capTTL(res.TTL, excUntil, now)
	}
	if !in.AttributesUntil.IsZero() {
		res.TTL = capTTL(res.TTL, in.AttributesUntil, now)
	}
	return res, nil
}

// capTTL limits ttl to the seconds left until end (at least 1: the permit was valid now).
func capTTL(ttl int, end, now time.Time) int {
	left := int(end.Sub(now) / time.Second)
	if left < 1 {
		left = 1
	}
	return min(ttl, left)
}

// unknown is the evaluation error code for an attribute F2 did not give.
func unknown(reason string) string {
	if reason == "EXPIRED" {
		return EvalAttributeExpired
	}
	return EvalAttributeMissing
}

func stepUp(r Result, level string) Result {
	r.Allow = false
	r.ReasonCodes = []string{StepUpRequired}
	r.Obligations = []map[string]any{{"type": "step_up", "params": map[string]any{"acr_values": level, "max_age": 300}}}
	r.TTL = 0
	return r
}

// levelAbove returns the next assurance level ("" when already loa3: nothing higher to ask).
func levelAbove(acr string) string {
	switch acrRank[acr] {
	case 0:
		return "loa1"
	case 1:
		return "loa2"
	case 2:
		return "loa3"
	}
	return ""
}

// gradeRule is the profile's rule for a grade with the meta-policy floors (C: clearance C, loa3;
// S: clearance S, loa2); ok is false when the profile has no rule for the grade.
func (b *Bundle) gradeRule(grade string) (GradeRule, bool) {
	r, ok := b.profile.GradeRules[grade]
	floor := map[string]GradeRule{"C": {MinClearance: "C", MinAcr: "loa3"}, "S": {MinClearance: "S", MinAcr: "loa2"}}[grade]
	if gradeRank[r.MinClearance] < gradeRank[floor.MinClearance] || r.MinClearance == "" {
		r.MinClearance = floor.MinClearance
	}
	if acrRank[r.MinAcr] < acrRank[floor.MinAcr] {
		r.MinAcr = floor.MinAcr
	}
	return r, ok
}

func (b *Bundle) riskUnavailable() string {
	if s := b.profile.Thresholds.RiskUnavailable; s != nil {
		return string(*s)
	}
	return "deny_cs"
}

func deny(r Result, code string) Result {
	r.Allow = false
	r.ReasonCodes = []string{code}
	r.Obligations = nil
	r.TTL = 0
	return r
}

// denyMissing is the evaluation error of a missing required attribute: the code, then the PCH
// reason (STALE, QUALITY_INSUFFICIENT, VALUE_CONFLICT ...) when it says more than the code.
func denyMissing(r Result, code, why string) Result {
	r = deny(r, code)
	if why != "" && why != "EXPIRED" {
		r.ReasonCodes = append(r.ReasonCodes, why)
	}
	return r
}

func (b *Bundle) riskDeny() int {
	if v := b.profile.Thresholds.RiskDeny; v != nil {
		return *v
	}
	return DefaultRiskDeny
}

type ruleResult struct {
	applicable  bool
	allow       bool
	reasons     []string
	obligations []map[string]any
	ttl         int
}

// rulesOf evaluates the policies of one set and combines the results.
func rulesOf(ctx context.Context, policies []compiled, combining string, input map[string]any) (ruleResult, []string, error) {
	var out ruleResult
	var matched []string
	for _, p := range policies {
		d, err := p.eng.Evaluate(ctx, input)
		if err != nil {
			return ruleResult{}, nil, fmt.Errorf("policy %s: %w", p.name, err)
		}
		if !d.Applicable {
			if combining == AllMustPermit {
				// every policy must apply and permit: one that does not apply is no permission
				return ruleResult{}, matched, nil
			}
			continue // not applicable
		}
		r := ruleResult{applicable: true, allow: d.Allow, reasons: d.ReasonCodes, obligations: d.Obligations, ttl: d.TTL}
		if !r.allow {
			r.ttl = 0
		}
		matched = append(matched, p.name)
		switch combining {
		case FirstApplicable:
			return r, matched, nil
		case PermitOverrides:
			if r.allow {
				return r, matched, nil
			}
			if !out.applicable {
				out = r
			}
		default: // deny-overrides, all-must-permit
			if !r.allow {
				return r, matched, nil
			}
			out = mergePermit(out, r)
		}
	}
	return out, matched, nil
}

func mergePermit(a, b ruleResult) ruleResult {
	if !a.applicable {
		return b
	}
	a.reasons = union(a.reasons, b.reasons)
	a.obligations = append(a.obligations, b.obligations...)
	if b.ttl > 0 && (a.ttl <= 0 || b.ttl < a.ttl) {
		a.ttl = b.ttl
	}
	return a
}

func parseDecision(v any) (ruleResult, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return ruleResult{}, fmt.Errorf("decision is %T, want an object", v)
	}
	allow, ok := m["allow"].(bool)
	if !ok {
		return ruleResult{}, fmt.Errorf("decision.allow is missing or not a boolean")
	}
	r := ruleResult{applicable: true, allow: allow}
	if l, ok := m["reason_codes"].([]any); ok {
		for _, x := range l {
			if s, ok := x.(string); ok {
				r.reasons = append(r.reasons, s)
			}
		}
	}
	if l, ok := m["obligations"].([]any); ok {
		for _, x := range l {
			if o, ok := x.(map[string]any); ok {
				if _, ok := o["type"].(string); ok {
					r.obligations = append(r.obligations, o)
				}
			}
		}
	}
	if t, ok := num(m["ttl"]); ok {
		r.ttl = int(t)
	}
	if !allow {
		r.ttl = 0
	}
	return r, nil
}

// normalizeLoa replaces subject.properties.acr with loa1~loa3 by the LoaMapping rules (first
// match wins). Without a match the acr is removed: an unknown assurance level must not satisfy a
// minimum. idp "" (no token, or the realm's): the built-in rules, and an acr that is already a
// K-ZTOP level is kept. idp named (an external issuer verified the token): the rules of the
// LoaMappings naming it, applied to every acr; none = the acr is removed.
func (b *Bundle) normalizeLoa(req map[string]any, idp string) map[string]any {
	acr := str(path(req, "subject", "properties", "acr"))
	rules := b.loaRules
	if idp != "" {
		rules = b.loaByIdP[idp] // nil: no mapping for this issuer, the acr goes
	} else if _, ok := acrRank[acr]; ok || len(rules) == 0 {
		return req
	}
	amr := map[string]bool{}
	if l, ok := path(req, "subject", "properties", "amr").([]any); ok {
		for _, v := range l {
			if s, ok := v.(string); ok {
				amr[s] = true
			}
		}
	}
	loa := ""
	for _, r := range rules {
		if r.Acr != nil && *r.Acr != "" && *r.Acr != acr {
			continue
		}
		all := true
		for _, a := range r.AmrAll {
			all = all && amr[a]
		}
		anyOK := len(r.AmrAny) == 0
		for _, a := range r.AmrAny {
			anyOK = anyOK || amr[a]
		}
		if all && anyOK {
			loa = string(r.Loa)
			break
		}
	}
	out := map[string]any{}
	for k, v := range req {
		out[k] = v
	}
	s, _ := req["subject"].(map[string]any)
	ns := map[string]any{}
	for k, v := range s {
		ns[k] = v
	}
	np := map[string]any{}
	if p, ok := s["properties"].(map[string]any); ok {
		for k, v := range p {
			np[k] = v
		}
	}
	if acr != "" {
		np["acr_raw"] = acr
	}
	if loa != "" {
		np["acr"] = loa
	} else {
		delete(np, "acr")
	}
	ns["properties"] = np
	out["subject"] = ns
	return out
}

// withProperties copies the request with the given subject properties set.
func withProperties(req map[string]any, props map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range req {
		out[k] = v
	}
	sub := map[string]any{}
	if s, ok := req["subject"].(map[string]any); ok {
		for k, v := range s {
			sub[k] = v
		}
	}
	p := map[string]any{}
	if old, ok := sub["properties"].(map[string]any); ok {
		for k, v := range old {
			p[k] = v
		}
	}
	for k, v := range props {
		p[k] = v
	}
	sub["properties"] = p
	out["subject"] = sub
	return out
}

// filterContract copies the request without the subject and context properties the PEP may
// not supply.
func filterContract(req map[string]any, contract []string) map[string]any {
	allowed := map[string]bool{}
	for _, c := range contract {
		allowed[c] = true
	}
	out := map[string]any{}
	for k, v := range req {
		out[k] = v
	}
	if s, ok := req["subject"].(map[string]any); ok {
		ns := map[string]any{}
		for k, v := range s {
			ns[k] = v
		}
		if p, ok := s["properties"].(map[string]any); ok {
			np := map[string]any{}
			for k, v := range p {
				if allowed["subject.properties."+k] {
					np[k] = v
				}
			}
			ns["properties"] = np
		}
		out["subject"] = ns
	}
	return out
}

func path(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

func str(v any) string { s, _ := v.(string); return s }

func num(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

// riskMissing is the reason the subject's risk is not usable.
func riskMissing(in Input) string {
	if in.RiskIncomplete != "" {
		return in.RiskIncomplete
	}
	return in.Missing[AttrRisk]
}

func riskScore(v any) (int, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return 0, false
	}
	f, ok := num(m["score"])
	return int(f), ok
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range [][]string{a, b} {
		for _, s := range l {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// entityAttributes is input.entity_attributes: each entity's own values (an empty subject map
// when none were given, so policies can always index it).
func entityAttributes(in Input) map[string]any {
	out := map[string]any{"subject": map[string]any{}}
	for k, v := range in.Entities {
		out[k] = v
	}
	return out
}
