// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Decision procedure for bundles that carry a policy model: mandatory, risk, permission and step-up stages.

package policy

import (
	"context"
	"slices"
	"time"
)

// Policy model decision (RT-05, D127, policy model v0.2 4.2): a bundle with models decides with
// the formula below instead of the profile stages.
//
//	0 attributes  an unknown or expired attribute used by a mandatory condition -> EVAL_*
//	1 mandatory   cell deny, clearance, device, network, concurrency, workload -> DENY_* (no
//	              compensation: step-up never lifts them)
//	2 risk        score >= risk.deny -> DENY_RISK, no score and risk_unavailable deny -> EVAL_*
//	3 permission  the site's allow policies, combined -> deny, DENY_NO_POLICY or EVAL_POLICY_ERROR
//	4 step-up     loa, phishing resistance, reauthentication, sensitive actions, risk band
//	              (a failed device or network condition with the cell's restricted access for the
//	              action goes on as restricted, KR-35)
//	5 result      cell + policy obligations; one the PEP cannot enforce -> DENY_OBLIGATION_UNSUPPORTED
//	              (restricted access it cannot enforce -> the original DENY_DEVICE/DENY_NETWORK);
//	              ttl = min(policy, cell and model bounds, session left, reauth left, attributes,
//	              exceptions)

// More reason codes of the formula (data-model/catalog/reason_codes.yaml).
const (
	AllowRestricted = "ALLOW_RESTRICTED" // KR-35: permitted with the cell's restricted-access obligations
	DenyCell        = "DENY_CELL"
	DenyDevice      = "DENY_DEVICE"
	// DeviceNotManaged and DeviceIDWeak follow DENY_DEVICE for a device known by its MAC (D175).
	DeviceNotManaged = "DEVICE_NOT_MANAGED"
	DeviceIDWeak     = "DEVICE_ID_WEAK"
	// Input.DeviceAssurance values (D175).
	DeviceAssuranceLow        = "low"
	DeviceUnmanaged           = "unmanaged"
	DenyNetwork               = "DENY_NETWORK"
	DenyConcurrency           = "DENY_CONCURRENCY"
	DenyObligationUnsupported = "DENY_OBLIGATION_UNSUPPORTED"
	ApprovalRequired          = "APPROVAL_REQUIRED"
)

// Attributes the formula reads besides risk, clearance and posture (KR-28, draft names).
const (
	AttrActiveSessions = "session.active_count" // concurrent sessions of the subject; absent = not checked
	// PDP state written by the response engine's playbooks (KR-29, RT-10), on the subject or its
	// device: PB-2 step-up, PB-3 shorter decisions, PB-4 sign in again.
	AttrRespStepUp      = "response.step_up"          // {"acr_values": "loa3"}
	AttrRespTTL         = "response.decision_ttl_max" // seconds
	AttrRespReauthAfter = "response.reauth_after"     // unix seconds
)

// ResponseAttributes are the response state names the PDP reads for the subject and the device.
var ResponseAttributes = []string{AttrRespStepUp, AttrRespTTL, AttrRespReauthAfter}

// Formula stages (events decision.v1 stages).
const (
	StageAttributes = "attributes"
	StageMandatory  = "mandatory"
	StageRisk       = "risk"
	StagePermission = "permission"
	StageStepUp     = "step_up"
	StageResult     = "result"
)

// Stage is the result of one formula step.
type Stage struct {
	Name    string
	Passed  bool
	Reasons []string
}

// phishingResistantAmr are amr values (RFC 8176 and common IdP values) that prove a
// phishing-resistant authenticator.
var phishingResistantAmr = []string{"hwk", "phr", "phrh"}

var remoteZones = []string{"", "external", "internet", "remote"}

func (b *Bundle) decideModel(ctx context.Context, in Input, req map[string]any, now time.Time) Result {
	r := b.models.resolveResource(req)
	if !b.models.lowest(r) {
		req = filterContract(req, in.Contract)
	}
	if len(in.Verified) > 0 {
		req = withProperties(req, in.Verified)
	}
	req = b.normalizeLoa(req)
	b.models.cell(&r, req, in.Attributes)
	res := Result{Grade: or(str(path(req, "resource", "properties", "n2sf_grade")), "O"), Acr: str(path(req, "subject", "properties", "acr")),
		Model: r.ModelName, ModelVersion: r.Model.ModelVersion, Site: r.Site, Level: r.Level, Classes: r.Classes}
	cell := r.Cell
	top := r.Level == r.Model.Levels[0].Name

	excs, skip, excUntil := b.exceptionsFor(req, now)
	res.Exceptions = excs
	// A trust exception may waive risk; the device step only below the top level (v0.2 6.2).
	skipDevice := skip[StepDevicePosture] && !top
	skipRisk := skip[StepRiskThreshold]

	stop := func(stage, code string) Result {
		out := deny(res, code)
		out.Stages = append(out.Stages, Stage{Name: stage, Reasons: []string{code}})
		return out
	}
	// 0 + 1: mandatory conditions; an unknown attribute they need is an evaluation error.
	if isTrue(cell.Deny) {
		return stop(StageMandatory, DenyCell)
	}
	if cell.MinClearance != "" {
		cl := str(in.Attributes[AttrClearance])
		if cl == "" {
			cl = str(path(req, "subject", "properties", "clearance"))
		}
		if cl == "" {
			return stop(StageAttributes, unknown(in.Missing[AttrClearance]))
		}
		if clearanceRank(r.Model, cl) < r.Model.levelRank(cell.MinClearance) {
			return stop(StageMandatory, DenyGrade)
		}
	}
	action := str(path(req, "action", "name"))
	restrictedBy := ""  // the deny code restricted access replaced (KR-35)
	restrictedWhy := "" // what more it said (DEVICE_NOT_MANAGED of a MAC, D175)
	if cell.Device != nil && cell.Device.Trust != "none" && !skipDevice {
		if code, why := deviceCheck(req, in, cell.Device); code != "" {
			if code != DenyDevice || !cell.restrictedFor("device", action) {
				return withWhy(stop(stageOf(code), code), why)
			}
			restrictedBy, restrictedWhy = DenyDevice, why
		}
	}
	if cell.Network != nil {
		zone := str(path(req, "context", "network_zone"))
		inZone := len(cell.Network.Zones) == 0 || slices.Contains(cell.Network.Zones, zone)
		remote := len(cell.Network.Zones) > 0 && !inZone || len(cell.Network.Zones) == 0 && slices.Contains(remoteZones, zone)
		switch {
		case zone == "" && (len(cell.Network.Zones) > 0 || cell.Network.Remote == "deny") && cell.Network.Remote != "allow":
			return stop(StageAttributes, EvalAttributeMissing)
		case remote && cell.Network.Remote != "allow" && (len(cell.Network.Zones) > 0 || cell.Network.Remote == "deny"):
			if !cell.restrictedFor("network", action) {
				return stop(StageMandatory, DenyNetwork)
			}
			restrictedBy = or(restrictedBy, DenyNetwork)
		}
	}
	if cell.MaxSessions != nil {
		if n, ok := num(in.Attributes[AttrActiveSessions]); ok && int(n) > *cell.MaxSessions {
			return stop(StageMandatory, DenyConcurrency)
		}
	}
	if cell.Workload != nil {
		if code := workloadCheck(req, cell.Workload); code != "" {
			return stop(stageOf(code), code)
		}
	}
	res.Stages = append(res.Stages, Stage{Name: StageMandatory, Passed: true})

	// 2 risk ceiling
	score, haveRisk := riskScore(in.Attributes[AttrRisk])
	if !skipRisk {
		switch {
		case haveRisk && cell.Risk != nil && cell.Risk.Deny != nil && score >= *cell.Risk.Deny:
			return stop(StageRisk, DenyRisk)
		case (!haveRisk || in.RiskIncomplete != "") && cell.RiskUnavailable == "deny":
			return stop(StageAttributes, unknown(riskMissing(in)))
		}
	}
	res.Stages = append(res.Stages, Stage{Name: StageRisk, Passed: true})

	// 3 permission
	input := map[string]any{}
	for k, v := range req {
		input[k] = v
	}
	input["attributes"] = in.Attributes
	input["entity_attributes"] = entityAttributes(in)
	input["ztop"] = map[string]any{"model": r.ModelName, "site": r.Site, "level": r.Level, "subject_classes": r.Classes}
	if len(excs) > 0 {
		steps := []any{}
		for _, s := range []string{StepRiskThreshold, StepDevicePosture} {
			if skip[s] && (s != StepDevicePosture || !top) {
				steps = append(steps, s)
			}
		}
		input["trust_exception"] = map[string]any{"skip_steps": steps}
	}
	set := b.sets[r.PolicySet]
	if code, why := requiredMissing(set.policies, in); code != "" {
		// a required attribute of the set's policies is unknown: evaluation error (design 01 7)
		out := denyMissing(res, code, why)
		out.Stages = append(out.Stages, Stage{Name: StageAttributes, Reasons: out.ReasonCodes})
		return out
	}
	rule, matched, err := rulesOf(ctx, set.policies, r.Combining, input)
	res.Matched = matched
	if err != nil {
		out := stop(StagePermission, EvalPolicyError)
		out.EvalError = err.Error()
		return out
	}
	if !rule.applicable {
		return stop(StagePermission, DenyNoPolicy)
	}
	if !rule.allow {
		res.ReasonCodes = rule.reasons
		if len(res.ReasonCodes) == 0 {
			res.ReasonCodes = []string{DenyNoPolicy}
		}
		res.Obligations = rule.obligations
		res.Stages = append(res.Stages, Stage{Name: StagePermission, Reasons: res.ReasonCodes})
		return res
	}
	res.Stages = append(res.Stages, Stage{Name: StagePermission, Passed: true})

	// 4 step-up: the request is not allowed until the subject authenticated again.
	acr := str(path(req, "subject", "properties", "acr"))
	authTime, haveAuth := num(path(req, "subject", "properties", "auth_time"))
	age := now.Unix() - int64(authTime)
	need, maxAge := "", 0
	if cell.MinLoa != "" && acrRank[acr] < acrRank[cell.MinLoa] {
		need = cell.MinLoa
	}
	if isTrue(cell.PhishingResistant) && len(intersect(strList(path(req, "subject", "properties", "amr")), phishingResistantAmr)) == 0 {
		need = or(maxLoa(need, cell.MinLoa), "loa3")
	}
	if cell.Reauth != nil {
		if p := cell.Reauth.Period; p != nil && (!haveAuth || age > int64(*p)) {
			need, maxAge = or(need, or(cell.MinLoa, or(acr, "loa1"))), *p
		}
		if slices.Contains(cell.Reauth.OnActions, str(path(req, "action", "name"))) && (!haveAuth || age > 300) {
			need, maxAge = or(need, or(cell.MinLoa, or(acr, "loa1"))), 300
		}
	}
	if !skipRisk && haveRisk && cell.Risk != nil && cell.Risk.StepUp != nil && score >= *cell.Risk.StepUp {
		if want := levelAbove(or(cell.MinLoa, "loa1")); want != "" && acrRank[acr] < acrRank[want] {
			need = maxLoa(need, want)
		}
	}
	// Response state (PB-2, PB-4): a forced step-up level, and sessions signed in before a
	// revocation must sign in again.
	if m, ok := in.Attributes[AttrRespStepUp].(map[string]any); ok {
		if want := str(m["acr_values"]); acrRank[want] > acrRank[acr] {
			need = maxLoa(or(need, want), want)
		}
	}
	forceAge := false
	// Both are whole seconds: a sign-in in the second of the revocation cannot be told to be after
	// it, so it signs in again too (final test 2026-11-02: PAM sign-in and PB-4 in one second kept
	// the open session)
	if after, ok := num(in.Attributes[AttrRespReauthAfter]); ok && (!haveAuth || authTime <= after) {
		need, maxAge, forceAge = or(need, or(cell.MinLoa, or(acr, "loa1"))), max(int(now.Unix()-int64(after)), 0), true
	}
	if need != "" {
		out := stepUp(res, need)
		if maxAge > 0 || forceAge {
			out.Obligations[0]["params"].(map[string]any)["max_age"] = maxAge
		}
		out.Stages = append(out.Stages, Stage{Name: StageStepUp, Reasons: out.ReasonCodes})
		return out
	}
	res.Stages = append(res.Stages, Stage{Name: StageStepUp, Passed: true})

	// 5 result
	obl := mergeObligations(cell.Obligations, rule.obligations)
	if restrictedBy != "" {
		// restricted access needs a PEP that can carry it out; otherwise the condition denies
		ro := cell.Restricted.Obligations
		if in.Capabilities == nil {
			return withWhy(stop(StageResult, restrictedBy), restrictedWhy)
		}
		for _, t := range obligationTypes(ro) {
			if !slices.Contains(in.Capabilities, t) {
				return withWhy(stop(StageResult, restrictedBy), restrictedWhy)
			}
		}
		obl = mergeObligations(obl, ro)
	}
	if in.Capabilities != nil {
		for _, t := range obligationTypes(obl) {
			if !slices.Contains(in.Capabilities, t) {
				return stop(StageResult, DenyObligationUnsupported)
			}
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
	if restrictedBy != "" {
		res.ReasonCodes = union(res.ReasonCodes, []string{AllowRestricted})
		if restrictedWhy != "" {
			res.ReasonCodes = union(res.ReasonCodes, []string{restrictedWhy})
		}
	}
	res.Obligations = obl
	ttl := rule.ttl
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	resp := 0
	if v, ok := num(in.Attributes[AttrRespTTL]); ok && v >= 1 {
		resp = int(v) // PB-3 shorter decisions
	}
	for _, m := range []*int{cell.DecisionTTLMax, ptr(r.Model.DecisionTTLMax), ptr(resp)} {
		if m != nil && *m > 0 && ttl > *m {
			ttl = *m
		}
	}
	ends := []time.Time{in.AttributesUntil, timeAt(path(req, "context", "session_expires_at")), timeAt(path(req, "context", "reauth_expires_at"))}
	if haveAuth && cell.Reauth != nil && cell.Reauth.Period != nil {
		ends = append(ends, time.Unix(int64(authTime)+int64(*cell.Reauth.Period), 0))
	}
	if haveAuth && cell.Session != nil && cell.Session.Max != nil {
		ends = append(ends, time.Unix(int64(authTime)+int64(*cell.Session.Max), 0))
	}
	if len(excs) > 0 {
		ends = append(ends, excUntil)
	}
	for _, e := range ends {
		if !e.IsZero() {
			ttl = capTTL(ttl, e, now)
		}
	}
	res.TTL = ttl
	res.Stages = append(res.Stages, Stage{Name: StageResult, Passed: true})
	return res
}

// lowest reports whether the resource is at the model's lowest level (the attribute contract
// filter applies above it, as for C and S).
func (m *models) lowest(r Resolved) bool {
	return r.Level == r.Model.Levels[len(r.Model.Levels)-1].Name
}

// clearanceRank places a clearance on the model's level axis: a level name, or an N2SF grade a
// level lists; -1 (below everything) when neither.
func clearanceRank(m *Model, cl string) int {
	if r := m.levelRank(cl); r >= 0 {
		return r
	}
	for _, l := range m.Levels {
		if slices.Contains(l.N2SFGrades, cl) {
			return m.levelRank(l.Name)
		}
	}
	return -1
}

// withWhy adds the detail of a deny (DEVICE_NOT_MANAGED, DEVICE_ID_WEAK) after its code.
func withWhy(out Result, why string) Result {
	if why != "" {
		out.ReasonCodes = append(out.ReasonCodes, why)
		out.Stages[len(out.Stages)-1].Reasons = append(out.Stages[len(out.Stages)-1].Reasons, why)
	}
	return out
}

// deviceCheck returns "" when the subject's device meets the requirement, DENY_DEVICE when it
// does not or no device was presented, and EVAL_* when the posture is unknown. The second value
// says more about a DENY_DEVICE of a device known by its MAC (D175): DEVICE_NOT_MANAGED, or
// DEVICE_ID_WEAK on a C resource (a MAC can be forged: low assurance meets the device condition
// up to S only).
func deviceCheck(req map[string]any, in Input, d *Device) (string, string) {
	dev := str(path(req, "subject", "properties", "device_id"))
	if str(path(req, "subject", "type")) == "device" {
		dev = str(path(req, "subject", "id"))
	}
	switch {
	case dev == "":
		return DenyDevice, ""
	case in.DeviceAssurance == DeviceUnmanaged:
		return DenyDevice, DeviceNotManaged
	case in.DeviceAssurance == DeviceAssuranceLow && str(path(req, "resource", "properties", "n2sf_grade")) == "C":
		return DenyDevice, DeviceIDWeak
	}
	code := devicePosture(in, d)
	return code, ""
}

// devicePosture checks the device's posture against the requirement.
func devicePosture(in Input, d *Device) string {
	p, ok := in.Attributes[AttrPosture].(map[string]any)
	if !ok {
		return unknown(in.Missing[AttrPosture])
	}
	managed, _ := p["managed"].(bool)
	switch d.Trust {
	case "managed":
		if !managed {
			return DenyDevice
		}
	case "compliant":
		if !managed || str(p["compliance"]) != "compliant" {
			return DenyDevice
		}
	}
	if d.MaxPatchAgeDays != nil {
		days, ok := num(p["patch_level_days"])
		if !ok {
			return EvalAttributeMissing
		}
		if int(days) > *d.MaxPatchAgeDays {
			return DenyDevice
		}
	}
	if isTrue(d.Antivirus) && p["av_running"] != true {
		return DenyDevice
	}
	if isTrue(d.DiskEncryption) && p["disk_encrypted"] != true {
		return DenyDevice
	}
	return ""
}

// workloadCheck: every required identity proof (subject.properties.identity_proofs) and the
// credential lifetime (subject.properties.token_ttl, seconds) (KR-28, draft names).
func workloadCheck(req map[string]any, w *Workload) string {
	proofs := strList(path(req, "subject", "properties", "identity_proofs"))
	if len(proofs) == 0 {
		return EvalAttributeMissing
	}
	if !subset(w.Identity, proofs) {
		return DenyCell
	}
	if w.TokenTTLMax != nil {
		ttl, ok := num(path(req, "subject", "properties", "token_ttl"))
		if !ok {
			return EvalAttributeMissing
		}
		if int(ttl) > *w.TokenTTLMax {
			return DenyCell
		}
	}
	if len(w.Paths) > 0 && !slices.Contains(w.Paths, str(path(req, "context", "network_zone"))) {
		return DenyNetwork
	}
	return ""
}

func stageOf(code string) string {
	if code == EvalAttributeMissing || code == EvalAttributeExpired {
		return StageAttributes
	}
	return StageMandatory
}

func maxLoa(a, b string) string {
	if acrRank[b] > acrRank[a] {
		return b
	}
	return a
}

func ptr(n int) *int {
	if n == 0 {
		return nil
	}
	return &n
}

func timeAt(v any) time.Time {
	s, _ := v.(string)
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}
