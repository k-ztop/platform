// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Evaluates one access request against the loaded bundle and builds the response.

package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/k-ztop/platform/runtime/internal/macaddr"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
)

// NoBundleRevision is reported before any bundle is loaded; every request is then denied with
// DENY_NO_POLICY (the PEP sees a normal deny, not an error that could trigger failsafe allow).
const NoBundleRevision = "none@0"

// decide runs one request and returns the F1 response body.
func (s *Server) decide(ctx context.Context, req map[string]any, c caller, requestID string, start time.Time) (map[string]any, error) {
	id := newUUIDv7()
	b := s.Bundle()
	rev := s.cfg.Tenant + ":" + NoBundleRevision
	pep := c.pepID
	record := pep // the decision record's pepid: a component's public name, never its certificate name
	if c.component {
		record = recordName(pep, s.cfg.Tenant)
	}
	if c.x5t == "" && s.cfg.Insecure {
		if p := str(path(req, "context", "pep_id")); p != "" {
			pep, record = p, p
		}
	}
	var res policy.Result
	var a attrSet
	if b == nil {
		res = policy.Result{ReasonCodes: []string{policy.DenyNoPolicy}, Grade: "O"}
	} else {
		rev = b.Revision
		var verified map[string]any
		var verifiedIdP string
		var tokErr error
		req, verified, verifiedIdP, tokErr = s.subjectToken(ctx, req)
		if tokErr != nil {
			s.cfg.Log.Info("subject token refused", "err", tokErr)
			res = policy.Result{ReasonCodes: []string{policy.DenyTokenInvalid}, Grade: "O"}
		} else {
			// A permit made on context that changed while deciding is thrown away and the request
			// decided once more on the new context; changed again = deny.
			for attempt := 0; ; attempt++ {
				a = s.attributes(ctx, req, s.cfg.Peps.Contract(pep), b.RequiredContextItems())
				var err error
				res, err = b.Decide(ctx, policy.Input{Request: req, Attributes: a.values, Entities: a.entities, Contract: s.cfg.Peps.Contract(pep),
					AttributesUntil: a.until, Missing: a.missing, EntityMissing: a.entityMissing, RiskIncomplete: a.riskIncomplete, Verified: verified, VerifiedIdP: verifiedIdP,
					Capabilities: s.cfg.Peps.Capabilities(pep), DeviceAssurance: a.deviceAssurance})
				if err != nil {
					return nil, err
				}
				if !res.Allow || !s.revisionsChanged(ctx, a) {
					break
				}
				if attempt == 1 {
					res = policy.Result{ReasonCodes: []string{"POLICY_CONTEXT_INCOMPLETE"}, Grade: res.Grade}
					break
				}
			}
			// Cut off from the centre: C and S are not decided here, whatever the local bundle says.
			// The grade is the one the bundle settled on (the site's resource catalog wins over the
			// request), so a PEP cannot get a local decision by leaving the grade out.
			if (res.Grade == "C" || res.Grade == "S") && s.cfg.CentralLink.Disconnected() {
				res = policy.Result{ReasonCodes: []string{DenyGradeDisconnected}, Grade: res.Grade}
			}
			if res.EvalError != "" {
				s.cfg.Log.Warn("policy not evaluated, denied", "code", policy.EvalPolicyError, "err", res.EvalError, "revision", b.Revision)
			}
			if len(verified) > 0 {
				req = mergeSubject(req, verified) // the decision token carries the verified issuer and amr
			}
		}
	}
	token, jti := "", ""
	if res.Allow && s.cfg.Signer != nil && c.x5t != "" {
		var gen int64
		if s.rev != nil {
			gen = s.rev.gen.Load()
		}
		var err error
		token, jti, err = s.cfg.Signer.Issue(s.issuer(), req, res, id, rev, c.x5t, res.Acr, gen)
		switch {
		case errors.Is(err, ErrNoIssuer):
			// once per PEP: it does not send the issuer, so its permits carry no token (a warning on
			// every permit buried the other warnings under load, PCH measurement 2026-10-30)
			if _, seen := s.noIssuer.LoadOrStore(pep, true); !seen {
				s.cfg.Log.Info("permits without a decision token: the PEP sends no subject.properties.issuer", "pep", pep)
			}
		case err != nil:
			s.cfg.Log.Warn("decision token not issued", "err", err)
		case s.rev != nil:
			s.rev.issued(IssuedToken{JTI: jti, Subject: str(path(req, "subject", "id")),
				Session: str(path(req, "context", "session_id")), Exp: time.Now().Add(time.Duration(res.TTL) * time.Second)})
		}
	}
	if s.mDec != nil {
		outcome, reason := "deny", ""
		if res.Allow {
			outcome = "allow"
		}
		if len(res.ReasonCodes) > 0 {
			reason = res.ReasonCodes[0]
		}
		s.mDec.Inc("outcome", outcome, "reason", reason)
		s.mLat.Observe(time.Since(start))
	}
	if s.cfg.Events != nil {
		s.cfg.Events.Decision(req, res, decisionMeta{
			id: id, rev: rev, pep: record, requestID: requestID, jti: jti,
			latency: time.Since(start),
		})
	}
	out := res.Decision(id, rev, token)
	if a.snapshot != "" {
		c, _ := out["context"].(map[string]any)
		c["context_snapshot_id"] = a.snapshot
		c["context_revisions"] = a.revisions
	}
	return out, nil
}

// attrSet is what a decision reads from the PCH: values by name (subject and its device
// combined by the fixed rules of policy.DeviceCombined), each entity's own values, the earliest end of
// validity, the reasons of the missing ones, and why the subject's own risk score is
// unavailable (kept even when the device has a score).
type attrSet struct {
	values map[string]any
	// entities are the values as read per entity ("subject", "device"): a name of one entity
	// never stands for the other's.
	entities map[string]map[string]any
	// entityMissing are the reasons per entity of the names asked for it and not given.
	entityMissing  map[string]map[string]string
	until          time.Time
	missing        map[string]string
	riskIncomplete string
	// deviceAssurance is how the device was identified (policy.Input.DeviceAssurance, D175).
	deviceAssurance string
	// snapshot and revisions of the entities read (policy context query only).
	snapshot  string
	revisions []entityRevision
}

// entityRevision is one decision context_revisions item.
type entityRevision struct {
	EntityType string `json:"entity_type"`
	EntityID   string `json:"entity_id"`
	Revision   int64  `json:"revision"`
	kind       string // the alias kind it was asked by (mac, D175): the check asks the same way
}

// attributes reads the subject's F2 values the fixed stages and the policies use, the earliest
// end of validity among them (zero: none given) and the reasons of the missing ones. A missing
// reason of the device never hides a value of the subject, and the device's risk score never
// stands in for a missing risk score of the subject.
//
// required is the bundle's required_context: each entity is asked only for what the fixed
// stages and the policies read of it. The subject: input.attributes and
// input.entity_attributes.subject names. The device: input.entity_attributes.device names and the
// input.attributes names its value is combined into (posture, risk, response state).
func (s *Server) attributes(ctx context.Context, req map[string]any, contract []string, required []policy.ContextRequirement) attrSet {
	var until time.Time
	missing := map[string]string{}
	if s.cfg.PIP == nil {
		return attrSet{values: map[string]any{}, missing: missing, riskIncomplete: "NO_SOURCE"}
	}
	snapshot := ""
	var revisions []entityRevision
	// absorb takes one entity's answer: its revision, the earliest end of validity, and the
	// reasons of the missing ones into target.
	absorb := func(l EntityLookup, r F2Result, err error, target map[string]string) map[string]any {
		if err == nil && r.Revision >= 0 {
			if snapshot == "" {
				snapshot = r.SnapshotID
			}
			revisions = append(revisions, entityRevision{EntityType: l.Type, EntityID: l.ID, Revision: r.Revision, kind: l.Kind})
		}
		for _, t := range r.Until {
			if until.IsZero() || t.Before(until) {
				until = t
			}
		}
		for n, why := range r.Missing {
			target[n] = why
		}
		return r.Values
	}
	read := func(l EntityLookup, target map[string]string) (map[string]any, error) {
		ds, ok := s.cfg.PIP.(DetailedSource)
		if !ok {
			return s.cfg.PIP.Attributes(ctx, l.Type, l.ID, l.Names)
		}
		var r F2Result
		var err error
		if ms, ok := s.cfg.PIP.(ManySource); ok && len(l.MaxAge) > 0 {
			var rs []F2Result
			if rs, err = ms.LookupMany(ctx, []EntityLookup{l}); err == nil {
				r = rs[0]
			}
		} else {
			r, err = ds.Lookup(ctx, l.Type, l.ID, l.Names)
		}
		return absorb(l, r, err, target), err
	}
	st, sid := str(path(req, "subject", "type")), str(path(req, "subject", "id"))
	ctx, cancel := context.WithTimeout(ctx, s.cfg.PIPTimeout)
	defer cancel()
	subj := EntityLookup{Type: st, ID: sid, Names: append([]string{policy.AttrRisk, policy.AttrClearance, policy.AttrActiveSessions}, policy.ResponseAttributes...)}
	// Device posture of the device the subject uses (or of a device subject).
	// For C and S resources the device ID counts only inside the PEP's attribute contract, so an
	// untrusted PEP cannot borrow another device's posture.
	dev := str(path(req, "subject", "properties", "device_id"))
	if g := str(path(req, "resource", "properties", "n2sf_grade")); (g == "C" || g == "S") && !slices.Contains(contract, "subject.properties.device_id") {
		dev = ""
	}
	devKind := ""
	if dev != "" && str(path(req, "subject", "properties", "device_id_kind")) == "mac" {
		// A MAC the PEP saw (RADIUS Calling-Station-Id, D175): found among the managed devices
		// (device.posture mac_addresses) = that device with low assurance, else no device.
		devKind = "mac"
		if dev = macaddr.Normalize(dev); dev == "" {
			devKind = "unmanaged"
		}
	}
	if st == "device" {
		dev, devKind = sid, ""
	}
	devl := EntityLookup{Type: "device", ID: dev, Names: append([]string{policy.AttrPosture, policy.AttrRisk}, policy.ResponseAttributes...)}
	if devKind == "mac" {
		devl.Kind = "mac"
	}
	for _, r := range required { // the bundle's required_context (RFC 0001 3.14, design 01 7)
		if r.View == policy.ViewAttributes || r.View == policy.ViewSubject {
			subj.ask(r)
		}
		if r.View == policy.ViewDevice || r.View == policy.ViewAttributes && policy.DeviceCombined(r.Name) {
			devl.ask(r)
		}
	}
	devMissing := map[string]string{}
	var vals, dv map[string]any
	var err, devErr error
	if ms, ok := s.cfg.PIP.(ManySource); ok && dev != "" {
		// subject and device in one query
		rs, e := ms.LookupMany(ctx, []EntityLookup{subj, devl})
		if e != nil {
			err, devErr = e, e
		} else {
			vals = absorb(subj, rs[0], nil, missing)
			dv = absorb(devl, rs[1], nil, devMissing)
		}
	} else {
		vals, err = read(subj, missing)
		if dev != "" {
			dv, devErr = read(devl, devMissing)
		}
	}
	entityMissing := map[string]map[string]string{"subject": maps.Clone(missing)}
	if dev != "" {
		entityMissing["device"] = devMissing
		if devErr != nil {
			entityMissing["device"] = map[string]string{}
			for _, n := range devl.Names {
				entityMissing["device"][n] = "SOURCE_UNAVAILABLE"
			}
		}
	}
	if err != nil {
		for _, n := range subj.Names {
			if _, ok := entityMissing["subject"][n]; !ok {
				entityMissing["subject"][n] = "SOURCE_UNAVAILABLE"
			}
		}
	}
	if err != nil {
		s.pipWarn.note(s.cfg.Log, err)
		s.mPIPErr.Inc()
		vals = map[string]any{}
	}
	if vals == nil {
		vals = map[string]any{}
	}
	entities := map[string]map[string]any{"subject": maps.Clone(vals)}
	if dev != "" && devErr == nil && dv != nil {
		entities["device"] = maps.Clone(dv)
	}
	riskIncomplete := ""
	if _, ok := vals[policy.AttrRisk]; !ok {
		riskIncomplete = missing[policy.AttrRisk]
		if riskIncomplete == "" {
			riskIncomplete = "NO_SOURCE"
		}
	}
	if dev != "" {
		for n, why := range devMissing {
			if _, have := vals[n]; !have && missing[n] == "" && dv[n] == nil && policy.DeviceCombined(n) {
				missing[n] = why
			}
		}
		if devErr == nil {
			for k, v := range dv {
				if !policy.DeviceCombined(k) {
					continue // the device's own value: entity_attributes.device only (T21)
				}
				if old, ok := vals[k]; ok && k != policy.AttrPosture {
					vals[k] = stricterState(k, old, v)
					continue
				}
				vals[k] = v
			}
		}
	}
	for n := range vals {
		if n != policy.AttrRisk {
			delete(missing, n) // a value of the subject or its device is there
		}
	}
	assurance := ""
	switch {
	case devKind == "unmanaged":
		assurance = policy.DeviceUnmanaged
	case devKind == "mac" && devErr == nil && dv[policy.AttrPosture] != nil:
		assurance = policy.DeviceAssuranceLow
	case devKind == "mac" && devErr == nil && devMissing[policy.AttrPosture] != "SOURCE_UNAVAILABLE":
		assurance = policy.DeviceUnmanaged // the PCH answered: no managed device has this MAC (or two have)
	}
	return attrSet{values: vals, entities: entities, entityMissing: entityMissing, until: until, missing: missing, riskIncomplete: riskIncomplete,
		deviceAssurance: assurance, snapshot: snapshot, revisions: revisions}
}

// revisionsChanged reports whether any entity's context revision moved since a was read (a
// newer observation was committed while deciding, RFC 0001 3.14, PCH-T22).
func (s *Server) revisionsChanged(ctx context.Context, a attrSet) bool {
	ds, ok := s.cfg.PIP.(DetailedSource)
	if !ok || len(a.revisions) == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, s.cfg.PIPTimeout)
	defer cancel()
	if ms, ok := s.cfg.PIP.(ManySource); ok && len(a.revisions) > 1 {
		ls := make([]EntityLookup, 0, len(a.revisions))
		for _, r := range a.revisions {
			ls = append(ls, EntityLookup{Type: r.EntityType, ID: r.EntityID, Kind: r.kind, Names: []string{policy.AttrRisk}})
		}
		now, err := ms.LookupMany(ctx, ls) // one query for all
		if err != nil {
			return true
		}
		for i, r := range a.revisions {
			if now[i].Revision != r.Revision {
				return true
			}
		}
		return false
	}
	for _, r := range a.revisions {
		now, err := ds.Lookup(ctx, r.EntityType, r.EntityID, []string{policy.AttrRisk})
		if err != nil || now.Revision != r.Revision {
			return true
		}
	}
	return false
}

// subjectToken verifies subject.properties.id_token (RT-25, KR-25 draft). The token is always
// removed from the request (it never reaches policies, events or the decision token). A token
// that does not verify, or whose sub is not subject.id, is an error: the request is denied with
// DENY_TOKEN_INVALID. Without a verifier a token is also refused: a PEP that passes a
// token relies on the PDP to verify it, so its unverified subject must not be decided. It also
// returns the name of the issuer entry that verified the token (its LoaMapping).
func (s *Server) subjectToken(ctx context.Context, req map[string]any) (map[string]any, map[string]any, string, error) {
	sub, _ := req["subject"].(map[string]any)
	props, _ := sub["properties"].(map[string]any)
	tok, _ := props["id_token"].(string)
	if tok == "" {
		return req, nil, "", nil
	}
	np := map[string]any{}
	for k, v := range props {
		if k != "id_token" {
			np[k] = v
		}
	}
	ns := map[string]any{}
	for k, v := range sub {
		ns[k] = v
	}
	ns["properties"] = np
	out := map[string]any{}
	for k, v := range req {
		out[k] = v
	}
	out["subject"] = ns
	if s.cfg.IDTokens == nil {
		return out, nil, "", errors.New("subject token given but no token issuers are configured (-idp-file)")
	}
	r, err := s.cfg.IDTokens.Verify(ctx, tok)
	if err != nil {
		return out, nil, "", err
	}
	if id := str(ns["id"]); id != "" && id != r.Subject {
		return out, nil, "", fmt.Errorf("subject.id %q is not the token sub", id)
	}
	ns["id"] = r.Subject
	idp := r.Issuer
	if idp == s.cfg.RealmIdP {
		idp = "" // the realm's token: the built-in LoaMapping
	}
	return out, r.Properties, idp, nil
}

// mergeSubject sets subject properties on a copy of the request.
func mergeSubject(req map[string]any, props map[string]any) map[string]any {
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

// stricterState combines values of the subject and of its device: the higher risk score, the
// later reauth time, the shorter decision ttl, the higher step-up level.
func stricterState(name string, a, b any) any {
	switch name {
	case policy.AttrRespReauthAfter:
		x, _ := a.(float64)
		y, _ := b.(float64)
		return max(x, y)
	case policy.AttrRisk: // the subject's or its device's, whichever is riskier
		am, _ := a.(map[string]any)
		bm, _ := b.(map[string]any)
		x, _ := am["score"].(float64)
		y, _ := bm["score"].(float64)
		if y > x {
			return b
		}
		return a
	case policy.AttrRespTTL:
		x, _ := a.(float64)
		y, _ := b.(float64)
		return min(x, y)
	case policy.AttrRespStepUp:
		am, _ := a.(map[string]any)
		bm, _ := b.(map[string]any)
		if str(bm["acr_values"]) > str(am["acr_values"]) { // loa1 < loa2 < loa3
			return b
		}
	}
	return a
}
