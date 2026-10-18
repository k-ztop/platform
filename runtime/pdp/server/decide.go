package server

import (
	"context"
	"slices"
	"time"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
)

// NoBundleRevision is reported before any bundle is loaded; every request is then denied with
// DENY_NO_POLICY (the PEP sees a normal deny, not an error that could trigger failsafe allow).
const NoBundleRevision = "none@0"

// decide runs one request and returns the F1 response body.
func (s *Server) decide(ctx context.Context, req map[string]any, c caller, requestID string, start time.Time) (map[string]any, error) {
	id := newUUIDv7()
	b := s.bundle.Load()
	rev := s.cfg.Tenant + ":" + NoBundleRevision
	pep := c.pepID
	if c.x5t == "" && s.cfg.Insecure {
		if p := str(path(req, "context", "pep_id")); p != "" {
			pep = p
		}
	}
	var res policy.Result
	if b == nil {
		res = policy.Result{ReasonCodes: []string{policy.DenyNoPolicy}, Grade: "O"}
	} else {
		rev = b.Revision
		attrs, until, missing := s.attributes(ctx, req, s.cfg.Peps.Contract(pep))
		var err error
		res, err = b.Decide(ctx, policy.Input{Request: req, Attributes: attrs, Contract: s.cfg.Peps.Contract(pep),
			AttributesUntil: until, Missing: missing})
		if err != nil {
			return nil, err
		}
		if res.EvalError != "" {
			s.cfg.Log.Warn("policy not evaluated, denied", "code", policy.EvalPolicyError, "err", res.EvalError, "revision", b.Revision)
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
		if err != nil {
			s.cfg.Log.Warn("decision token not issued", "err", err)
		} else if s.rev != nil {
			s.rev.issued(IssuedToken{JTI: jti, Subject: str(path(req, "subject", "id")),
				Session: str(path(req, "context", "session_id")), Exp: time.Now().Add(time.Duration(res.TTL) * time.Second)})
		}
	}
	if s.cfg.Events != nil {
		s.cfg.Events.Decision(req, res, decisionMeta{
			id: id, rev: rev, pep: pep, requestID: requestID, jti: jti,
			latency: time.Since(start),
		})
	}
	return res.Decision(id, rev, token), nil
}

// attributes reads the subject's F2 values the fixed stages and the policies use, the earliest
// end of validity among them (zero: none given) and the reasons of the missing ones.
func (s *Server) attributes(ctx context.Context, req map[string]any, contract []string) (map[string]any, time.Time, map[string]string) {
	var until time.Time
	missing := map[string]string{}
	if s.cfg.PIP == nil {
		return map[string]any{}, until, missing
	}
	read := func(et, id string, names []string) (map[string]any, error) {
		ds, ok := s.cfg.PIP.(DetailedSource)
		if !ok {
			return s.cfg.PIP.Attributes(ctx, et, id, names)
		}
		r, err := ds.Lookup(ctx, et, id, names)
		for _, t := range r.Until {
			if until.IsZero() || t.Before(until) {
				until = t
			}
		}
		for n, why := range r.Missing {
			missing[n] = why
		}
		return r.Values, err
	}
	st, sid := str(path(req, "subject", "type")), str(path(req, "subject", "id"))
	ctx, cancel := context.WithTimeout(ctx, s.cfg.PIPTimeout)
	defer cancel()
	vals, err := read(st, sid, []string{policy.AttrRisk, policy.AttrClearance})
	if err != nil {
		s.cfg.Log.Warn("F2 attributes unavailable", "err", err)
		vals = map[string]any{}
	}
	if vals == nil {
		vals = map[string]any{}
	}
	// Device posture of the device the subject uses (or of a device subject).
	// For C and S resources the device ID counts only inside the PEP's attribute contract, so an
	// untrusted PEP cannot borrow another device's posture.
	dev := str(path(req, "subject", "properties", "device_id"))
	if g := str(path(req, "resource", "properties", "n2sf_grade")); (g == "C" || g == "S") && !slices.Contains(contract, "subject.properties.device_id") {
		dev = ""
	}
	if st == "device" {
		dev = sid
	}
	if dev != "" {
		dv, err := read("device", dev, []string{policy.AttrPosture})
		if err == nil {
			for k, v := range dv {
				vals[k] = v
			}
		}
	}
	return vals, until, missing
}
