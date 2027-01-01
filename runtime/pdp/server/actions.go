// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: PDP decision on action requests for the PA (POST /context/v1/action-decisions, RFC 0001 3.8, D131).

package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/k-ztop/platform/runtime/internal/problem"
	modelv1 "github.com/k-ztop/spec/gen/go/model/v1"
)

// ActionPolicy is the 0.9 response policy of the PDP for action requests: which actions are
// approved on their own and how long a control may last. The checks follow RFC 0001 3.8:
// target type of the action, effect kind and its times, evidence, then the approval rules.
type ActionPolicy struct {
	// MaxLease is the longest lease approved without an operator (default 24 h); longer ones
	// wait for approval.
	MaxLease time.Duration
	// ApprovalActions always wait for an operator (default quarantine_device: device
	// isolation is never approved automatically, design 02 5.1).
	ApprovalActions []string
	// ApproverRole is the role named in required_approval.
	ApproverRole string
}

func (p ActionPolicy) withDefaults() ActionPolicy {
	if p.MaxLease <= 0 {
		p.MaxLease = 24 * time.Hour
	}
	if p.ApprovalActions == nil {
		p.ApprovalActions = []string{"quarantine_device"}
	}
	if p.ApproverRole == "" {
		p.ApproverRole = "tenant-security-operator"
	}
	return p
}

// targetTypes are the target types each action accepts.
var targetTypes = map[string][]string{
	"reevaluate":        {"user", "device", "session"},
	"revoke_session":    {"session"},
	"block_subject":     {"user", "workload", "service"},
	"restrict":          {"user", "device", "session"},
	"quarantine_device": {"device"},
	"release_control":   {"user", "device", "session", "workload", "service"},
}

// effectKinds is the effect each action must carry.
var effectKinds = map[string]string{
	"reevaluate": "once", "revoke_session": "once",
	"block_subject": "lease", "restrict": "lease", "quarantine_device": "lease",
	"release_control": "release",
}

// actionDecisions answers POST /context/v1/action-decisions. Only K-ZTOP components (not PEPs)
// may ask: the PA of the management server. A PEP's F1 rights give no right here.
func (s *Server) actionDecisions(w http.ResponseWriter, r *http.Request) {
	if cert := s.cfg.Forwarded.Cert(r); cert != nil {
		for _, u := range cert.URIs {
			if strings.HasPrefix(u.String(), "urn:ztop:pep:") {
				problem.Write(w, r, http.StatusForbidden, "forbidden", "a PEP cannot ask for action decisions")
				return
			}
		}
		if len(s.cfg.ActionCallers) > 0 && !slices.Contains(s.cfg.ActionCallers, certIdentity(cert)) {
			problem.Write(w, r, http.StatusForbidden, "forbidden", "this component may not ask for action decisions")
			return
		}
	} else if !s.cfg.Insecure {
		problem.Write(w, r, http.StatusUnauthorized, "unauthenticated", "client certificate required")
		return
	}
	b, _ := io.ReadAll(io.LimitReader(r.Body, 256*1024))
	var req modelv1.ActionRequest
	if err := json.Unmarshal(b, &req); err != nil {
		problem.Write(w, r, http.StatusBadRequest, "invalid_request", "body is not an ActionRequest: "+err.Error())
		return
	}
	if missing := incompleteAction(req); missing != "" {
		problem.Write(w, r, http.StatusBadRequest, "invalid_request", "ActionRequest without "+missing)
		return
	}
	if req.TenantID != s.cfg.Tenant {
		problem.Write(w, r, http.StatusForbidden, "tenant_mismatch", "tenant_id is not this tenant")
		return
	}
	rev := s.cfg.Tenant + ":" + NoBundleRevision
	if b := s.Bundle(); b != nil {
		rev = b.Revision
	}
	d := DecideAction(req, s.cfg.ActionPolicy, rev, time.Now().UTC())
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(d)
	if d.Result == modelv1.ActionDecisionResultApprove && req.Action == "revoke_session" && req.Target.Type == "session" {
		// The session's decision tokens end here too (also for requests from SSF or back-channel
		// logout): a tenant without an enrolled PEP has no F5 target, and the PEP revocation feed
		// (token_revocations) is the only way a PEP learns of it.
		go s.revokeSession(req.Target.ID, "revoke_session "+req.RequestID)
		if s.cfg.SessionRevoked != nil && !fromSignal(req) {
			go s.cfg.SessionRevoked(req.RequestID, req.Target.ID)
		}
	}
	s.cfg.Log.Info("action decision", "request", req.RequestID, "source", req.SourceID, "action", req.Action, "result", d.Result, "reasons", d.ReasonCodes)
}

// DecideAction applies the action policy to one request. reject carries the first reason;
// a request that would need an operator is pending_approval with required_approval.
func DecideAction(req modelv1.ActionRequest, p ActionPolicy, revision string, now time.Time) modelv1.ActionDecision {
	p = p.withDefaults()
	d := modelv1.ActionDecision{SchemaVersion: "1.0", DecisionID: newUUIDv7(), ActionRequestID: req.RequestID,
		PolicyRevision: revision, DecidedAt: now}
	reject := func(code, why string) modelv1.ActionDecision {
		d.Result = modelv1.ActionDecisionResultReject
		d.ReasonCodes = []string{code}
		_ = why
		return d
	}
	action := string(req.Action)
	switch {
	case strings.HasSuffix(revision, NoBundleRevision):
		return reject("DENY_NO_POLICY", "no policy bundle loaded")
	case !slices.Contains(targetTypes[action], req.Target.Type):
		return reject("DENY_NO_POLICY", fmt.Sprintf("%s does not act on %s", action, req.Target.Type))
	case string(req.Effect.Kind) != effectKinds[action]:
		return reject("DENY_NO_POLICY", fmt.Sprintf("%s needs effect %s", action, effectKinds[action]))
	case len(req.EvidenceRefs) == 0:
		return reject("EVAL_ATTRIBUTE_MISSING", "no evidence")
	case !req.RequestExpiresAt.After(now):
		return reject("DENY_EXPIRED", "the request is past request_expires_at")
	case !req.RequestedAt.Before(req.RequestExpiresAt):
		return reject("DENY_EXPIRED", "requested_at must be before request_expires_at")
	}
	switch req.Effect.Kind {
	case modelv1.ActionEffectKindLease:
		if req.Effect.ExpiresAt == nil || req.RequestExpiresAt.After(*req.Effect.ExpiresAt) || !req.Effect.ExpiresAt.After(now) {
			return reject("DENY_EXPIRED", "a lease needs request_expires_at <= effect.expires_at, in the future")
		}
	case modelv1.ActionEffectKindRelease:
		if req.Effect.ControlID == nil || *req.Effect.ControlID == "" {
			return reject("DENY_NO_POLICY", "release needs effect.control_id")
		}
	}
	ty := req.Action
	d.ApprovedAction = &ty
	tgt := modelv1.ContextEntityRef{Type: req.Target.Type, ID: req.Target.ID}
	d.NormalizedTarget = &tgt
	eff := req.Effect
	d.Effect = &eff
	needsOperator := slices.Contains(p.ApprovalActions, action)
	if req.Effect.Kind == modelv1.ActionEffectKindLease && req.Effect.ExpiresAt.Sub(now) > p.MaxLease {
		needsOperator = true
	}
	if needsOperator {
		d.Result = modelv1.ActionDecisionResultPendingApproval
		d.ReasonCodes = []string{"APPROVAL_REQUIRED"}
		until := req.RequestExpiresAt
		d.RequiredApproval = &modelv1.RequiredApproval{Role: p.ApproverRole, Approvals: 1, ExpiresAt: &until}
		return d
	}
	d.Result = modelv1.ActionDecisionResultApprove
	d.ReasonCodes = []string{"ALLOW_POLICY"}
	return d
}

// fromSignal: the request answers a received security signal (the PIP reactor's evidence
// set_event:<event>, e.g. an SSF session-revoked or an OIDC back-channel logout): it is not told
// on as a session end, so an issuer never gets its own logout back.
func fromSignal(req modelv1.ActionRequest) bool {
	for _, e := range req.EvidenceRefs {
		if strings.HasPrefix(e, "set_event:") {
			return true
		}
	}
	return false
}

// incompleteAction names the first required member an ActionRequest lacks ("" = complete).
func incompleteAction(r modelv1.ActionRequest) string {
	switch {
	case r.SchemaVersion != "1.0":
		return "schema_version 1.0"
	case r.RequestID == "":
		return "request_id"
	case r.TenantID == "":
		return "tenant_id"
	case r.SourceID == "":
		return "source_id"
	case r.Target.Type == "" || r.Target.ID == "":
		return "target"
	case effectKinds[string(r.Action)] == "":
		return "a known action"
	case r.ReasonCode == "":
		return "reason_code"
	case r.RequestedAt.IsZero() || r.RequestExpiresAt.IsZero():
		return "requested_at and request_expires_at"
	case r.Effect.Kind == "":
		return "effect"
	}
	return ""
}
