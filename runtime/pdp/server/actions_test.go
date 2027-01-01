// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Tests of the PDP action decision (POST /context/v1/action-decisions, RFC 0001 3.8).

package server_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/pdp/server"
	modelv1 "github.com/k-ztop/spec/gen/go/model/v1"
)

func actionReq(action, ttype, kind string, now time.Time, mut func(*modelv1.ActionRequest)) modelv1.ActionRequest {
	r := modelv1.ActionRequest{SchemaVersion: "1.0", RequestID: "case-1", TenantID: "default", SourceID: "soar-example",
		Target: modelv1.ContextEntityRef{Type: ttype, ID: "x-1"}, Action: modelv1.EnforcementCommandType(action), ReasonCode: "DENY_RISK",
		EvidenceRefs: []string{"incident-41"}, RequestedAt: now.Add(-time.Second), RequestExpiresAt: now.Add(5 * time.Minute),
		Effect: modelv1.ActionEffect{Kind: modelv1.ActionEffectKind(kind)}}
	if kind == "lease" {
		end := now.Add(time.Hour)
		r.Effect.ExpiresAt = &end
	}
	if kind == "release" {
		id := "ctl-1"
		r.Effect.ControlID = &id
	}
	if mut != nil {
		mut(&r)
	}
	return r
}

func TestDecideAction(t *testing.T) {
	now := time.Date(2026, 10, 20, 5, 0, 0, 0, time.UTC)
	p := server.ActionPolicy{}
	rev := "default:ps-default@14"
	for _, c := range []struct {
		name   string
		req    modelv1.ActionRequest
		result modelv1.ActionDecisionResult
		code   string
	}{
		{"end one session", actionReq("revoke_session", "session", "once", now, nil), "approve", "ALLOW_POLICY"},
		{"block a user for an hour", actionReq("block_subject", "user", "lease", now, nil), "approve", "ALLOW_POLICY"},
		{"end a control", actionReq("release_control", "user", "release", now, nil), "approve", "ALLOW_POLICY"},
		{"revoke_session on a user is not this action", actionReq("revoke_session", "user", "once", now, nil), "reject", "DENY_NO_POLICY"},
		{"block without lease", actionReq("block_subject", "user", "once", now, nil), "reject", "DENY_NO_POLICY"},
		{"no evidence", actionReq("reevaluate", "user", "once", now, func(r *modelv1.ActionRequest) { r.EvidenceRefs = nil }), "reject", "EVAL_ATTRIBUTE_MISSING"},
		{"request deadline passed", actionReq("reevaluate", "user", "once", now, func(r *modelv1.ActionRequest) { r.RequestExpiresAt = now.Add(-time.Second) }), "reject", "DENY_EXPIRED"},
		{"lease ends before the request deadline", actionReq("block_subject", "user", "lease", now, func(r *modelv1.ActionRequest) {
			end := now.Add(time.Minute)
			r.Effect.ExpiresAt = &end
		}), "reject", "DENY_EXPIRED"},
		{"release without control_id", actionReq("release_control", "user", "release", now, func(r *modelv1.ActionRequest) { r.Effect.ControlID = nil }), "reject", "DENY_NO_POLICY"},
		{"device isolation waits for an operator", actionReq("quarantine_device", "device", "lease", now, nil), "pending_approval", "APPROVAL_REQUIRED"},
		{"a two-day block waits for an operator", actionReq("block_subject", "user", "lease", now, func(r *modelv1.ActionRequest) {
			end := now.Add(48 * time.Hour)
			r.Effect.ExpiresAt = &end
		}), "pending_approval", "APPROVAL_REQUIRED"},
	} {
		d := server.DecideAction(c.req, p, rev, now)
		if d.Result != c.result || d.ReasonCodes[0] != c.code || d.ActionRequestID != "case-1" || d.PolicyRevision != rev || d.DecisionID == "" {
			t.Errorf("%s: %s %v", c.name, d.Result, d.ReasonCodes)
			continue
		}
		switch d.Result {
		case "approve":
			if d.ApprovedAction == nil || *d.ApprovedAction != c.req.Action || d.NormalizedTarget == nil || d.Effect == nil {
				t.Errorf("%s: approve without approved_action/target/effect: %+v", c.name, d)
			}
		case "pending_approval":
			if d.RequiredApproval == nil || d.RequiredApproval.Approvals != 1 || !d.RequiredApproval.ExpiresAt.Equal(c.req.RequestExpiresAt) {
				t.Errorf("%s: required_approval %+v", c.name, d.RequiredApproval)
			}
		}
	}
	if d := server.DecideAction(actionReq("reevaluate", "user", "once", now, nil), p, "default:"+server.NoBundleRevision, now); d.Result != "reject" || d.ReasonCodes[0] != "DENY_NO_POLICY" {
		t.Fatalf("no bundle: %+v", d)
	}
}

func TestActionDecisionsEndpoint(t *testing.T) {
	srv := server.New(server.Config{Tenant: "default", PublicBase: "https://default.test", Insecure: true, Peps: server.NewPepRegistry()})
	srv.SetBundle(riskBundle(t))
	ts := httptest.NewServer(srv)
	defer ts.Close()
	post := func(body any, mod func(*http.Request)) (int, map[string]any) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/context/v1/action-decisions", strings.NewReader(string(b)))
		req.Header.Set("Content-Type", "application/json")
		if mod != nil {
			mod(req)
		}
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(res.Body).Decode(&m)
		return res.StatusCode, m
	}
	now := time.Now().UTC()
	code, d := post(actionReq("revoke_session", "session", "once", now, nil), nil)
	if code != 200 || d["result"] != "approve" || d["policy_revision"] != "default:tenant@1" {
		t.Fatalf("approve: %d %v", code, d)
	}
	code, _ = post(actionReq("revoke_session", "session", "once", now, func(r *modelv1.ActionRequest) { r.TenantID = "other" }), nil)
	if code != 403 {
		t.Fatalf("tenant: %d", code)
	}
	code, _ = post(map[string]any{"schema_version": "1.0", "action": "revoke_session"}, nil)
	if code != 400 {
		t.Fatalf("not an ActionRequest: %d", code)
	}
}

// A PEP certificate (urn:ztop:pep:...) never asks for action decisions.
func TestActionDecisionsRefusePEP(t *testing.T) {
	srv := server.New(server.Config{Tenant: "default", PublicBase: "https://default.test", Peps: server.NewPepRegistry()})
	srv.SetBundle(riskBundle(t))
	pep := &x509.Certificate{URIs: []*url.URL{{Scheme: "urn", Opaque: "ztop:pep:pep-a"}}}
	b, _ := json.Marshal(actionReq("revoke_session", "session", "once", time.Now().UTC(), nil))
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/context/v1/action-decisions", strings.NewReader(string(b)))
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{pep}, VerifiedChains: [][]*x509.Certificate{{pep}}}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("PEP: %d %s", w.Code, w.Body)
	}
	r = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/context/v1/action-decisions", strings.NewReader(string(b)))
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("no certificate: %d", w.Code)
	}
}

// An approved revoke_session on a session is told to the PIP (its SSF transmitter
// sends session-revoked); one answering a received signal, a rejected one or another action is not.
func TestActionDecisionsTellSessionRevoked(t *testing.T) {
	type call struct{ req, session string }
	got := make(chan call, 8)
	pip := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]string
		_ = json.NewDecoder(r.Body).Decode(&b)
		if r.URL.Path != server.SessionRevokedPath {
			t.Errorf("path %s", r.URL.Path)
		}
		got <- call{b["request_id"], b["session_id"]}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer pip.Close()
	srv := server.New(server.Config{Tenant: "default", PublicBase: "https://default.test", Insecure: true, Peps: server.NewPepRegistry(),
		SessionRevoked: server.SessionRevokedToPIP(pip.URL, pip.Client(), nil)})
	srv.SetBundle(riskBundle(t))
	ts := httptest.NewServer(srv)
	defer ts.Close()
	post := func(r modelv1.ActionRequest) {
		b, _ := json.Marshal(r)
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+"/context/v1/action-decisions", strings.NewReader(string(b)))
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
	}
	now := time.Now().UTC()
	post(actionReq("revoke_session", "session", "once", now, func(r *modelv1.ActionRequest) { r.RequestID, r.Target.ID = "req-1", "sid-9" }))
	select {
	case c := <-got:
		if c.req != "req-1" || c.session != "sid-9" {
			t.Errorf("told %+v", c)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("approved revoke_session not told to the PIP")
	}
	post(actionReq("revoke_session", "session", "once", now, func(r *modelv1.ActionRequest) {
		r.RequestID, r.EvidenceRefs = "sig-1", []string{"set_event:session-revoked"}
	}))
	post(actionReq("revoke_session", "session", "once", now, func(r *modelv1.ActionRequest) { r.RequestID, r.EvidenceRefs = "rej-1", nil }))
	post(actionReq("reevaluate", "session", "once", now, func(r *modelv1.ActionRequest) { r.RequestID = "re-1" }))
	select {
	case c := <-got:
		t.Errorf("told %+v (signal answer, rejected or not revoke_session)", c)
	case <-time.After(300 * time.Millisecond):
	}
}
