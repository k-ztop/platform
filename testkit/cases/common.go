// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Case catalog aggregation and shared decision helpers for the conformance testkit.

// Package cases holds the conformance cases. All() returns every case; the IDs are stable
// and listed in testkit/CASES.md (`ztop-testkit list -md`).
package cases

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"

	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
)

// All returns every case.
func All() []kit.Case {
	var out []kit.Case
	for _, group := range [][]kit.Case{schemaCases(), authzenCases(), tokenCases(), pipCases(), ssfCases(),
		eventCases(), pepCases(), disconnectCases(), f5Cases(), contractCases(), kisaCases(), mgmtCases(), providerCases(), cryptoCases(), tlsCases(), ldapCases(), nistCases(), perfCases()} {
		out = append(out, group...)
	}
	for _, group := range extraCases {
		out = append(out, group()...)
	}
	return out
}

// extraCases are case groups that files outside the core set register in init (edition-specific
// cases kept in their own files).
var extraCases []func() []kit.Case

// Decision is the F1 response.
type Decision struct {
	Decision bool `json:"decision"`
	Context  struct {
		DecisionID     string           `json:"decision_id"`
		ReasonCodes    []string         `json:"reason_codes"`
		Obligations    []map[string]any `json:"obligations"`
		PolicyRevision string           `json:"policy_revision"`
		TTL            *int             `json:"ttl"`
		DecisionToken  string           `json:"decision_token"`
		Result         string           `json:"result"` // four-state outcome
	} `json:"context"`
}

// ObligationTypes lists the obligation types of a decision.
func (d Decision) ObligationTypes() []string {
	var out []string
	for _, o := range d.Context.Obligations {
		if s, ok := o["type"].(string); ok {
			out = append(out, s)
		}
	}
	return out
}

var uuidV7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// IsUUIDv7 reports a lower-case UUIDv7.
func IsUUIDv7(s string) bool { return uuidV7.MatchString(s) }

func has(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func evaluate(t *kit.T, req map[string]any, hdr ...string) (*kit.Resp, Decision) {
	pep, _ := req["context"].(map[string]any)["pep_id"].(string)
	if !canAsk(t, pep) {
		t.Skipf("mTLS run without a client certificate for %s (Env.PEPClients)", pep)
	}
	r := t.Do(kit.TargetPDP, kit.Req{Method: http.MethodPost, Path: "/access/v1/evaluation", Body: req, Header: hdrs(hdr), PEP: pep})
	t.ExpectStatus(r, 200)
	var d Decision
	r.JSON(t, &d)
	t.ValidateJSON("data-model/decision.v1.schema.json", r.Body)
	return r, d
}

// minimalRequest is a well-formed request that needs no fixture.
func minimalRequest() map[string]any {
	return map[string]any{
		"subject":  map[string]any{"type": "user", "id": "u-testkit", "properties": map[string]any{"issuer": "https://auth.example.test/realms/ztop"}},
		"resource": map[string]any{"type": "web_page", "id": "/testkit/probe"},
		"action":   map[string]any{"name": "read"},
		"context":  map[string]any{"time": "2026-10-18T09:00:00Z", "pep_id": "pep-testkit", "session_id": "s-probe"},
	}
}

// canAsk reports whether a request can be sent as pep: in an mTLS run only the PEP of the main
// client certificate (TrustedPEP) and PEPs with their own client are possible.
func canAsk(t *kit.T, pep string) bool {
	e := t.Env()
	return pep == "" || e.CertThumb == "" || pep == fixtures.TrustedPEP || pep == e.PepID || e.PEPClients[pep] != nil
}

func hdrs(kv []string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	return h
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
