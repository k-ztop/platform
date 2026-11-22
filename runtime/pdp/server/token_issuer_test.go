// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-30
// Purpose: Tests that a request without an issuer gets no decision token as a normal answer.

package server

import (
	"errors"
	"testing"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
)

func issuerReq() map[string]any {
	return map[string]any{"subject": map[string]any{"type": "user", "id": "alice"}, "resource": map[string]any{"type": "web", "id": "/a"},
		"action": map[string]any{"name": "read"}, "context": map[string]any{"session_id": "s1"}}
}

func TestIssueWithoutIssuer(t *testing.T) {
	s, err := NewTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Issue("https://pdp", issuerReq(), policy.Result{Allow: true, TTL: 60}, "d", "r", "x5t", "", 0); !errors.Is(err, ErrNoIssuer) {
		t.Fatalf("no issuer: %v", err)
	}
	req := issuerReq()
	req["subject"].(map[string]any)["properties"] = map[string]any{"issuer": "https://idp"}
	if tok, jti, err := s.Issue("https://pdp", req, policy.Result{Allow: true, TTL: 60}, "d", "r", "x5t", "", 0); err != nil || tok == "" || jti == "" {
		t.Fatalf("with issuer: %v", err)
	}
}
