// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Tests for building trusted issuers from management resources.

package idtoken

import (
	"encoding/json"
	"testing"

	"github.com/k-ztop/platform/runtime/internal/mgmt"
)

func res(kind, name string, spec any) mgmt.Resource {
	b, _ := json.Marshal(spec)
	return mgmt.Resource{Kind: kind, Metadata: mgmt.Meta{Name: name}, Spec: b}
}

func TestFromManagement(t *testing.T) {
	idps := []mgmt.Resource{
		res("IdentityProvider", "corp", map[string]any{"protocol": "oidc", "issuer": "https://idp.corp", "trust": map[string]any{"jwks_uri": "https://idp.corp/jwks"}}),
		res("IdentityProvider", "saml", map[string]any{"protocol": "saml", "metadata_url": "https://x/md"}),
		res("IdentityProvider", "nokeys", map[string]any{"protocol": "oidc", "issuer": "https://n"}),
	}
	maps := []mgmt.Resource{res("ClaimMapping", "corp-groups", map[string]any{"idp": "corp", "rules": []any{map[string]any{"from": "grp", "to": "groups"}}})}
	iss, errs := FromManagement(idps, maps, []string{"ztop-pdp"})
	if len(errs) != 0 || len(iss) != 1 || iss[0].Name != "corp" || iss[0].Mappings[0].To != "groups" || iss[0].Audiences[0] != "ztop-pdp" {
		t.Fatalf("issuers %+v %v", iss, errs)
	}
	v, err := New(iss, nil)
	if err != nil {
		t.Fatal(err)
	}
	v.issuers["https://idp.corp"].fetched = v.issuers["https://idp.corp"].fetched.AddDate(1, 0, 0)
	if err := v.SetIssuers(iss); err != nil || v.issuers["https://idp.corp"].fetched.IsZero() {
		t.Fatal("unchanged issuer lost its keys")
	}
	if err := v.SetIssuers([]Issuer{{Name: "bad"}}); err == nil || v.issuers["https://idp.corp"] == nil {
		t.Fatal("a bad list must change nothing")
	}
}
