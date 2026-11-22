// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance cases for decision token issuance, signature and claims.

package cases

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
)

func jwks(t *kit.T) kit.JWKS {
	r := t.Get(kit.TargetPDP, "/.well-known/jwks.json")
	t.ExpectStatus(r, 200)
	var set kit.JWKS
	r.JSON(t, &set)
	return set
}

// permitToken asks for a known permit and returns the decision, the token and the
// expectation that matches the request.
func permitToken(t *kit.T) (Decision, string, kit.DecisionTokenExpect) {
	req := fixtures.Request("carol", "secret", "read", true)
	_, d := evaluate(t, req)
	if !d.Decision {
		t.Fatalf("fixture permit was denied: %v", d.Context.ReasonCodes)
	}
	if d.Context.DecisionToken == "" {
		t.Fatalf("permit without context.decision_token (D21)")
	}
	meta := t.Get(kit.TargetPDP, "/.well-known/authzen-configuration").Map(t)
	iss, _ := meta["policy_decision_point"].(string)
	s := fixtures.Subjects["carol"]
	r := fixtures.Resources["secret"]
	want := kit.DecisionTokenExpect{
		Issuer: iss, Audience: r.ID, Subject: s.ID, SubjectIdP: fixtures.Issuer, Session: "s-carol",
		ResType: r.Type, ResID: r.ID, Action: "read", CertThumb: t.Env().CertThumb,
		PolicyRev: fixtures.Revision, Handled: []string{"watermark", "record", "session_ttl"},
		Skew: 30 * time.Second,
	}
	return d, d.Context.DecisionToken, want
}

func tokenCases() []kit.Case {
	pdp := kit.TargetPDP
	return []kit.Case{
		{ID: "T-TOK-01", Title: "허용 결정에만 결정 토큰을 붙임", Target: pdp, Fixture: true,
			Refs: []string{"UT-05", "ZT-PEP-05", "D21"}, Run: func(t *kit.T) {
				d, tok, _ := permitToken(t)
				t.Check(strings.Count(tok, ".") == 2, "decision_token is not a compact JWS")
				t.Check(d.Context.TTL != nil && *d.Context.TTL > 0, "permit ttl %v, want > 0", d.Context.TTL)
				_, deny := evaluate(t, fixtures.Request("alice", "salary", "read", true))
				t.Check(deny.Context.DecisionToken == "", "deny carries a decision token")
			}},
		{ID: "T-TOK-02", Title: "테넌트 JWKS: 비대칭 키만, 허용 알고리즘만", Target: pdp,
			Refs: []string{"UT-05", "ZT-ER-04", "D66"}, Run: func(t *kit.T) {
				set := jwks(t)
				t.Check(len(set.Keys) > 0, "no keys")
				for _, k := range set.Keys {
					t.Check(k.K == "" && k.Kty != "oct", "symmetric key %s in JWKS", k.Kid)
					t.Check(k.Kid != "", "key without kid")
					if k.Alg != "" {
						t.Check(kit.AllowedAlgs[k.Alg], "alg %s is not on the allow list", k.Alg)
					}
					if _, err := k.Public(); err != nil {
						t.Errorf("key %s: %v", k.Kid, err)
					}
				}
			}},
		{ID: "T-TOK-03", Title: "결정 토큰 서명·클레임·만료(exp-iat=ttl)·decision_id 일치", Target: pdp, Fixture: true,
			Refs: []string{"UT-05", "ZT-ER-04", "D21", "TTA-2 5.3.4"}, Run: func(t *kit.T) {
				d, tok, want := permitToken(t)
				j, err := kit.ParseJWS(tok)
				if err != nil {
					t.Fatalf("%v", err)
				}
				t.ValidateJSON("data-model/decision_token_claims.v1.schema.json", j.Payload)
				if want.CertThumb == "" {
					t.Logf("run has no client certificate: cnf not compared")
					var c map[string]any
					_ = json.Unmarshal(j.Payload, &c)
					cnf, _ := c["cnf"].(map[string]any)
					want.CertThumb, _ = cnf["x5t#S256"].(string)
				}
				c, err := kit.VerifyDecisionToken(tok, jwks(t), want)
				if err != nil {
					t.Fatalf("verification profile: %v", err)
				}
				t.Check(c.DecisionID == d.Context.DecisionID, "token decision_id differs from context.decision_id")
				t.Check(d.Context.TTL != nil && c.Exp-c.Iat == int64(*d.Context.TTL), "exp-iat %d, ttl %v", c.Exp-c.Iat, d.Context.TTL)
				t.Check(has(c.Obl, "watermark"), "obl %v lacks watermark", c.Obl)
				t.Check(c.Acr == "loa3", "acr %q, want loa3", c.Acr)
				t.Check(IsUUIDv7(c.Jti), "jti %q is not a UUIDv7", c.Jti)
			}},
		{ID: "T-TOK-04", Title: "검증 프로파일 음성 시험 (테넌트·자원·행위·주체·세션·인증서·만료·의무·폐기 바꿔치기)", Target: pdp, Fixture: true,
			Refs: []string{"UT-05", "UT-03", "ZT-ER-04", "기초설계 3.1 검증 프로파일"}, Run: func(t *kit.T) {
				_, tok, want := permitToken(t)
				keys := jwks(t)
				if want.CertThumb == "" {
					j, _ := kit.ParseJWS(tok)
					var c map[string]any
					_ = json.Unmarshal(j.Payload, &c)
					cnf, _ := c["cnf"].(map[string]any)
					want.CertThumb, _ = cnf["x5t#S256"].(string)
				}
				if _, err := kit.VerifyDecisionToken(tok, keys, want); err != nil {
					t.Fatalf("the genuine token fails: %v", err)
				}
				neg := map[string]func(*kit.DecisionTokenExpect){
					"other tenant iss":      func(w *kit.DecisionTokenExpect) { w.Issuer = strings.Replace(w.Issuer, "://", "://other-", 1) },
					"other resource aud":    func(w *kit.DecisionTokenExpect) { w.Audience = "/demo/other" },
					"other resource":        func(w *kit.DecisionTokenExpect) { w.ResID = "/demo/other" },
					"other action":          func(w *kit.DecisionTokenExpect) { w.Action = "write" },
					"other subject":         func(w *kit.DecisionTokenExpect) { w.Subject = "u-alice" },
					"other session":         func(w *kit.DecisionTokenExpect) { w.Session = "s-other" },
					"other certificate":     func(w *kit.DecisionTokenExpect) { w.CertThumb = strings.Repeat("A", 43) },
					"expired":               func(w *kit.DecisionTokenExpect) { w.Now = time.Now().Add(2 * time.Hour) },
					"unknown obligation":    func(w *kit.DecisionTokenExpect) { w.Handled = nil },
					"newer policy revision": func(w *kit.DecisionTokenExpect) { w.PolicyRev = fixtures.Tenant + ":" + fixtures.PolicySet + "@2" },
					"newer revocation gen":  func(w *kit.DecisionTokenExpect) { w.RevGen = 1 << 40 },
				}
				for name, edit := range neg {
					w := want
					edit(&w)
					if _, err := kit.VerifyDecisionToken(tok, keys, w); err == nil {
						t.Errorf("%s: token accepted", name)
					}
				}
				// Tampered payload keeps the old signature.
				parts := strings.Split(tok, ".")
				j, _ := kit.ParseJWS(tok)
				var c map[string]any
				_ = json.Unmarshal(j.Payload, &c)
				c["ztop_act"] = "write"
				forged := parts[0] + "." + b64(mustJSON(c)) + "." + parts[2]
				w := want
				w.Action = "write"
				if _, err := kit.VerifyDecisionToken(forged, keys, w); err == nil {
					t.Errorf("forged payload accepted")
				}
				// alg none.
				none := b64([]byte(`{"alg":"none","kid":"x"}`)) + "." + parts[1] + "."
				if _, err := kit.VerifyDecisionToken(none, keys, want); err == nil {
					t.Errorf("alg none accepted")
				}
			}},
		{ID: "T-TOK-05", Title: "토큰 iss = 메타데이터 policy_decision_point (테넌트 호스트 /pdp)", Target: pdp, Fixture: true,
			Refs: []string{"D34", "D66", "TTA-2 5.3.4"}, Run: func(t *kit.T) {
				_, tok, want := permitToken(t)
				j, _ := kit.ParseJWS(tok)
				var c map[string]any
				_ = json.Unmarshal(j.Payload, &c)
				t.Check(c["iss"] == want.Issuer, "iss %v, metadata %s", c["iss"], want.Issuer)
				t.Check(strings.HasSuffix(want.Issuer, "/pdp"), "policy_decision_point %q does not end in /pdp", want.Issuer)
			}},
	}
}
