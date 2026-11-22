// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance cases for the PIP Shared Signals Framework receiver and transmitter registration.

package cases

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
)

const testIssuer = "https://transmitter.testkit.example"

type ssfEnv struct {
	aud    string
	signer *kit.Signer
}

// ssfSetup reads the receiver configuration and registers a fresh test transmitter.
func ssfSetup(t *kit.T, register bool) ssfEnv {
	r := t.Get(kit.TargetPIP, "/.well-known/ssf-configuration")
	t.ExpectStatus(r, 200)
	var cfg struct {
		Issuer string `json:"issuer"`
	}
	r.JSON(t, &cfg)
	e := ssfEnv{aud: cfg.Issuer, signer: kit.NewSigner("tk-" + kit.NewRequestID())}
	if register {
		hook := t.Env().Hooks.RegisterTransmitter
		if hook == nil {
			t.Skipf("no RegisterTransmitter hook: register %s as a Source (slot signal.ssf) to run this case", testIssuer)
		}
		b, _ := json.Marshal(e.signer.JWKS())
		if err := hook(testIssuer, b, e.aud); err != nil {
			t.Fatalf("register transmitter: %v", err)
		}
	}
	return e
}

// set builds CAEP session-revoked SET claims (RFC 8417, CAEP 1.0 3.1).
func (e ssfEnv) set(edit func(map[string]any)) map[string]any {
	c := map[string]any{
		"iss": testIssuer, "aud": e.aud, "iat": time.Now().Unix(), "jti": kit.NewRequestID(),
		"sub_id": map[string]any{"format": "iss_sub", "iss": fixtures.Issuer, "sub": fixtures.Subjects["mallory"].ID},
		"events": map[string]any{
			"https://schemas.openid.net/secevent/caep/event-type/session-revoked": map[string]any{
				"event_timestamp": time.Now().Unix(), "initiating_entity": "policy", "reason_admin": map[string]any{"en": "testkit"}},
		},
	}
	if edit != nil {
		edit(c)
	}
	return c
}

func push(t *kit.T, jws string) *kit.Resp {
	return t.Do(kit.TargetPIP, kit.Req{Method: http.MethodPost, Path: "/ssf/v1/push", Body: jws,
		ContentType: "application/secevent+jwt", Raw: true})
}

// expectRejected checks an RFC 8935 2.3 error. Any listed err code is accepted.
func expectRejected(t *kit.T, r *kit.Resp, codes ...string) {
	if r.Status == http.StatusNotFound {
		t.NotImplf("push endpoint missing")
	}
	if r.Status == http.StatusAccepted || r.Status/100 == 2 {
		t.Fatalf("SET accepted (%d), want rejection", r.Status)
	}
	if r.Status != 400 {
		t.Check(r.Status == 401 || r.Status == 403, "status %d, want 400/401/403", r.Status)
		return
	}
	t.ValidateJSON("api/runtime/schemas/ssf_push_error.v1.schema.json", r.Body)
	var e struct {
		Err string `json:"err"`
	}
	_ = json.Unmarshal(r.Body, &e)
	t.Check(has(codes, e.Err), "err %q, want one of %v", e.Err, codes)
}

func ssfCases() []kit.Case {
	pip := kit.TargetPIP
	return []kit.Case{
		{ID: "T-SSF-01", Title: "SSF 설정 메타데이터 (/.well-known/ssf-configuration)", Target: pip,
			Refs: []string{"UT-01", "ZT-PIP-08", "D66", "D116", "SSF 1.0 7"}, Run: func(t *kit.T) {
				r := t.Get(pip, "/.well-known/ssf-configuration")
				t.ExpectStatus(r, 200)
				t.ValidateJSON("api/runtime/schemas/ssf_configuration.v1.schema.json", r.Body)
				m := r.Map(t)
				t.Check(m["spec_version"] == "1_0", "spec_version %v", m["spec_version"])
				dm, _ := m["delivery_methods_supported"].([]any)
				ok := false
				for _, v := range dm {
					ok = ok || v == "urn:ietf:rfc:8935"
				}
				t.Check(ok, "push delivery (urn:ietf:rfc:8935) not supported: %v", dm)
			}},
		{ID: "T-SSF-02", Title: "미등록 송신자 SET 거부 (invalid_issuer)", Target: pip,
			Refs: []string{"UT-01", "IT-05", "기초설계 3.1 F4 SET 검증"}, Run: func(t *kit.T) {
				e := ssfSetup(t, false)
				c := e.set(func(c map[string]any) { c["iss"] = "https://unregistered.testkit.example" })
				expectRejected(t, push(t, e.signer.Sign(c, map[string]any{"typ": "secevent+jwt"})), "invalid_issuer", "authentication_failed", "access_denied")
			}},
		{ID: "T-SSF-03", Title: "등록 송신자의 정상 SET 수신 (202)", Target: pip,
			Refs: []string{"UT-01", "ZT-PIP-08", "D63", "RFC 8935 2.2"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				r := push(t, e.signer.Sign(e.set(nil), map[string]any{"typ": "secevent+jwt"}))
				t.Check(r.Status == http.StatusAccepted, "status %d, want 202: %s", r.Status, string(r.Body))
			}},
		{ID: "T-SSF-04", Title: "서명 위조 SET 거부 (등록 안 된 키)", Target: pip,
			Refs: []string{"UT-01", "UT-05", "기초설계 3.1 F4 SET 검증"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				other := kit.NewSigner(e.signer.Kid) // same kid, different key
				expectRejected(t, push(t, other.Sign(e.set(nil), map[string]any{"typ": "secevent+jwt"})), "invalid_key", "invalid_request")
			}},
		{ID: "T-SSF-05", Title: "같은 jti 재전송 거부", Target: pip,
			Refs: []string{"UT-01", "기초설계 3.1 F4 SET 검증"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				jws := e.signer.Sign(e.set(nil), map[string]any{"typ": "secevent+jwt"})
				first := push(t, jws)
				t.Check(first.Status == http.StatusAccepted, "first push %d", first.Status)
				expectRejected(t, push(t, jws), "invalid_request")
			}},
		{ID: "T-SSF-06", Title: "오래된 iat SET 거부", Target: pip,
			Refs: []string{"UT-01", "기초설계 3.1 F4 SET 검증"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				c := e.set(func(c map[string]any) { c["iat"] = time.Now().Add(-24 * time.Hour).Unix() })
				expectRejected(t, push(t, e.signer.Sign(c, map[string]any{"typ": "secevent+jwt"})), "invalid_request")
			}},
		{ID: "T-SSF-07", Title: "aud 불일치 SET 거부 (invalid_audience)", Target: pip,
			Refs: []string{"UT-01", "기초설계 3.1 F4 SET 검증"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				c := e.set(func(c map[string]any) { c["aud"] = strings.Replace(e.aud, "://", "://other-", 1) })
				expectRejected(t, push(t, e.signer.Sign(c, map[string]any{"typ": "secevent+jwt"})), "invalid_audience")
			}},
		{ID: "T-SSF-10", Title: "SET 형식 위반 거부: typ이 secevent+jwt가 아님", Target: pip,
			Refs: []string{"UT-01", "RFC 8417 2.3", "재검증 4-4", "RT-12"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				expectRejected(t, push(t, e.signer.Sign(e.set(nil), map[string]any{"typ": "JWT"})), "invalid_request")
			}},
		{ID: "T-SSF-11", Title: "SET 형식 위반 거부: sub_id 없음, sub 클레임 있음", Target: pip,
			Refs: []string{"UT-01", "SSF 1.0", "재검증 4-4", "RT-12"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				noSubID := e.set(func(c map[string]any) { delete(c, "sub_id") })
				expectRejected(t, push(t, e.signer.Sign(noSubID, map[string]any{"typ": "secevent+jwt"})), "invalid_request")
				withSub := e.set(func(c map[string]any) { c["sub"] = "u-1" })
				expectRejected(t, push(t, e.signer.Sign(withSub, map[string]any{"typ": "secevent+jwt"})), "invalid_request")
			}},
		{ID: "T-SSF-12", Title: "SET 형식 위반 거부: 이벤트가 둘", Target: pip,
			Refs: []string{"UT-01", "CAEP 1.0", "재검증 4-4", "RT-12"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				two := e.set(func(c map[string]any) {
					c["events"].(map[string]any)["https://schemas.openid.net/secevent/caep/event-type/credential-change"] =
						map[string]any{"event_timestamp": time.Now().Unix(), "credential_type": "password", "change_type": "update"}
				})
				expectRejected(t, push(t, e.signer.Sign(two, map[string]any{"typ": "secevent+jwt"})), "invalid_request")
			}},
		{ID: "T-SSF-13", Title: "RISC credential-compromise 수신 (202)", Target: pip,
			Refs: []string{"UT-01", "RISC 1.0", "재검증 4-12", "정책모델 v0.2 RR-6b", "RT-12"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				c := e.set(func(c map[string]any) {
					c["events"] = map[string]any{"https://schemas.openid.net/secevent/risc/event-type/credential-compromise": map[string]any{
						"event_timestamp": time.Now().Unix(), "credential_type": "password"}}
				})
				t.ExpectStatus(push(t, e.signer.Sign(c, map[string]any{"typ": "secevent+jwt"})), 202)
			}},
		{ID: "T-SSF-08", Title: "risk-level-change 수신 → F2 risk.score 갱신 (HIGH = 90, ttl 포함)", Target: pip,
			Refs: []string{"KF-PIP-13", "KR-17", "CAEP 1.0 risk-level-change"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				c := e.set(func(c map[string]any) {
					c["sub_id"] = map[string]any{"format": "opaque", "id": "u-ssf-risk"}
					c["events"] = map[string]any{"https://schemas.openid.net/secevent/caep/event-type/risk-level-change": map[string]any{
						"event_timestamp": time.Now().Unix(), "principal": "USER", "current_level": "HIGH", "previous_level": "LOW"}}
				})
				t.ExpectStatus(push(t, e.signer.Sign(c, map[string]any{"typ": "secevent+jwt"})), 202)
				v := attribute(t, "user", "u-ssf-risk", "risk.score")
				m, _ := v.(map[string]any)
				t.Check(m["score"] == 90.0, "risk.score %v, want score 90", v)
				t.Check(m["ttl"] != nil, "risk.score has no ttl: %v", v)
			}},
		{ID: "T-SSF-09", Title: "device-compliance-change 수신 → F2 device.posture.compliance 갱신", Target: pip,
			Refs: []string{"KF-PIP-13", "CAEP 1.0 device-compliance-change"}, Run: func(t *kit.T) {
				e := ssfSetup(t, true)
				c := e.set(func(c map[string]any) {
					c["sub_id"] = map[string]any{"format": "complex", "device": map[string]any{"format": "opaque", "id": "d-ssf-1"}}
					c["events"] = map[string]any{"https://schemas.openid.net/secevent/caep/event-type/device-compliance-change": map[string]any{
						"event_timestamp": time.Now().Unix(), "current_status": "not-compliant", "previous_status": "compliant"}}
				})
				t.ExpectStatus(push(t, e.signer.Sign(c, map[string]any{"typ": "secevent+jwt"})), 202)
				v := attribute(t, "device", "d-ssf-1", "device.posture")
				m, _ := v.(map[string]any)
				t.Check(m["compliance"] == "noncompliant", "device.posture %v, want compliance noncompliant", v)
				if b, err := json.Marshal(v); err == nil {
					t.ValidateJSON("data-model/device_posture.v1.schema.json", b)
				}
			}},
	}
}

// attribute reads one F2 value ("" when missing).
func attribute(t *kit.T, typ, id, name string) any {
	r := t.Post(kit.TargetPIP, "/pip/v1/attributes", map[string]any{
		"entities": []any{map[string]any{"type": typ, "id": id}}, "names": []any{name}})
	t.ExpectStatus(r, 200)
	var out struct {
		Values []struct {
			Value any `json:"value"`
		} `json:"values"`
	}
	r.JSON(t, &out)
	if len(out.Values) == 0 {
		t.Fatalf("F2 has no %s for %s/%s", name, typ, id)
	}
	return out.Values[0].Value
}
