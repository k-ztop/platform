// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance cases for the KISA compatibility adapter and its function alias table.

package cases

import (
	"net/http"

	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
)

// KISA compatibility adapter (D59, function list v1 section 4). The adapter does not invent a
// KISA wire format (design doc 6.1); its input is the K-ZTOP standard body of the mapped
// function and the KISA name selects the function (KR-8, draft):
//
//	GET  /kisa/v1/functions          alias table: name -> ZT row, standard call, status
//	POST /kisa/v1/functions/{name}   call by KISA name; 200 {function, zt_id, request_id, result}
//
// Unknown names, out-of-scope names and non-public functions are 501 unsupported_function
// with errors[0].code unknown | out_of_scope | not_public (C-U14).

type kisaResp struct {
	Function  string         `json:"function"`
	ZtID      string         `json:"zt_id"`
	RequestID string         `json:"request_id"`
	Result    map[string]any `json:"result"`
}

func kisaCall(t *kit.T, name string, body any, hdr ...string) (*kit.Resp, kisaResp) {
	r := t.Post(kit.TargetAdapter, "/kisa/v1/functions/"+name, body, hdr...)
	t.ExpectStatus(r, 200)
	var out kisaResp
	r.JSON(t, &out)
	t.Check(out.Function == name, "function %q, want %q", out.Function, name)
	return r, out
}

func kisaRaw(t *kit.T, name string, body any) *kit.Resp {
	return t.Do(kit.TargetAdapter, kit.Req{Method: http.MethodPost, Path: "/kisa/v1/functions/" + name, Body: body, Raw: true})
}

func kisaErrCode(t *kit.T, r *kit.Resp) string {
	m := r.Map(t)
	errs, _ := m["errors"].([]any)
	if len(errs) == 0 {
		return ""
	}
	e, _ := errs[0].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

func kisaCases() []kit.Case {
	ad := kit.TargetAdapter
	return []kit.Case{
		{ID: "T-KISA-01", Title: "함수 목록: KISA 별칭 73개가 모두 ZT 행에 연결", Target: ad,
			Refs: []string{"UT-06", "함수목록 v1 3.2", "D59"}, Run: func(t *kit.T) {
				r := t.Get(ad, "/kisa/v1/functions")
				t.ExpectStatus(r, 200)
				var out struct {
					Functions []struct {
						Name   string `json:"name"`
						ZtID   string `json:"zt_id"`
						Status string `json:"status"`
					} `json:"functions"`
				}
				r.JSON(t, &out)
				t.Check(len(out.Functions) >= 73, "%d aliases, want at least 73", len(out.Functions))
				for _, f := range out.Functions {
					t.Check(f.ZtID != "", "%s has no ZT row", f.Name)
					t.Check(has([]string{"supported", "partial", "out_of_scope", "not_public", "later"}, f.Status), "%s status %q", f.Name, f.Status)
				}
			}},
		{ID: "T-KISA-02", Title: "PolicyDecision.Request → F1 판단 (허용)", Target: ad, Fixture: true,
			Refs: []string{"UT-02", "ZT-PEP-01", "IT-05"}, Run: func(t *kit.T) {
				_, out := kisaCall(t, "PolicyDecision.Request", fixtures.Request("alice", "public", "read", true))
				t.Check(out.ZtID == "ZT-PEP-01", "zt_id %q", out.ZtID)
				t.Check(out.Result["result_code"] == "PERMIT" && out.Result["decision"] == true, "result %v", out.Result)
				id, _ := out.Result["decision_id"].(string)
				t.Check(IsUUIDv7(id), "decision_id %q", id)
			}},
		{ID: "T-KISA-03", Title: "추가 인증이 필요하면 result_code STEP_UP + acr_values", Target: ad, Fixture: true,
			Refs: []string{"UT-04", "IT-02", "ZT-PEP-06", "함수목록 4절 규칙 9"}, Run: func(t *kit.T) {
				_, out := kisaCall(t, "PolicyDecision.Request", fixtures.Request("alice", "secret", "read", true))
				t.Check(out.Result["result_code"] == "STEP_UP", "result_code %v, want STEP_UP", out.Result["result_code"])
				t.Check(out.Result["acr_values"] == "loa3", "acr_values %v, want loa3", out.Result["acr_values"])
			}},
		{ID: "T-KISA-04", Title: "신뢰도 = 100 - 위험점수 환산 (UserRiskScore.Calculate)", Target: ad, Fixture: true,
			Refs: []string{"UT-01", "ZT-PIP-02", "D57", "함수목록 4절 규칙 8"}, Run: func(t *kit.T) {
				s := fixtures.Subjects["mallory"]
				_, out := kisaCall(t, "UserRiskScore.Calculate", map[string]any{"entity": map[string]any{"type": "user", "id": s.ID}})
				t.Check(out.Result["risk_score"] == float64(s.Risk), "risk_score %v, want %d", out.Result["risk_score"], s.Risk)
				t.Check(out.Result["trust_score"] == float64(100-s.Risk), "trust_score %v, want %d", out.Result["trust_score"], 100-s.Risk)
			}},
		{ID: "T-KISA-05", Title: "AttributeCache.Read → F2 속성 조회", Target: ad, Fixture: true,
			Refs: []string{"UT-01", "ZT-PIP-01"}, Run: func(t *kit.T) {
				_, out := kisaCall(t, "AttributeCache.Read", map[string]any{
					"entities": []any{map[string]any{"type": "user", "id": fixtures.Subjects["alice"].ID}},
					"names":    []any{"risk.score", "hr.department"}})
				vals, _ := out.Result["values"].([]any)
				t.Check(len(vals) == 2, "values %d, want 2", len(vals))
			}},
		{ID: "T-KISA-06", Title: "목록에 없는 함수 → 501 unsupported_function", Target: ad,
			Refs: []string{"UT-09", "C-U14", "함수목록 4절 규칙 2"}, Run: func(t *kit.T) {
				r := kisaRaw(t, "Nothing.Here", map[string]any{})
				t.ExpectProblem(r, 501, "unsupported_function")
				t.Check(kisaErrCode(t, r) == "unknown", "errors[0].code %q, want unknown", kisaErrCode(t, r))
			}},
		{ID: "T-KISA-07", Title: "범위 밖 함수(권한 신청 IGA) → 501 + out_of_scope", Target: ad,
			Refs: []string{"D8", "ZT-APR-07", "함수목록 4절 규칙 3"}, Run: func(t *kit.T) {
				r := kisaRaw(t, "ServerPlacement.Request", map[string]any{})
				t.ExpectProblem(r, 501, "unsupported_function")
				t.Check(kisaErrCode(t, r) == "out_of_scope", "errors[0].code %q, want out_of_scope", kisaErrCode(t, r))
			}},
		{ID: "T-KISA-08", Title: "공개 API 아닌 함수(Certificate.Issue) → 501 + not_public", Target: ad,
			Refs: []string{"ZT-COM-13", "함수목록 4절 규칙 4"}, Run: func(t *kit.T) {
				r := kisaRaw(t, "Certificate.Issue", map[string]any{})
				t.ExpectProblem(r, 501, "unsupported_function")
				t.Check(kisaErrCode(t, r) == "not_public", "errors[0].code %q, want not_public", kisaErrCode(t, r))
			}},
		{ID: "T-KISA-09", Title: "X-Request-ID: 있으면 그대로, 없으면 만들어 붙임", Target: ad, Fixture: true,
			Refs: []string{"UT-08", "함수목록 4절 규칙 11"}, Run: func(t *kit.T) {
				id := kit.NewRequestID()
				r, out := kisaCall(t, "PolicyDecision.Request", fixtures.Request("alice", "public", "read", true), "X-Request-ID", id)
				t.Check(r.Header.Get("X-Request-ID") == id && out.RequestID == id, "request id not kept")
				r2, out2 := kisaCall(t, "PolicyDecision.Request", fixtures.Request("alice", "public", "read", true))
				t.Check(r2.Header.Get("X-Request-ID") != "" && out2.RequestID == r2.Header.Get("X-Request-ID"), "no request id generated")
			}},
		{ID: "T-KISA-10", Title: "F1 400(문자열)을 RFC 9457 Problem Details로 바꿈", Target: ad,
			Refs: []string{"UT-09", "함수목록 4절 규칙 11"}, Run: func(t *kit.T) {
				req := minimalRequest()
				delete(req, "subject")
				t.ExpectProblem(kisaRaw(t, "PolicyDecision.Request", req), 400, "invalid_request")
			}},
		{ID: "T-KISA-11", Title: "JWTAlgorithmKey.Read → 테넌트 JWKS", Target: ad,
			Refs: []string{"UT-05", "ZT-COM-06", "ZT-ER-04", "D66"}, Run: func(t *kit.T) {
				_, out := kisaCall(t, "JWTAlgorithmKey.Read", map[string]any{})
				keys, _ := out.Result["keys"].([]any)
				t.Check(len(keys) > 0, "no keys")
			}},
		{ID: "T-KISA-12", Title: "SecurityEvent.Push → F3 이벤트 발행", Target: ad,
			Refs: []string{"UT-08", "ZT-EVT-01"}, Run: func(t *kit.T) {
				_, out := kisaCall(t, "SecurityEvent.Push", map[string]any{"events": []any{decisionEvent()}})
				t.Check(out.Result["accepted"] == float64(1), "accepted %v, want 1", out.Result["accepted"])
			}},
		{ID: "T-KISA-13", Title: "다건 판단 별칭 없음 → 표준 /access/v1/evaluations 안내 (ZT-PEP-02 별칭 -)", Target: ad,
			Refs: []string{"함수목록 원칙 (e)"}, Run: func(t *kit.T) {
				r := t.Get(ad, "/kisa/v1/functions")
				t.ExpectStatus(r, 200)
				var out struct {
					Functions []struct {
						ZtID string `json:"zt_id"`
					} `json:"functions"`
				}
				r.JSON(t, &out)
				for _, f := range out.Functions {
					t.Check(f.ZtID != "ZT-PEP-02", "an alias was invented for ZT-PEP-02")
				}
			}},
		{ID: "T-KISA-14", Title: "본문 비밀값(password·client_secret 등)은 버리고 판단", Target: ad, Fixture: true,
			Refs: []string{"UT-07", "함수목록 4절 규칙 5"}, Run: func(t *kit.T) {
				req := fixtures.Request("alice", "public", "read", true)
				req["password"] = "testkit-not-a-secret"
				req["client_secret"] = "testkit-not-a-secret"
				_, out := kisaCall(t, "PolicyDecision.Request", req)
				t.Check(out.Result["result_code"] == "PERMIT", "result %v", out.Result)
				dropped, _ := out.Result["dropped_fields"].([]any)
				t.Check(len(dropped) == 2, "dropped_fields %v, want password and client_secret", dropped)
			}},
	}
}
