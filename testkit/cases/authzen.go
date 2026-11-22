// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance cases for the AuthZEN metadata and access evaluation endpoints of the PDP.

package cases

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
)

var policyRev = regexp.MustCompile(`^[a-z][a-z0-9-]{2,31}:[a-z0-9]([a-z0-9._-]*[a-z0-9])?@[0-9]+$`)

func authzenCases() []kit.Case {
	pdp := kit.TargetPDP
	return []kit.Case{
		{ID: "T-AZN-01", Title: "AuthZEN 메타데이터 조회", Target: pdp,
			Refs: []string{"UT-06", "ZT-PEP-04", "AuthZEN 9"}, Run: func(t *kit.T) {
				r := t.Get(pdp, "/.well-known/authzen-configuration")
				t.ExpectStatus(r, 200)
				t.ValidateJSON("api/runtime/schemas/authzen_configuration.v1.schema.json", r.Body)
				m := r.Map(t)
				ep, _ := m["access_evaluation_endpoint"].(string)
				t.Check(strings.HasSuffix(ep, "/access/v1/evaluation"), "access_evaluation_endpoint %q", ep)
				if eps, ok := m["access_evaluations_endpoint"].(string); ok {
					t.Check(strings.HasSuffix(eps, "/access/v1/evaluations"), "access_evaluations_endpoint %q", eps)
				}
				pdpURL, _ := m["policy_decision_point"].(string)
				t.Check(strings.HasSuffix(pdpURL, "/pdp") || pdpURL != "", "policy_decision_point %q", pdpURL)
			}},
		{ID: "T-AZN-02", Title: "단건 판단 응답 형식 (decision·decision_id·policy_revision·reason_codes)", Target: pdp,
			Refs: []string{"UT-02", "ZT-PEP-01", "AuthZEN 6", "D35"}, Run: func(t *kit.T) {
				_, d := evaluate(t, minimalRequest())
				t.Check(IsUUIDv7(d.Context.DecisionID), "decision_id %q is not a UUIDv7", d.Context.DecisionID)
				t.Check(policyRev.MatchString(d.Context.PolicyRevision), "policy_revision %q", d.Context.PolicyRevision)
				t.Check(len(d.Context.ReasonCodes) > 0, "reason_codes is empty")
				if s := t.Env().Spec; s != nil {
					cat, err := s.Catalog("reason_codes")
					if err == nil {
						for _, c := range d.Context.ReasonCodes {
							t.Check(cat[c], "reason code %s is not in the catalog", c)
						}
					}
				}
			}},
		{ID: "T-AZN-03", Title: "X-Request-ID를 받은 그대로 돌려줌", Target: pdp,
			Refs: []string{"UT-08", "기초설계 3.0", "AuthZEN 10.1"}, Run: func(t *kit.T) {
				id := kit.NewRequestID()
				r, _ := evaluate(t, minimalRequest(), "X-Request-ID", id)
				t.Check(r.Header.Get("X-Request-ID") == id, "X-Request-ID %q, want %q", r.Header.Get("X-Request-ID"), id)
			}},
		{ID: "T-AZN-04", Title: "필수 필드 없음 → 400 (AuthZEN 오류: 문자열 본문)", Target: pdp,
			Refs: []string{"UT-09", "AuthZEN 10.1.2"}, Run: func(t *kit.T) {
				req := minimalRequest()
				delete(req, "subject")
				id := kit.NewRequestID()
				r := t.Do(pdp, kit.Req{Method: http.MethodPost, Path: "/access/v1/evaluation", Body: req, Raw: true,
					Header: http.Header{"X-Request-ID": {id}}})
				t.ExpectStatus(r, 400)
				t.Check(strings.HasPrefix(r.Header.Get("Content-Type"), "text/plain"), "content type %q, want text/plain", r.Header.Get("Content-Type"))
				t.Check(r.Header.Get("X-Request-ID") == id, "X-Request-ID not echoed on error")
			}},
		{ID: "T-AZN-05", Title: "JSON이 아닌 본문 → 400", Target: pdp,
			Refs: []string{"UT-09", "AuthZEN 10.1.2"}, Run: func(t *kit.T) {
				r := t.Do(pdp, kit.Req{Method: http.MethodPost, Path: "/access/v1/evaluation", Body: "{not json", Raw: true})
				t.ExpectStatus(r, 400)
			}},
		{ID: "T-AZN-06", Title: "모르는 멤버는 무시하고 판단", Target: pdp,
			Refs: []string{"AuthZEN 10.1.1"}, Run: func(t *kit.T) {
				req := minimalRequest()
				req["x_unknown"] = map[string]any{"a": 1}
				req["subject"].(map[string]any)["properties"].(map[string]any)["x_vendor"] = "v"
				evaluate(t, req)
			}},
		{ID: "T-AZN-07", Title: "다건 판단: 기본값 상속·요청 순서대로 결과", Target: pdp,
			Refs: []string{"UT-02", "ZT-PEP-02", "AuthZEN 7"}, Run: func(t *kit.T) {
				base := minimalRequest()
				body := map[string]any{
					"subject": base["subject"], "action": base["action"], "context": base["context"],
					"evaluations": []any{
						map[string]any{"resource": map[string]any{"type": "web_page", "id": "/a"}},
						map[string]any{"resource": map[string]any{"type": "web_page", "id": "/b"}},
						map[string]any{"resource": map[string]any{"type": "file", "id": "/c"}, "action": map[string]any{"name": "download"}},
					},
				}
				r := t.Post(pdp, "/access/v1/evaluations", body)
				t.ExpectStatus(r, 200)
				t.ValidateJSON("api/runtime/schemas/access_evaluations_response.v1.schema.json", r.Body)
				var out struct {
					Evaluations []Decision `json:"evaluations"`
				}
				r.JSON(t, &out)
				t.Check(len(out.Evaluations) == 3, "%d results, want 3", len(out.Evaluations))
				ids := map[string]bool{}
				for _, d := range out.Evaluations {
					t.Check(IsUUIDv7(d.Context.DecisionID), "decision_id %q", d.Context.DecisionID)
					t.Check(!ids[d.Context.DecisionID], "decision_id repeated")
					ids[d.Context.DecisionID] = true
				}
			}},
		{ID: "T-AZN-08", Title: "다건 판단 deny_on_first_deny: 첫 거부에서 멈춤", Target: pdp, Fixture: true,
			Refs: []string{"ZT-PEP-02", "AuthZEN 7.1.2"}, Run: func(t *kit.T) {
				a := fixtures.Request("alice", "public", "read", true)
				body := map[string]any{
					"subject": a["subject"], "context": a["context"],
					"options": map[string]any{"evaluations_semantic": "deny_on_first_deny"},
					"evaluations": []any{
						map[string]any{"resource": a["resource"], "action": a["action"]},
						map[string]any{"resource": fixtures.Request("alice", "printer", "print", true)["resource"], "action": map[string]any{"name": "print"}},
						map[string]any{"resource": a["resource"], "action": a["action"]},
					},
				}
				r := t.Post(pdp, "/access/v1/evaluations", body)
				t.ExpectStatus(r, 200)
				var out struct {
					Evaluations []Decision `json:"evaluations"`
				}
				r.JSON(t, &out)
				if t.Check(len(out.Evaluations) == 2, "%d results, want 2 (stop after the first deny)", len(out.Evaluations)) {
					t.Check(out.Evaluations[0].Decision && !out.Evaluations[1].Decision, "want permit then deny")
				}
			}},
		{ID: "T-AZN-09", Title: "거부도 200 + decision:false, 캐시 ttl 0, 결정 토큰 없음", Target: pdp, Fixture: true,
			Refs: []string{"UT-02", "AuthZEN 6.2", "기초설계 3.1 ttl"}, Run: func(t *kit.T) {
				_, d := evaluate(t, fixtures.Request("bob", "db", "connect", true))
				t.Check(!d.Decision, "decision true, want false")
				t.Check(d.Context.TTL != nil && *d.Context.TTL == 0, "ttl %v, want 0", d.Context.TTL)
				t.Check(d.Context.DecisionToken == "", "a deny carries a decision token")
			}},
		{ID: "T-AZN-10", Title: "고정 정책 판단 표 (Trust Algorithm ①~④)", Target: pdp, Fixture: true,
			Refs: []string{"UT-02", "UT-03", "IT-05", "아키 v0.3 3절 Trust Algorithm"}, Run: func(t *kit.T) {
				for _, c := range fixtures.Expected {
					if !c.Trusted && !canAsk(t, fixtures.UnknownPEP) {
						t.Logf("%s: not run (no client certificate for %s)", c.Name, fixtures.UnknownPEP)
						continue
					}
					_, d := evaluate(t, fixtures.Request(c.Subject, c.Resource, c.Action, c.Trusted))
					if d.Decision != c.Want.Allow || !has(d.Context.ReasonCodes, c.Want.Reason) {
						t.Errorf("%s: decision %v %v, want %v %s", c.Name, d.Decision, d.Context.ReasonCodes, c.Want.Allow, c.Want.Reason)
						continue
					}
					got := d.ObligationTypes()
					sort.Strings(got)
					want := append([]string(nil), c.Want.Obligations...)
					sort.Strings(want)
					t.Check(strings.Join(got, ",") == strings.Join(want, ","), "%s: obligations %v, want %v", c.Name, got, want)
					t.Check(d.Context.PolicyRevision == fixtures.Revision, "%s: policy_revision %q", c.Name, d.Context.PolicyRevision)
				}
			}},
		{ID: "T-AZN-11", Title: "추가 인증 의무 step_up 형식 (acr_values·max_age)", Target: pdp, Fixture: true,
			Refs: []string{"UT-04", "IT-02", "ZT-PEP-06", "D64"}, Run: func(t *kit.T) {
				_, d := evaluate(t, fixtures.Request("alice", "secret", "read", true))
				t.Check(!d.Decision, "decision true, want false + step_up")
				var found bool
				for _, o := range d.Context.Obligations {
					if o["type"] != "step_up" {
						continue
					}
					found = true
					p, _ := o["params"].(map[string]any)
					t.Check(p["acr_values"] == "loa3", "acr_values %v, want loa3", p["acr_values"])
					_, ok := p["max_age"].(float64)
					t.Check(ok, "max_age missing")
				}
				t.Check(found, "no step_up obligation")
				t.Check(d.Context.DecisionToken == "", "step-up result carries a decision token")
			}},
		{ID: "T-AZN-12", Title: "속성 제공 계약 밖 clearance는 C·S 판단에 쓰지 않음", Target: pdp, Fixture: true,
			Refs: []string{"UT-07", "TTA-2 5.3.2", "기초설계 3.1 발신자별 속성 제공 계약"}, Run: func(t *kit.T) {
				_, d := evaluate(t, fixtures.Request("alice", "salary", "read", false))
				t.Check(!d.Decision && has(d.Context.ReasonCodes, "DENY_GRADE"), "untrusted clearance was used: %v %v", d.Decision, d.Context.ReasonCodes)
			}},
		{ID: "T-AZN-13", Title: "위험점수 임계치 초과 → DENY_RISK (F2 risk.score 사용)", Target: pdp, Fixture: true,
			Refs: []string{"UT-01", "ZT-PIP-02", "D57"}, Run: func(t *kit.T) {
				_, d := evaluate(t, fixtures.Request("mallory", "public", "read", true))
				t.Check(!d.Decision && has(d.Context.ReasonCodes, "DENY_RISK"), "got %v %v, want false DENY_RISK", d.Decision, d.Context.ReasonCodes)
			}},
		{ID: "T-AZN-14", Title: "검색 API(선택): 메타데이터에 있으면 응답 형식", Target: pdp,
			Refs: []string{"ZT-ER-05", "ZT-ER-06", "ZT-ER-07", "AuthZEN 8"}, Run: func(t *kit.T) {
				m := t.Get(pdp, "/.well-known/authzen-configuration").Map(t)
				if _, ok := m["search_resource_endpoint"]; !ok {
					t.Skipf("search is optional and not advertised")
				}
				r := t.Post(pdp, "/access/v1/search/resource", map[string]any{
					"subject": minimalRequest()["subject"], "action": map[string]any{"name": "read"},
					"resource": map[string]any{"type": "web_page"}})
				t.ExpectStatus(r, 200)
				t.ValidateJSON("api/runtime/schemas/access_search_response.v1.schema.json", r.Body)
			}},
		{ID: "T-PERF-01", Title: "판단 처리시간 측정 (지표 5 참고값, 200회 순차)", Target: pdp,
			Refs: []string{"D40", "EX-02"}, Run: func(t *kit.T) {
				const n = 200
				body := mustJSON(minimalRequest())
				var total time.Duration
				var worst time.Duration
				for i := 0; i < n; i++ {
					start := time.Now()
					r := t.Do(pdp, kit.Req{Method: http.MethodPost, Path: "/access/v1/evaluation", Body: body})
					el := time.Since(start)
					if r.Status != 200 {
						t.Fatalf("request %d: status %d", i, r.Status)
					}
					total += el
					if el > worst {
						worst = el
					}
				}
				avg := total / n
				t.Logf("왕복 평균 %s, 최대 %s (클라이언트 측, 네트워크 포함)", avg, worst)
				t.Check(avg < 100*time.Millisecond, "average round trip %s is over 100ms", avg)
			}},
	}
}
