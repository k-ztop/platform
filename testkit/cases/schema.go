// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance cases that validate spec schemas and catalogs from the spec checkout.

package cases

import (
	"net/http"
	"os"

	"go.yaml.in/yaml/v3"

	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
)

func schemaCases() []kit.Case {
	sp := kit.TargetSpec
	return []kit.Case{
		{ID: "T-SCH-01", Title: "명세 체크아웃의 주요 스키마가 컴파일됨", Target: sp,
			Refs: []string{"B5", "D113"}, Run: func(t *kit.T) {
				s := t.RequireSpec()
				for _, rel := range []string{
					"data-model/access_evaluation_request.v1.schema.json", "data-model/decision.v1.schema.json",
					"data-model/decision_token_claims.v1.schema.json", "events/envelope.v1.schema.json",
					"events/rules.v1.schema.json", "api/runtime/schemas/attributes_response.v1.schema.json",
					"api/runtime/schemas/publish_events_response.v1.schema.json", "api/common/schemas/problem.v1.schema.json",
					"api/runtime/schemas/ssf_configuration.v1.schema.json", "data-model/bundle.v1.schema.json",
				} {
					if _, err := s.Schema(rel); err != nil {
						t.Errorf("%s: %v", rel, err)
					}
				}
			}},
		{ID: "T-SCH-02", Title: "고정 정책 요청·속성·PEP 계약이 명세 스키마에 맞음", Target: sp,
			Refs: []string{"B5", "TTA-3 5.3"}, Run: func(t *kit.T) {
				t.RequireSpec()
				for _, c := range fixtures.Expected {
					t.ValidateJSON("data-model/access_evaluation_request.v1.schema.json",
						mustJSON(fixtures.Request(c.Subject, c.Resource, c.Action, c.Trusted)))
				}
				for _, a := range fixtures.Attributes() {
					v := map[string]any{"entity": a.Entity, "name": a.Name, "value": a.Value,
						"observed_at": "2026-10-18T00:00:00Z", "source": a.Source}
					t.ValidateJSON("data-model/attribute_value.v1.schema.json", mustJSON(v))
				}
				for _, p := range fixtures.Peps() {
					t.ValidateJSON("data-model/pep.v1.schema.json#/$defs/PepSpec", mustJSON(map[string]any{
						"type": "gateway", "failsafe": "deny", "attribute_contract": p["attribute_contract"]}))
				}
				pol := fixtures.BundleContent()["policies"].(map[string]any)["conformance-base"].(map[string]any)["spec"]
				t.ValidateJSON("data-model/policy.v1.schema.json#/$defs/PolicySpec", mustJSON(pol))
				ps := fixtures.BundleContent()["policy_set"]
				t.ValidateJSON("data-model/policy_set.v1.schema.json#/$defs/PolicySetSpec", mustJSON(ps))
			}},
		{ID: "T-SCH-03", Title: "고정 정책이 쓰는 사유 코드·의무 유형·행위가 카탈로그에 있음", Target: sp,
			Refs: []string{"TTA-3 5.4", "기초설계 4.3"}, Run: func(t *kit.T) {
				s := t.RequireSpec()
				rc, err := s.Catalog("reason_codes")
				if err != nil {
					t.Fatalf("%v", err)
				}
				ob, _ := s.Catalog("obligation_types")
				ac, _ := s.Catalog("actions")
				for _, c := range fixtures.Expected {
					t.Check(rc[c.Want.Reason], "reason %s not in catalog", c.Want.Reason)
					for _, o := range c.Want.Obligations {
						t.Check(ob[o], "obligation %s not in catalog", o)
					}
					t.Check(ac[c.Action], "action %s not in catalog", c.Action)
				}
				for _, c := range []string{"DENY_PDP_UNAVAILABLE", "ALLOW_FAILSAFE", "DENY_BLOCKED"} {
					t.Check(rc[c], "%s not in catalog (failsafe, KR-9)", c)
				}
				at, _ := s.Catalog("attributes")
				for _, a := range []string{"risk.score", "n2sf.clearance", "hr.department"} {
					t.Check(at[a], "attribute %s not in catalog (fixture, KR-3)", a)
				}
			}},
	}
}

func providerCases() []kit.Case {
	return []kit.Case{
		{ID: "T-PRV-01", Title: "Provider 매니페스트 형식·슬롯 이름 (provider.yaml)", Target: kit.TargetSpec,
			Refs: []string{"아키 v0.3 3.2", "기초설계 3.4", "TTA-1 A.2"}, Run: func(t *kit.T) {
				s := t.RequireSpec()
				files := t.Env().ProviderManifests
				if len(files) == 0 {
					t.Skipf("no manifest given (-provider path/to/provider.yaml)")
				}
				slots, err := s.Catalog("slots")
				if err != nil {
					t.Fatalf("%v", err)
				}
				for _, f := range files {
					raw, err := os.ReadFile(f) //nolint:gosec // manifest path given by the operator
					if err != nil {
						t.Errorf("%s: %v", f, err)
						continue
					}
					var m map[string]any
					if err := yaml.Unmarshal(raw, &m); err != nil {
						t.Errorf("%s: not YAML: %v", f, err)
						continue
					}
					t.ValidateJSON("slots/provider_manifest.v1.schema.json", mustJSON(m))
					spec, _ := m["spec"].(map[string]any)
					slot, _ := spec["slot"].(string)
					t.Check(slots[slot], "%s: slot %q is not in slots.yaml", f, slot)
				}
			}},
	}
}

func pepCases() []kit.Case {
	mg := kit.TargetMgmt
	return []kit.Case{
		{ID: "T-PEP-01", Title: "F5 REST 등록: 등록 토큰 없으면 401 Problem", Target: mg,
			Refs: []string{"UT-02", "UT-05", "ZT-PEP-08", "D67"}, Run: func(t *kit.T) {
				r := t.Do(mg, kit.Req{Method: http.MethodPost, Path: "/pep/v1/registrations", Raw: true,
					Body: map[string]any{"pep_type": "gateway", "software_version": "testkit"}, Header: http.Header{"Authorization": {""}}})
				if r.Status == http.StatusNotFound {
					t.NotImplf("registration endpoint missing")
				}
				t.ExpectProblem(r, 401, "unauthenticated")
			}},
		{ID: "T-PEP-02", Title: "번들 경로: 인증 없으면 401", Target: mg,
			Refs: []string{"UT-02", "ZT-PEP-10", "D66"}, Run: func(t *kit.T) {
				r := t.Do(mg, kit.Req{Method: http.MethodGet, Path: "/bundles/v1/conformance/1", Raw: true,
					Header: http.Header{"Authorization": {""}}})
				if r.Status == http.StatusNotFound {
					t.NotImplf("bundle endpoint missing")
				}
				t.Check(r.Status == 401 || r.Status == 403, "status %d, want 401/403", r.Status)
			}},
		{ID: "T-PEP-03", Title: "명령 롱폴링: 다른 PEP의 pep_id로는 못 받음", Target: mg,
			Refs: []string{"UT-02", "ZT-PEP-12", "기초설계 3.1 REST 바인딩 E5"}, Run: func(t *kit.T) {
				r := t.Do(mg, kit.Req{Method: http.MethodGet, Path: "/pep/v1/peps/pep-not-mine/commands?wait=1", Raw: true})
				if r.Status == http.StatusNotFound && r.Header.Get("Content-Type") == "" {
					t.NotImplf("commands endpoint missing")
				}
				t.Check(r.Status == 401 || r.Status == 403 || r.Status == 404, "status %d, want 401/403/404", r.Status)
			}},
	}
}

func mgmtCases() []kit.Case {
	mg := kit.TargetMgmt
	return []kit.Case{
		{ID: "T-MGT-01", Title: "관리 API: 인증 없으면 401 Problem (unauthenticated)", Target: mg,
			Refs: []string{"UT-09", "UT-07", "ZT-MGT-01"}, Run: func(t *kit.T) {
				r := t.Do(mg, kit.Req{Method: http.MethodGet, Path: "/mgmt/v1/policies", Raw: true, Header: http.Header{"Authorization": {""}}})
				if r.Status == http.StatusNotFound {
					t.NotImplf("mgmt API missing")
				}
				t.ExpectProblem(r, 401, "unauthenticated")
			}},
		{ID: "T-MGT-02", Title: "관리 API: 없는 리소스 → 404 not_found", Target: mg,
			Refs: []string{"UT-09", "ZT-MGT-01"}, Run: func(t *kit.T) {
				if len(t.Env().Headers[mg]) == 0 {
					t.Skipf("no mgmt credentials (-mgmt-token-env)")
				}
				r := t.Do(mg, kit.Req{Method: http.MethodGet, Path: "/mgmt/v1/policies/testkit-does-not-exist", Raw: true})
				t.ExpectProblem(r, 404, "not_found")
			}},
		{ID: "T-MGT-03", Title: "AuthZEN 메타데이터·관리 API 경로 버전이 /v1/", Target: mg,
			Refs: []string{"UT-06", "기초설계 3.0 버전"}, Run: func(t *kit.T) {
				r := t.Do(mg, kit.Req{Method: http.MethodGet, Path: "/mgmt/v2/policies", Raw: true})
				t.Check(r.Status == 404 || r.Status == 401, "unknown major version answered %d", r.Status)
			}},
	}
}
