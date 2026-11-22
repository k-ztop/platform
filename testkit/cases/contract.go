// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance cases for the contract between the Java management server and the Go policy tool.

package cases

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
)

// Java ↔ Go contract (architecture v0.3 13.4): the management server calls the Go policy tool
// for validate (M5), simulate/replay (M6) and bundle build (M7). The transport (KR-7,
// draft) is a process: `ztop-policytool <command>` with one JSON document on stdin and one on
// stdout. The bundle content and digest must be byte-identical to the management server's
// Canonical JSON (kr.ztop.manager.common.Canonical), so both sides test the same vectors in
// fixtures/contract/canonical.json.

func tool(t *kit.T, args []string, in any) map[string]any {
	b, err := t.Env().Hooks.PolicyTool(args, mustJSON(in))
	if errors.Is(err, kit.ErrNotImplemented) {
		t.NotImplf("policytool %s: %v", strings.Join(args, " "), err)
	}
	if err != nil {
		t.Fatalf("policytool %s: %v", strings.Join(args, " "), err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("policytool %s: output is not JSON: %s", strings.Join(args, " "), string(b))
	}
	return out
}

func contractCases() []kit.Case {
	tl := kit.TargetTool
	return []kit.Case{
		{ID: "T-CON-01", Title: "정규 JSON·다이제스트가 관리 서버(Java)와 바이트 단위로 같음", Target: tl,
			Refs: []string{"MS-6", "B2", "아키 v0.3 13.4"}, Run: func(t *kit.T) {
				for _, v := range fixtures.CanonicalVectors() {
					out := tool(t, []string{"digest"}, v.Input)
					t.Check(out["canonical"] == v.Canonical, "%s: canonical %q, want %q", v.Name, out["canonical"], v.Canonical)
					t.Check(out["digest"] == v.Digest, "%s: digest %v, want %s", v.Name, out["digest"], v.Digest)
				}
			}},
		{ID: "T-CON-02", Title: "정책 검증(M5): 고정 정책 통과, package 없음·문법 오류·decision 규칙 없음은 오류", Target: tl,
			Refs: []string{"UT-06", "ZT-MGT-05", "MS-6"}, Run: func(t *kit.T) {
				policy := func(src string) map[string]any {
					return map[string]any{"apiVersion": "kr.ztop/v1", "kind": "Policy",
						"metadata": map[string]any{"tenant_id": "default", "name": "p1"},
						"spec":     map[string]any{"engine": "opa", "language": "rego", "source": map[string]any{"inline": src}}}
				}
				issues := func(src string) []any {
					out := tool(t, []string{"validate"}, map[string]any{"resource": policy(src), "base": "/resources/0"})
					l, _ := out["issues"].([]any)
					return l
				}
				t.Check(len(issues(fixtures.Rego())) == 0, "fixture policy has issues: %v", issues(fixtures.Rego()))
				noPkg := issues("allow := true")
				t.Check(len(noPkg) > 0, "policy without package passed")
				noDecision := issues("package x\n\nallow := true\n")
				if t.Check(len(noDecision) == 1, "policy without a decision rule: %v", noDecision) {
					first, _ := noDecision[0].(map[string]any)
					t.Check(first["code"] == "no_decision_rule" && first["severity"] == "error", "issue %v, want error no_decision_rule (KR-1)", first)
				}
				bad := issues("package x\n\ndecision := {")
				if t.Check(len(bad) > 0, "syntax error passed") {
					first, _ := bad[0].(map[string]any)
					p, _ := first["path"].(string)
					t.Check(strings.HasPrefix(p, "/resources/0/spec/source/inline"), "issue path %q", p)
				}
			}},
		{ID: "T-CON-03", Title: "시뮬레이션(M6): 고정 정책 판단 표와 같은 결과", Target: tl,
			Refs: []string{"UT-06", "ZT-MGT-06", "ZT-EVT-04", "MS-6"}, Run: func(t *kit.T) {
				var reqs []any
				for _, c := range fixtures.Expected {
					reqs = append(reqs, fixtures.Request(c.Subject, c.Resource, c.Action, c.Trusted))
				}
				out := tool(t, []string{"simulate"}, map[string]any{
					"revision": fixtures.Revision, "content": fixtures.BundleContent(), "requests": reqs,
					"attributes": fixtures.Attributes(), "peps": fixtures.Peps()})
				ds, _ := out["decisions"].([]any)
				if !t.Check(len(ds) == len(fixtures.Expected), "%d decisions, want %d", len(ds), len(fixtures.Expected)) {
					return
				}
				for i, c := range fixtures.Expected {
					var d Decision
					_ = json.Unmarshal(mustJSON(ds[i]), &d)
					t.Check(d.Decision == c.Want.Allow && has(d.Context.ReasonCodes, c.Want.Reason),
						"%s: %v %v, want %v %s", c.Name, d.Decision, d.Context.ReasonCodes, c.Want.Allow, c.Want.Reason)
					t.Check(d.Context.DecisionToken == "", "%s: simulation issued a decision token", c.Name)
				}
			}},
		{ID: "T-CON-04", Title: "번들 생성(M7): digest = sha256(정규 JSON), 대역 서명(stub-hs256) 아님", Target: tl,
			Refs: []string{"UT-06", "ZT-MGT-07", "ZT-PEP-10", "MS-6", "MS-30"}, Run: func(t *kit.T) {
				out := tool(t, []string{"build"}, map[string]any{"revision": fixtures.Revision, "engine": "opa", "content": fixtures.BundleContent()})
				t.ValidateJSON("data-model/bundle.v1.schema.json", mustJSON(out["bundle"]))
				dg := tool(t, []string{"digest"}, fixtures.BundleContent())
				b, _ := out["bundle"].(map[string]any)
				t.Check(b["digest"] == dg["digest"], "bundle digest %v, canonical digest %v", b["digest"], dg["digest"])
				t.Check(out["content"] == dg["canonical"], "bundle content is not the canonical JSON")
				sigs, _ := b["signatures"].([]any)
				for _, s := range sigs {
					m, _ := s.(map[string]any)
					t.Check(m["alg"] != "stub-hs256", "bundle signed with the stub algorithm")
				}
				sv, _ := b["source_versions"].(map[string]any)
				t.Check(sv["conformance-base"] == float64(1), "source_versions %v", sv)
			}},
		{ID: "T-CON-05", Title: "정책 모델·등급 규칙 없는 번들: C·S 자원은 인증 수준·기기와 상관없이 거부(DENY_NO_MODEL), 공개는 정책대로", Target: tl,
			Refs: []string{"정책모델 v0.2 6.2", "fail-closed", "가동 시험 4차 E5-b·E5-c"}, Run: func(t *kit.T) {
				content := fixtures.BundleContent()
				content["policy_set"].(map[string]any)["profile_chain"] = []any{}
				delete(content, "profiles")
				reqs := []any{
					fixtures.Request("bob", "salary", "read", true),   // C, loa1, no device
					fixtures.Request("frank", "salary", "read", true), // C, loa3, device not compliant
					fixtures.Request("carol", "salary", "read", true), // C, loa3, compliant device: still no model
					fixtures.Request("bob", "secret", "read", true),   // S, loa1
					fixtures.Request("bob", "public", "read", true),   // O
				}
				out := tool(t, []string{"simulate"}, map[string]any{"revision": "default:no-model@1", "content": content, "requests": reqs,
					"attributes": fixtures.Attributes(), "peps": fixtures.Peps()})
				ds, _ := out["decisions"].([]any)
				if !t.Check(len(ds) == len(reqs), "%d decisions, want %d", len(ds), len(reqs)) {
					return
				}
				for i := range 4 {
					var d Decision
					_ = json.Unmarshal(mustJSON(ds[i]), &d)
					t.Check(!d.Decision && has(d.Context.ReasonCodes, "DENY_NO_MODEL"), "request %d: %v %v, want DENY_NO_MODEL", i, d.Decision, d.Context.ReasonCodes)
				}
				var o Decision
				_ = json.Unmarshal(mustJSON(ds[4]), &o)
				t.Check(o.Decision, "O page: %v %v, want the policy's permit", o.Decision, o.Context.ReasonCodes)
			}},
	}
}
