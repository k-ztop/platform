// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance cases for the NIST SP 1800-35 scenario table against the PDP and policy model.

package cases

import (
	"encoding/json"
	"time"

	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
)

// NIST SP 1800-35 scenario table (policy model design v0.2 8.5). B-1, B-8, F-1~F-5 and B-7 run
// against a PDP (or PEP Agent) with the conformance fixture; C-4, C-6 and H-6 need the policy
// model (restricted access, KR-35) and run through the policy tool with the model fixture.
// PB-6 is T-NST-05; PB-4 (session end on F-1~F-4) is the response engine's (runtime/pip).

// nistRequest is a fixture request for an ad-hoc subject: the risk the PDP sees then comes
// only from what the case pushed to the PIP, never from the fixture seed.
func nistRequest(subjectID, session string) map[string]any {
	req := fixtures.Request("bob", "public", "read", true) // O page, loa1 is enough
	s := req["subject"].(map[string]any)
	s["id"] = subjectID
	req["context"].(map[string]any)["session_id"] = session
	return req
}

// pushRisk sends a CAEP risk-level-change for a subject to the PIP.
func pushRisk(t *kit.T, e ssfEnv, subjectID, level string) {
	c := e.set(func(c map[string]any) {
		c["sub_id"] = map[string]any{"format": "opaque", "id": subjectID}
		c["events"] = map[string]any{"https://schemas.openid.net/secevent/caep/event-type/risk-level-change": map[string]any{
			"event_timestamp": time.Now().Unix(), "principal": "USER", "current_level": level}}
	})
	t.ExpectStatus(push(t, e.signer.Sign(c, map[string]any{"typ": "secevent+jwt"})), 202)
}

// needPIP skips a PDP case that also needs the PIP behind that PDP and a transmitter hook.
func needPIP(t *kit.T) {
	if t.Env().Targets[kit.TargetPIP] == "" || t.Env().Hooks.RegisterTransmitter == nil {
		t.Skipf("needs the PIP the PDP reads (Targets[pip]) and a RegisterTransmitter hook")
	}
}

func nistCases() []kit.Case {
	pdp, ag := kit.TargetPDP, kit.TargetPEPAgent
	refs := func(more ...string) []string {
		return append([]string{"NIST SP 1800-35", "정책모델 설계 8.5"}, more...)
	}
	tl := kit.TargetTool
	model := func(t *kit.T, reqs ...map[string]any) []Decision {
		var in []any
		for _, r := range reqs {
			in = append(in, r)
		}
		out := tool(t, []string{"simulate"}, map[string]any{"revision": fixtures.ModelRevision, "content": fixtures.ModelBundleContent(),
			"requests": in, "attributes": fixtures.ModelAttributes(), "peps": fixtures.ModelPeps()})
		raw, _ := out["decisions"].([]any)
		ds := make([]Decision, len(raw))
		for i, d := range raw {
			_ = json.Unmarshal(mustJSON(d), &ds[i])
		}
		if !t.Check(len(ds) == len(reqs), "%d decisions, want %d", len(ds), len(reqs)) {
			t.Fatalf("simulate")
		}
		return ds
	}
	restricted := func(t *kit.T, what string, d Decision) {
		t.Check(d.Decision && d.Context.Result == "permit_conditional" && has(d.Context.ReasonCodes, "ALLOW_RESTRICTED") &&
			has(d.ObligationTypes(), "download_block"), "%s: %v %s %v %v, want permit_conditional ALLOW_RESTRICTED with download_block",
			what, d.Decision, d.Context.Result, d.Context.ReasonCodes, d.ObligationTypes())
	}
	denied := func(t *kit.T, what, code string, d Decision) {
		t.Check(!d.Decision && has(d.Context.ReasonCodes, code), "%s: %v %v, want %s", what, d.Decision, d.Context.ReasonCodes, code)
	}
	return []kit.Case{
		{ID: "T-NST-07", Title: "C-6 개인 기기(BYOD): 제한 강제 가능한 PEP면 조건부 허용(제한), 아니면·다른 작업이면 거부", Target: tl,
			Refs: refs("C-6", "KR-35", "D127"), Run: func(t *kit.T) {
				ds := model(t,
					fixtures.ModelRequest("u-byod", "S", "read", "internal", fixtures.ModelPEP),
					fixtures.ModelRequest("u-byod", "S", "read", "internal", fixtures.LimitedPEP),
					fixtures.ModelRequest("u-byod", "S", "download", "internal", fixtures.ModelPEP),
					fixtures.ModelRequest("u-good", "S", "read", "internal", fixtures.ModelPEP))
				restricted(t, "BYOD read", ds[0])
				denied(t, "BYOD read, PEP cannot restrict", "DENY_DEVICE", ds[1])
				denied(t, "BYOD download", "DENY_DEVICE", ds[2])
				t.Check(ds[3].Decision && !has(ds[3].Context.ReasonCodes, "ALLOW_RESTRICTED"), "managed device: %v %v, want a plain permit", ds[3].Decision, ds[3].Context.ReasonCodes)
			}},
		{ID: "T-NST-08", Title: "H-6 높은 등급 + 원격: 조회는 조건부 허용(내려받기 차단), 내려받기는 거부", Target: tl,
			Refs: refs("H-6", "KR-35", "D127"), Run: func(t *kit.T) {
				ds := model(t,
					fixtures.ModelRequest("u-good", "C", "read", "internet", fixtures.ModelPEP),
					fixtures.ModelRequest("u-good", "C", "download", "internet", fixtures.ModelPEP),
					fixtures.ModelRequest("u-good", "C", "read", "internal", fixtures.ModelPEP))
				restricted(t, "remote read", ds[0])
				denied(t, "remote download", "DENY_NETWORK", ds[1])
				t.Check(ds[2].Decision && !has(ds[2].Context.ReasonCodes, "ALLOW_RESTRICTED"), "internal read: %v %v, want a plain permit", ds[2].Decision, ds[2].Context.ReasonCodes)
			}},
		{ID: "T-NST-09", Title: "C-4 기기 미준수(C 등급): 거부(DENY_DEVICE), 제한 접근·추가 인증으로 풀리지 않음", Target: tl,
			Refs: refs("C-4", "M-4", "KR-35"), Run: func(t *kit.T) {
				ds := model(t,
					fixtures.ModelRequest("u-noncompliant", "C", "read", "internal", fixtures.ModelPEP),
					fixtures.ModelRequest("u-byod", "C", "read", "internal", fixtures.ModelPEP))
				denied(t, "non-compliant on C", "DENY_DEVICE", ds[0])
				denied(t, "personal device on C", "DENY_DEVICE", ds[1])
				t.Check(!has(ds[0].ObligationTypes(), "step_up"), "C-4 must not ask for step-up: %v", ds[0].ObligationTypes())
			}},
		{ID: "T-NST-01", Title: "B-1·D-1 인증 성공 + 허용 정책 → 허가 (C·S 자원, 기기 조건은 P-6 뒤)", Target: pdp, Fixture: true,
			Refs: refs("B-1", "D-1"), Run: func(t *kit.T) {
				_, d := evaluate(t, fixtures.Request("carol", "secret", "read", true))
				t.Check(d.Decision && has(d.Context.ReasonCodes, "ALLOW_POLICY"), "got %v %v, want permit", d.Decision, d.Context.ReasonCodes)
				t.Check(d.Context.TTL != nil && *d.Context.TTL > 0, "permit without ttl")
			}},
		{ID: "T-NST-02", Title: "B-8·D-8 세션 중 민감 자원 요청 → 추가 인증 요청", Target: pdp, Fixture: true,
			Refs: refs("B-8", "D-8", "N2SF SN-8"), Run: func(t *kit.T) {
				_, d := evaluate(t, fixtures.Request("alice", "public", "read", true))
				t.Check(d.Decision, "O page in the session: %v", d.Context.ReasonCodes)
				_, d = evaluate(t, fixtures.Request("alice", "secret", "read", true))
				t.Check(!d.Decision && has(d.Context.ReasonCodes, "STEP_UP_REQUIRED") && has(d.ObligationTypes(), "step_up"),
					"sensitive page in the same session: %v %v, want step-up", d.Decision, d.Context.ReasonCodes)
			}},
		{ID: "T-NST-03", Title: "F-1~F-4 진행 중 위험 상승(CAEP risk-level-change HIGH) → 다음 판단 거부", Target: pdp, Fixture: true,
			Refs: refs("F-1", "F-4", "KF-PIP-13"), Run: func(t *kit.T) {
				needPIP(t)
				e := ssfSetup(t, true)
				id := "u-nst-" + kit.NewRequestID()[:8]
				_, d := evaluate(t, nistRequest(id, "s-nst-3"))
				t.Check(d.Decision, "before the signal: %v", d.Context.ReasonCodes)
				pushRisk(t, e, id, "HIGH")
				_, d = evaluate(t, nistRequest(id, "s-nst-3"))
				t.Check(!d.Decision && has(d.Context.ReasonCodes, "DENY_RISK"), "after HIGH: %v %v, want DENY_RISK", d.Decision, d.Context.ReasonCodes)
			}},
		{ID: "T-NST-04", Title: "F-5 위험 회복(risk-level-change LOW) 후 재요청 → 허가", Target: pdp, Fixture: true,
			Refs: refs("F-5", "KF-PIP-13"), Run: func(t *kit.T) {
				needPIP(t)
				e := ssfSetup(t, true)
				id := "u-nst-" + kit.NewRequestID()[:8]
				pushRisk(t, e, id, "HIGH")
				_, d := evaluate(t, nistRequest(id, "s-nst-4"))
				t.Check(!d.Decision, "while HIGH: %v", d.Context.ReasonCodes)
				pushRisk(t, e, id, "LOW")
				_, d = evaluate(t, nistRequest(id, "s-nst-4"))
				t.Check(d.Decision, "after LOW: %v %v, want permit", d.Decision, d.Context.ReasonCodes)
			}},
		{ID: "T-NST-05", Title: "F-14~F-17 의심 기기 격리(quarantine_device) → 캐시된 허가도 이후 거부", Target: ag,
			Refs: refs("F-14", "F-17", "PB-6", "KR-11"), Run: func(t *kit.T) {
				r := startF5(t)
				defer r.stop()
				req := minimalRequest()
				req["subject"].(map[string]any)["properties"].(map[string]any)["device_id"] = "d-nst-5"
				a := &agentRun{pdp: r.pdp, agent: r.agent}
				d := a.askReq(t, req)
				t.Check(d.Decision, "before quarantine: %v", d.Context.ReasonCodes)
				id := r.f5.Command("quarantine_device", "device", "d-nst-5", time.Minute)
				waitAck(t, r.f5, id, 1)
				d = a.askReq(t, req)
				t.Check(!d.Decision && has(d.Context.ReasonCodes, "DENY_BLOCKED"), "after quarantine: %v %v, want DENY_BLOCKED", d.Decision, d.Context.ReasonCodes)
			}},
		{ID: "T-NST-06", Title: "B-7·D-7 업무 단계 동안만: 짧은 ttl 허가는 만료 뒤 PDP가 다시 판단", Target: ag,
			Refs: refs("B-7", "D-7", "ZT-PEP-03"), Run: func(t *kit.T) {
				a := startAgent(t, "deny")
				defer a.stop()
				a.pdp.Set("ok", 1, false)
				a.ask(t, "/nst/task", "O")
				before := a.pdp.Calls.Load()
				a.ask(t, "/nst/task", "O")
				t.Check(a.pdp.Calls.Load() == before, "permit was not cached inside its ttl")
				time.Sleep(1100 * time.Millisecond)
				a.ask(t, "/nst/task", "O")
				t.Check(a.pdp.Calls.Load() == before+1, "expired permit still served from the cache")
			}},
	}
}
