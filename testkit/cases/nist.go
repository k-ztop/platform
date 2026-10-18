package cases

import (
	"time"

	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
)

// NIST SP 1800-35 scenario table (policy model design v0.1 8.5): the rows the current runtime
// can already decide. Rows that need the policy model (restricted access C-6/H-6, DENY_DEVICE
// C-4, response playbooks PB-4/PB-6) are added with it.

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
	return []kit.Case{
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
