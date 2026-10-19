// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance cases for PEP Agent behavior when the PDP is unavailable (fail-safe and caching).

package cases

import (
	"net/http"
	"time"

	"github.com/k-ztop/platform/testkit/kit"
)

// The PEP Agent serves the same AuthZEN evaluation endpoint on its local address (KR-6, draft)
// and forwards to the PDP, caching permits for their ttl and applying Pep.spec.failsafe when the
// PDP cannot answer: deny, allow (never for C and S resources) or cache (a still valid cached
// decision, else deny). The fail-safe deny is decision=false with DENY_PDP_UNAVAILABLE.

type agentRun struct {
	pdp   *kit.FakePDP
	agent string
	stop  func()
}

func startAgent(t *kit.T, failsafe string) *agentRun {
	pdp, err := kit.StartFakePDP()
	if err != nil {
		t.Fatalf("fake PDP: %v", err)
	}
	url, stop, err := t.Env().Hooks.StartPEPAgent(kit.AgentOptions{PDP: pdp.URL, Failsafe: failsafe})
	if err != nil {
		pdp.Close()
		t.NotImplf("PEP Agent did not start: %v", err)
	}
	return &agentRun{pdp: pdp, agent: url, stop: func() { stop(); pdp.Close() }}
}

func (a *agentRun) ask(t *kit.T, resID, grade string) Decision {
	req := minimalRequest()
	res := map[string]any{"type": "web_page", "id": resID}
	if grade != "" {
		res["properties"] = map[string]any{"n2sf_grade": grade}
	}
	req["resource"] = res
	return a.askReq(t, req)
}

func (a *agentRun) askReq(t *kit.T, req map[string]any) Decision {
	start := time.Now()
	r := t.DoURL(a.agent+"/access/v1/evaluation", kit.TargetPEPAgent, kit.Req{Method: http.MethodPost, Body: req})
	if el := time.Since(start); el > 4*time.Second {
		t.Errorf("agent answered after %s; a dead PDP must not block the PEP", el)
	}
	t.ExpectStatus(r, 200)
	var d Decision
	r.JSON(t, &d)
	return d
}

func wantUnavailable(t *kit.T, d Decision, what string) {
	t.Check(!d.Decision && has(d.Context.ReasonCodes, "DENY_PDP_UNAVAILABLE"),
		"%s: got %v %v, want false DENY_PDP_UNAVAILABLE", what, d.Decision, d.Context.ReasonCodes)
}

func disconnectCases() []kit.Case {
	ag := kit.TargetPEPAgent
	refs := func(more ...string) []string {
		return append([]string{"UT-09", "ZT-PEP-11", "기초설계 4.7 failsafe"}, more...)
	}
	return []kit.Case{
		{ID: "T-DIS-01", Title: "PDP 정상: 에이전트가 PDP 결정을 그대로 전달", Target: ag, Refs: refs("UT-02"), Run: func(t *kit.T) {
			a := startAgent(t, "deny")
			defer a.stop()
			d := a.ask(t, "/a", "O")
			t.Check(d.Decision && has(d.Context.ReasonCodes, "ALLOW_POLICY"), "got %v %v", d.Decision, d.Context.ReasonCodes)
			t.Check(a.pdp.Calls.Load() == 1, "PDP calls %d, want 1", a.pdp.Calls.Load())
		}},
		{ID: "T-DIS-02", Title: "PDP 단절 + failsafe deny → DENY_PDP_UNAVAILABLE", Target: ag, Refs: refs(), Run: func(t *kit.T) {
			a := startAgent(t, "deny")
			defer a.stop()
			a.pdp.Down()
			wantUnavailable(t, a.ask(t, "/a", "O"), "PDP down")
		}},
		{ID: "T-DIS-03", Title: "PDP 단절 + failsafe cache → ttl 안의 캐시 허용만 재사용", Target: ag, Refs: refs("ZT-PEP-03"), Run: func(t *kit.T) {
			a := startAgent(t, "cache")
			defer a.stop()
			t.Check(a.ask(t, "/cached", "O").Decision, "first permit")
			a.pdp.Down()
			t.Check(a.ask(t, "/cached", "O").Decision, "cached permit was not reused while the PDP is down")
			wantUnavailable(t, a.ask(t, "/never-seen", "O"), "no cache entry")
		}},
		{ID: "T-DIS-04", Title: "failsafe allow라도 C·S 등급 자원은 거부", Target: ag, Refs: refs("N2SF"), Run: func(t *kit.T) {
			a := startAgent(t, "allow")
			defer a.stop()
			a.pdp.Down()
			t.Check(a.ask(t, "/open", "O").Decision, "O grade with failsafe allow was denied")
			wantUnavailable(t, a.ask(t, "/sensitive", "S"), "S grade")
			wantUnavailable(t, a.ask(t, "/classified", "C"), "C grade")
		}},
		{ID: "T-DIS-05", Title: "PDP 500 오류도 단절과 같이 처리", Target: ag, Refs: refs(), Run: func(t *kit.T) {
			a := startAgent(t, "deny")
			defer a.stop()
			a.pdp.Set("error", 300, false)
			wantUnavailable(t, a.ask(t, "/a", "O"), "PDP 500")
		}},
		{ID: "T-DIS-06", Title: "PDP 응답 지연 → 제한 시간 안에 failsafe 적용", Target: ag, Refs: refs("D40"), Run: func(t *kit.T) {
			a := startAgent(t, "deny")
			defer a.stop()
			a.pdp.Set("slow", 300, false)
			wantUnavailable(t, a.ask(t, "/a", "O"), "PDP slow")
		}},
		{ID: "T-DIS-07", Title: "PDP 복구 뒤 다시 PDP 결정 사용", Target: ag, Refs: refs(), Run: func(t *kit.T) {
			a := startAgent(t, "deny")
			defer a.stop()
			a.pdp.Down()
			wantUnavailable(t, a.ask(t, "/a", "O"), "PDP down")
			if err := a.pdp.Up(); err != nil {
				t.Fatalf("restart fake PDP: %v", err)
			}
			var d Decision
			for i := 0; i < 50; i++ { // the agent may back off before retrying
				d = a.ask(t, "/b", "O")
				if d.Decision {
					break
				}
				time.Sleep(200 * time.Millisecond)
			}
			t.Check(d.Decision, "agent still applies failsafe after the PDP came back")
		}},
		{ID: "T-DIS-08", Title: "ttl 0 결정(거부·step_up)은 캐시하지 않음", Target: ag, Refs: refs("기초설계 3.1 ttl"), Run: func(t *kit.T) {
			a := startAgent(t, "cache")
			defer a.stop()
			a.pdp.Set("ok", 0, false) // permit with ttl 0: must not be cached
			a.ask(t, "/zero", "O")
			a.ask(t, "/zero", "O")
			t.Check(a.pdp.Calls.Load() == 2, "PDP calls %d, want 2 (ttl 0 is not cached)", a.pdp.Calls.Load())
			a.pdp.Down()
			wantUnavailable(t, a.ask(t, "/zero", "O"), "ttl 0 entry")
		}},
	}
}
