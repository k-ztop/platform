// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance cases for the PEP Agent F5 Connect client against a fake provider.

package cases

import (
	"strings"
	"time"

	"github.com/k-ztop/platform/testkit/kit"
)

// F5 Connect client of the PEP Agent (REST binding, D67) against a fake provider. The agent
// enrolls with the one-time token, reports Status on the configured heartbeat, follows the
// config (ETag) and carries out commands with acks (TTA-2 5.7.3 draft rules: command_id
// idempotency, expiry, per-PEP order).

type f5Run struct {
	f5    *kit.FakeF5
	pdp   *kit.FakePDP
	agent string
	stop  func()
}

func startF5(t *kit.T) *f5Run {
	f5, err := kit.StartFakeF5(t.Env().Spec)
	if err != nil {
		t.Fatalf("fake F5: %v", err)
	}
	pdp, err := kit.StartFakePDP()
	if err != nil {
		f5.Close()
		t.Fatalf("fake PDP: %v", err)
	}
	url, stop, err := t.Env().Hooks.StartPEPAgent(kit.AgentOptions{PDP: pdp.URL, Failsafe: "deny", F5: f5.URL, EnrollToken: f5.Token})
	if err != nil {
		f5.Close()
		pdp.Close()
		t.NotImplf("PEP Agent did not start with F5: %v", err)
	}
	r := &f5Run{f5: f5, pdp: pdp, agent: url, stop: func() { stop(); f5.Close(); pdp.Close() }}
	if !kit.WaitFor(5*time.Second, func() bool { return len(f5.Hellos()) > 0 }) {
		r.stop()
		t.NotImplf("agent did not register with the F5 provider")
	}
	return r
}

func (r *f5Run) problems(t *kit.T) {
	for _, p := range r.f5.Problems() {
		t.Errorf("agent body does not match the spec: %s", p)
	}
}

// askAs sends one decision request for subject/session through the agent.
func (r *f5Run) askAs(t *kit.T, subject, session string) Decision {
	a := &agentRun{pdp: r.pdp, agent: r.agent}
	req := minimalRequest()
	req["subject"].(map[string]any)["id"] = subject
	req["context"].(map[string]any)["session_id"] = session
	return a.askReq(t, req)
}

func waitAck(t *kit.T, f5 *kit.FakeF5, id string, n int) []map[string]any {
	if !kit.WaitFor(5*time.Second, func() bool { return len(f5.Acks(id)) >= n }) {
		t.Fatalf("no ack for command %s within 5 s", id)
	}
	return f5.Acks(id)
}

func f5Cases() []kit.Case {
	ag := kit.TargetPEPAgent
	refs := func(more ...string) []string { return append([]string{"UT-02", "D67"}, more...) }
	return []kit.Case{
		{ID: "T-CNX-01", Title: "등록: 1회용 토큰은 헤더로만, Hello 형식·능력 보고", Target: ag, Refs: refs("ZT-PEP-08", "IT-01"), Run: func(t *kit.T) {
			r := startF5(t)
			defer r.stop()
			h := r.f5.Hellos()[0]
			for _, k := range []string{"token", "enrollment_token", "password"} {
				t.Check(h[k] == nil, "secret %q in the Hello body", k)
			}
			caps, _ := h["capabilities"].([]any)
			var s []string
			for _, c := range caps {
				if v, ok := c.(string); ok {
					s = append(s, v)
				}
			}
			for _, c := range []string{"revoke_session", "reevaluate", "block_subject"} {
				t.Check(has(s, c), "capabilities %v lack %s", s, c)
			}
			r.problems(t)
		}},
		{ID: "T-CNX-02", Title: "상태 보고: 설정 주기(1초)대로 Status, 명세 형식", Target: ag, Refs: refs("ZT-PEP-09"), Run: func(t *kit.T) {
			r := startF5(t)
			defer r.stop()
			if !kit.WaitFor(5*time.Second, func() bool { return len(r.f5.Statuses()) >= 3 }) {
				t.Fatalf("%d Status reports in 5 s, want 3 (heartbeat 1 s)", len(r.f5.Statuses()))
			}
			r.problems(t)
		}},
		{ID: "T-CNX-03", Title: "설정 변경(failsafe deny→allow)을 ETag로 받아 적용", Target: ag, Refs: refs("ZT-PEP-11", "기초설계 4.7 failsafe"), Run: func(t *kit.T) {
			r := startF5(t)
			defer r.stop()
			r.f5.SetConfig("failsafe", "allow")
			r.pdp.Down()
			ok := kit.WaitFor(5*time.Second, func() bool {
				return r.askAs(t, "u-config", "s-config").Decision
			})
			t.Check(ok, "failsafe allow from the F5 config was not applied")
		}},
		{ID: "T-CNX-04", Title: "명령 revoke_session: 그 세션을 끝냄 - 캐시 삭제, 그 세션 요청은 DENY_BLOCKED, 다른 세션은 그대로", Target: ag, Refs: refs("ZT-PEP-12", "ZT-PEP-16", "UT-05", "정책모델 v0.2 RR-6"), Run: func(t *kit.T) {
			r := startF5(t)
			defer r.stop()
			r.askAs(t, "u-rev", "s-rev")
			r.askAs(t, "u-rev", "s-rev-2")
			before := r.pdp.Calls.Load()
			r.askAs(t, "u-rev", "s-rev")
			t.Check(r.pdp.Calls.Load() == before, "permit was not cached")
			id := r.f5.Command("revoke_session", "session", "s-rev", time.Minute)
			acks := waitAck(t, r.f5, id, 1)
			t.Check(acks[0]["result"] == "applied", "ack %v, want applied", acks[0]["result"])
			d := r.askAs(t, "u-rev", "s-rev")
			t.Check(!d.Decision && has(d.Context.ReasonCodes, "DENY_BLOCKED"), "revoked session: %v %v, want false DENY_BLOCKED", d.Decision, d.Context.ReasonCodes)
			d = r.askAs(t, "u-rev", "s-rev-2")
			t.Check(d.Decision && r.pdp.Calls.Load() == before, "another session of the user was affected")
			r.problems(t)
		}},
		{ID: "T-CNX-05", Title: "명령 block_subject: 그 주체는 PDP를 묻지 않고 거부(DENY_BLOCKED)", Target: ag, Refs: refs("ZT-PEP-13", "KR-11"), Run: func(t *kit.T) {
			r := startF5(t)
			defer r.stop()
			id := r.f5.Command("block_subject", "user", "u-blocked", time.Minute)
			waitAck(t, r.f5, id, 1)
			before := r.pdp.Calls.Load()
			d := r.askAs(t, "u-blocked", "s-b")
			t.Check(!d.Decision && has(d.Context.ReasonCodes, "DENY_BLOCKED"), "got %v %v, want false DENY_BLOCKED", d.Decision, d.Context.ReasonCodes)
			t.Check(r.pdp.Calls.Load() == before, "blocked subject was sent to the PDP")
			t.Check(r.askAs(t, "u-other", "s-o").Decision, "another subject was blocked too")
		}},
		{ID: "T-CNX-06", Title: "만료된 명령은 실행하지 않고 expired 응답", Target: ag, Refs: refs("TTA-2 5.7.3"), Run: func(t *kit.T) {
			r := startF5(t)
			defer r.stop()
			id := r.f5.Command("block_subject", "user", "u-late", -time.Minute)
			acks := waitAck(t, r.f5, id, 1)
			t.Check(acks[0]["result"] == "expired", "ack %v, want expired", acks[0]["result"])
			t.Check(r.askAs(t, "u-late", "s-l").Decision, "expired block was applied")
		}},
		{ID: "T-CNX-07", Title: "같은 command_id 재전달은 duplicate 응답(다시 실행 안 함)", Target: ag, Refs: refs("TTA-2 5.7.3"), Run: func(t *kit.T) {
			r := startF5(t)
			defer r.stop()
			id := r.f5.Command("revoke_session", "session", "s-dup", time.Minute)
			waitAck(t, r.f5, id, 1)
			r.f5.Redeliver(id)
			acks := waitAck(t, r.f5, id, 2)
			t.Check(acks[1]["result"] == "duplicate", "second ack %v, want duplicate", acks[1]["result"])
		}},
		{ID: "T-CNX-08", Title: "상태 보고에 마지막 명령 순번(last_command_seq)이 올라감", Target: ag, Refs: refs("TTA-2 5.7.3 재동기화"), Run: func(t *kit.T) {
			r := startF5(t)
			defer r.stop()
			id := r.f5.Command("revoke_session", "session", "s-seq", time.Minute)
			waitAck(t, r.f5, id, 1)
			ok := kit.WaitFor(5*time.Second, func() bool {
				st := r.f5.Statuses()
				if len(st) == 0 {
					return false
				}
				n, _ := st[len(st)-1]["last_command_seq"].(float64)
				return n >= 1
			})
			t.Check(ok, "Status never reported last_command_seq >= 1")
			t.Check(!strings.Contains(strings.Join(r.f5.Problems(), " "), "pep_status"), "status bodies off spec: %v", r.f5.Problems())
		}},
		{ID: "T-CNX-09", Title: "명령 reevaluate(대상 user): 그 사용자의 모든 세션 캐시를 지워 다음 요청에서 재평가, 세션은 유지", Target: ag, Refs: refs("KF-PIP-13", "KR-17", "정책모델 v0.2 RR-6a"), Run: func(t *kit.T) {
			r := startF5(t)
			defer r.stop()
			r.askAs(t, "u-sig", "s-sig-1")
			r.askAs(t, "u-sig", "s-sig-2")
			r.askAs(t, "u-other", "s-other")
			before := r.pdp.Calls.Load()
			id := r.f5.Command("reevaluate", "user", "u-sig", time.Minute)
			acks := waitAck(t, r.f5, id, 1)
			t.Check(acks[0]["result"] == "applied", "ack %v, want applied", acks[0]["result"])
			d := r.askAs(t, "u-sig", "s-sig-1")
			t.Check(d.Decision, "re-evaluated session was denied: %v", d.Context.ReasonCodes)
			r.askAs(t, "u-sig", "s-sig-2")
			t.Check(r.pdp.Calls.Load() == before+2, "PDP calls %d, want 2: every session of the user re-evaluated", r.pdp.Calls.Load()-before)
			r.askAs(t, "u-other", "s-other")
			t.Check(r.pdp.Calls.Load() == before+2, "another user's cached decision was dropped")
		}},
	}
}
