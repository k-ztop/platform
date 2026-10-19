// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance cases for event envelope validation and event publishing.

package cases

import (
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/k-ztop/platform/testkit/kit"
)

var evSeq atomic.Int64

// decisionEvent is a valid kr.ztop.decision.v1 event from the testkit's own source.
func decisionEvent() map[string]any {
	n := evSeq.Add(1)
	return map[string]any{
		"specversion": "1.0", "id": kit.UUIDv7(), "source": "/ztop/default/testkit/tk-0",
		"type": "kr.ztop.decision.v1", "time": time.Now().UTC().Format(time.RFC3339Nano),
		"datacontenttype": "application/json",
		"dataschema":      kit.IDBase + "events/decision.v1.schema.json",
		"tenantid":        "default", "sequence": fmt.Sprintf("%020d", n), "subject": "/demo/public",
		"requestid": kit.NewRequestID(), "decisionid": kit.UUIDv7(), "policyrev": "default:conformance@1",
		"pepid": "pep-testkit",
		"data": map[string]any{
			"tenant_id": "default", "actor": map[string]any{"type": "user", "id": "u-alice"},
			"target": map[string]any{"type": "web_page", "id": "/demo/public"}, "action": "read",
			"outcome": "allow", "reason_codes": []any{"ALLOW_POLICY"}, "severity": "info",
			"decision": true, "latency_us": 500, "trigger": "initial",
			"request": map[string]any{
				"subject":  map[string]any{"type": "user", "id": "u-alice"},
				"resource": map[string]any{"type": "web_page", "id": "/demo/public"},
				"action":   "read",
			},
		},
	}
}

type publishResp struct {
	Accepted int `json:"accepted"`
	Rejected []struct {
		ID      string         `json:"id"`
		Problem map[string]any `json:"problem"`
	} `json:"rejected"`
}

func publish(t *kit.T, events ...map[string]any) publishResp {
	batch := make([]any, len(events))
	for i, e := range events {
		batch[i] = e
	}
	r := t.Do(kit.TargetEvents, kit.Req{Method: http.MethodPost, Path: "/events/v1", Body: batch,
		ContentType: "application/cloudevents-batch+json"})
	t.ExpectStatus(r, 200)
	t.ValidateJSON("api/runtime/schemas/publish_events_response.v1.schema.json", r.Body)
	var out publishResp
	r.JSON(t, &out)
	return out
}

func eventCases() []kit.Case {
	ev := kit.TargetEvents
	return []kit.Case{
		{ID: "T-EVT-01", Title: "F3 묶음 접수: 정상 이벤트 accepted", Target: ev,
			Refs: []string{"UT-08", "ZT-EVT-01", "기초설계 5.1"}, Run: func(t *kit.T) {
				e := decisionEvent()
				t.ValidateJSON("events/rules.v1.schema.json", mustJSON(e))
				out := publish(t, e, decisionEvent())
				t.Check(out.Accepted == 2 && len(out.Rejected) == 0, "accepted %d rejected %d, want 2/0", out.Accepted, len(out.Rejected))
			}},
		{ID: "T-EVT-02", Title: "같은 id 재전송은 중복 제거하고 accepted로 셈", Target: ev,
			Refs: []string{"UT-08", "기초설계 3.0 멱등"}, Run: func(t *kit.T) {
				e := decisionEvent()
				publish(t, e)
				out := publish(t, e)
				t.Check(out.Accepted == 1 && len(out.Rejected) == 0, "re-send: accepted %d rejected %d, want 1/0", out.Accepted, len(out.Rejected))
			}},
		{ID: "T-EVT-03", Title: "형식이 틀린 이벤트만 거부, 나머지는 접수 (부분 접수 200)", Target: ev,
			Refs: []string{"UT-08", "UT-09", "D62"}, Run: func(t *kit.T) {
				bad := decisionEvent()
				bad["sequence"] = "42" // D62: 20-digit zero padded
				out := publish(t, decisionEvent(), bad)
				t.Check(out.Accepted == 1, "accepted %d, want 1", out.Accepted)
				if t.Check(len(out.Rejected) == 1, "rejected %d, want 1", len(out.Rejected)) {
					t.Check(out.Rejected[0].ID == bad["id"], "rejected id %q", out.Rejected[0].ID)
				}
			}},
		{ID: "T-EVT-04", Title: "결정 이벤트 필수 확장(decisionid·policyrev) 없으면 거부", Target: ev,
			Refs: []string{"UT-08", "TTA-4 5.3", "events/rules"}, Run: func(t *kit.T) {
				bad := decisionEvent()
				delete(bad, "decisionid")
				out := publish(t, bad)
				t.Check(out.Accepted == 0 && len(out.Rejected) == 1, "accepted %d rejected %d, want 0/1", out.Accepted, len(out.Rejected))
			}},
		{ID: "T-EVT-05", Title: "data가 dataschema에 맞지 않으면 거부", Target: ev,
			Refs: []string{"UT-08", "TTA-4 5.5"}, Run: func(t *kit.T) {
				bad := decisionEvent()
				bad["data"].(map[string]any)["outcome"] = "maybe"
				out := publish(t, bad)
				t.Check(len(out.Rejected) == 1, "rejected %d, want 1", len(out.Rejected))
			}},
		{ID: "T-EVT-06", Title: "빈 묶음 → 400 Problem Details", Target: ev,
			Refs: []string{"UT-09", "D35"}, Run: func(t *kit.T) {
				r := t.Do(ev, kit.Req{Method: http.MethodPost, Path: "/events/v1", Body: []any{},
					ContentType: "application/cloudevents-batch+json", Raw: true})
				t.ExpectProblem(r, 400, "invalid_request")
			}},
	}
}
