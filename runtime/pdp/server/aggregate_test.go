// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-30
// Purpose: Tests for the aggregation of repeated permit decisions.

package server

import (
	"context"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/internal/cloudevents"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
)

func decReq(subject, resource, session string) map[string]any {
	return map[string]any{
		"subject":  map[string]any{"type": "user", "id": subject},
		"resource": map[string]any{"type": "web", "id": resource},
		"action":   map[string]any{"name": "read"},
		"context":  map[string]any{"session_id": session},
	}
}

// Repeated plain permits: the first in full, the rest counted into one more event; denials,
// conditional permits, trust exceptions and C·S grade one by one.
func TestDecisionAggregate(t *testing.T) {
	p := &Publisher{Publisher: cloudevents.New("", "default", "pdp", "t", nil, nil), Aggregate: time.Minute}
	permit := policy.Result{Allow: true, Grade: "O", ReasonCodes: []string{}}
	m := decisionMeta{id: "d", rev: "r1", pep: "pep-1", jti: "j1"}
	for range 5 {
		p.Decision(decReq("alice", "/a", "s1"), permit, m)
	}
	p.Decision(decReq("alice", "/a", "s2"), permit, m) // another session: its own
	p.Decision(decReq("bob", "/a", "s1"), policy.Result{Allow: false, Grade: "O", ReasonCodes: []string{"DENY_RISK"}}, m)
	p.Decision(decReq("bob", "/a", "s1"), policy.Result{Allow: false, Grade: "O", ReasonCodes: []string{"DENY_RISK"}}, m)
	p.Decision(decReq("carol", "/c", "s1"), policy.Result{Allow: true, Grade: "C"}, m)
	p.Decision(decReq("carol", "/c", "s1"), policy.Result{Allow: true, Grade: "C"}, m)
	p.Decision(decReq("dan", "/d", "s1"), policy.Result{Allow: true, Grade: "O", Obligations: []map[string]any{{"type": "watermark"}}}, m)
	p.Decision(decReq("dan", "/d", "s1"), policy.Result{Allow: true, Grade: "O", Obligations: []map[string]any{{"type": "watermark"}}}, m)
	p.Decision(decReq("erin", "/e", "s1"), policy.Result{Allow: true, Grade: "O", Exceptions: []string{"x"}}, m)
	p.Decision(decReq("erin", "/e", "s1"), policy.Result{Allow: true, Grade: "O", Exceptions: []string{"x"}}, m)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	p.Close(ctx)
	evs := p.Captured()
	// alice s1 first + alice s2 + 2 deny + 2 C + 2 conditional + 2 exception + the alice s1 sum
	if len(evs) != 11 {
		t.Fatalf("%d events, want 11", len(evs))
	}
	var sums []map[string]any
	for _, e := range evs {
		d := e["data"].(map[string]any)
		if a, ok := d["aggregate"].(map[string]any); ok {
			sums = append(sums, a)
			if _, jti := d["decision_token_jti"]; jti || e["decisionid"] != "d" || e["requestid"] != nil {
				t.Errorf("a sum carries one decision's ids: %v", e)
			}
			if d["actor"].(map[string]any)["id"] != "alice" || e["sessionid"] != "s1" || e["pepid"] != "pep-1" {
				t.Errorf("sum: %v", e)
			}
		}
	}
	if len(sums) != 1 || sums[0]["count"] != 4 || sums[0]["window_s"] != 60 {
		t.Fatalf("sums: %v", sums)
	}
}
