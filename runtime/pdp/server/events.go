// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Publishes decision events for each PDP decision.

package server

import (
	"context"
	"sync"
	"time"

	"github.com/k-ztop/platform/runtime/internal/cloudevents"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
)

// Publisher writes kr.ztop.decision.v1 events. Aggregate > 0 sums repeated plain
// permits per window (aggregate.go); 0 writes every decision.
type Publisher struct {
	*cloudevents.Publisher
	Aggregate time.Duration

	once sync.Once
	agg  *aggregator
}

// Close writes the open windows, then flushes the queue.
func (p *Publisher) Close(ctx context.Context) {
	if p.agg != nil {
		p.agg.close()
	}
	p.Publisher.Close(ctx)
}

type decisionMeta struct {
	id, rev, pep, requestID, jti string
	latency                      time.Duration
}

func newUUIDv7() string { return cloudevents.NewUUIDv7() }

// Decision queues one decision event. Only the request summary (types, ids, action, context
// keys without values that may be personal) goes into the event; pii masking of properties
// is added with the masking key (ztop-crypto).
func (p *Publisher) Decision(req map[string]any, res policy.Result, m decisionMeta) {
	if p == nil || p.Publisher == nil {
		return
	}
	outcome, severity := "allow", "info"
	if !res.Allow {
		outcome, severity = "deny", "low"
	}
	obl := make([]any, 0, len(res.Obligations))
	for _, o := range res.Obligations {
		obl = append(obl, o)
	}
	sub := map[string]any{"type": str(path(req, "subject", "type")), "id": str(path(req, "subject", "id"))}
	resc := map[string]any{"type": str(path(req, "resource", "type")), "id": str(path(req, "resource", "id"))}
	act := str(path(req, "action", "name"))
	data := map[string]any{
		"tenant_id": p.Tenant, "actor": sub, "target": resc, "action": act,
		"outcome": outcome, "reason_codes": res.ReasonCodes, "severity": severity, "n2sf_grade": res.Grade,
		"request":  map[string]any{"subject": sub, "resource": resc, "action": act},
		"decision": res.Allow, "obligations": obl, "latency_us": m.latency.Microseconds(), "trigger": "initial",
	}
	if m.jti != "" {
		data["decision_token_jti"] = m.jti
	}
	if len(res.Exceptions) > 0 {
		data["trust_exceptions"] = res.Exceptions
	}
	data["result"] = res.Outcome()
	if res.Model != "" { // policy model decision: where it landed and each formula step
		data["model"] = map[string]any{"name": res.Model, "model_version": res.ModelVersion}
		data["site"] = res.Site
		data["matrix_cell"] = map[string]any{"subject_classes": res.Classes, "level": res.Level}
		stages := make([]any, 0, len(res.Stages))
		for _, st := range res.Stages {
			e := map[string]any{"stage": st.Name, "passed": st.Passed}
			if len(st.Reasons) > 0 {
				e["reason_codes"] = st.Reasons
			}
			stages = append(stages, e)
		}
		data["stages"] = stages
	}
	ext := map[string]string{
		"subject": str(path(req, "resource", "id")), "requestid": m.requestID,
		"sessionid": str(path(req, "context", "session_id")), "decisionid": m.id,
		"policyrev": m.rev, "pepid": m.pep,
	}
	if p.Aggregate > 0 && aggregable(data) {
		p.once.Do(func() {
			p.agg = newAggregator(p.Aggregate, func(d map[string]any, x map[string]string) { p.Publish(p.Event("decision", d, x)) })
		})
		if p.agg.add(data, ext) {
			return
		}
	}
	p.Publish(p.Event("decision", data, ext))
}
