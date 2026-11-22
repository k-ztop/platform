// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Policy engine client that evaluates requests at an external engine provider over gRPC.

package server

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/k-ztop/platform/runtime/providerkit"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
	accessv1 "github.com/k-ztop/spec/gen/go/ztop/access/v1"
	enginev1 "github.com/k-ztop/spec/gen/go/ztop/spi/engine/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
)

// SPIEngine evaluates an external policy at an engine provider (RT-21, slot engine.policy,
// ztop.spi.engine.v1.PolicyEngineService): the request goes as an AuthZEN request, the bundle
// names the policy (revision = policy name; the provider holds its own policy text).
type SPIEngine struct {
	Policy  string
	Client  enginev1.PolicyEngineServiceClient
	Timeout time.Duration
}

// Evaluate implements policy.Engine.
func (e *SPIEngine) Evaluate(ctx context.Context, input map[string]any) (policy.EngineDecision, error) {
	req := map[string]any{}
	for _, k := range []string{"subject", "resource", "action", "context"} {
		if v, ok := input[k]; ok {
			req[k] = v
		}
	}
	b, _ := json.Marshal(req)
	var pr accessv1.EvaluateRequest
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(b, &pr); err != nil {
		return policy.EngineDecision{}, err
	}
	t := e.Timeout
	if t == 0 {
		t = time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	res, err := e.Client.Evaluate(ctx, &enginev1.EvaluateRequest{Bundle: &enginev1.EngineBundle{Revision: e.Policy}, Requests: []*accessv1.EvaluateRequest{&pr}})
	if err != nil {
		return policy.EngineDecision{}, err
	}
	if len(res.GetDecisions()) != 1 {
		return policy.EngineDecision{}, errors.New("engine provider returned no decision")
	}
	d := res.GetDecisions()[0]
	out := policy.EngineDecision{Applicable: true, Allow: d.GetDecision(), ReasonCodes: d.GetContext().GetReasonCodes(), TTL: int(d.GetContext().GetTtl())}
	for _, o := range d.GetContext().GetObligations() {
		m := map[string]any{"type": o.GetType()}
		if o.GetParams() != nil {
			m["params"] = o.GetParams().AsMap()
		}
		out.Obligations = append(out.Obligations, m)
	}
	return out, nil
}

// SPIFactory builds SPIEngine for external type provider, one connection per endpoint, with
// the PDP's client certificate (providers accept only the core's certificate).
func SPIFactory(t providerkit.TLS) policy.EngineFactory {
	var mu sync.Mutex
	conns := map[string]*grpc.ClientConn{}
	return func(name string, c policy.ExternalConfig) (policy.Engine, error) {
		mu.Lock()
		defer mu.Unlock()
		key := c.Endpoint + "|" + c.ServerName
		conn, ok := conns[key]
		if !ok {
			tt := t
			tt.ServerName = c.ServerName
			var err error
			if conn, err = providerkit.Dial(c.Endpoint, tt); err != nil {
				return nil, err
			}
			conns[key] = conn
		}
		return &SPIEngine{Policy: name, Client: enginev1.NewPolicyEngineServiceClient(conn), Timeout: time.Duration(c.TimeoutMS) * time.Millisecond}, nil
	}
}
