// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for the external policy engine client against a fake provider.

package server

import (
	"context"
	"net"
	"testing"

	accessv1 "github.com/k-ztop/spec/gen/go/ztop/access/v1"
	enginev1 "github.com/k-ztop/spec/gen/go/ztop/spi/engine/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/structpb"
)

type fakeEngine struct {
	enginev1.UnimplementedPolicyEngineServiceServer
	gotPolicy string
}

func (f *fakeEngine) Evaluate(_ context.Context, in *enginev1.EvaluateRequest) (*enginev1.EvaluateResponse, error) {
	f.gotPolicy = in.GetBundle().GetRevision()
	allow := in.GetRequests()[0].GetAction().GetName() == "read"
	params, _ := structpb.NewStruct(map[string]any{"text": "x"})
	return &enginev1.EvaluateResponse{Decisions: []*accessv1.EvaluateResponse{{Decision: allow, Context: &accessv1.DecisionContext{
		ReasonCodes: []string{"ALLOW_POLICY"}, Ttl: 60, Obligations: []*accessv1.Obligation{{Type: "watermark", Params: params}}}}}}, nil
}

// RT-21: the SPI engine client sends the request to an engine provider and maps its decision.
func TestSPIEngine(t *testing.T) {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer()
	fe := &fakeEngine{}
	enginev1.RegisterPolicyEngineServiceServer(gs, fe)
	go func() { _ = gs.Serve(ln) }()
	defer gs.Stop()
	conn, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	e := &SPIEngine{Policy: "cedar-hr", Client: enginev1.NewPolicyEngineServiceClient(conn)}
	in := map[string]any{"subject": map[string]any{"type": "user", "id": "u-1"}, "resource": map[string]any{"type": "doc", "id": "d"},
		"action": map[string]any{"name": "read"}, "attributes": map[string]any{"risk.score": 1}}
	d, err := e.Evaluate(context.Background(), in)
	if err != nil || !d.Allow || !d.Applicable || d.TTL != 60 || d.Obligations[0]["params"].(map[string]any)["text"] != "x" || fe.gotPolicy != "cedar-hr" {
		t.Fatalf("engine: %+v %v %s", d, err, fe.gotPolicy)
	}
}
