// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Syslog and other network listeners of the fake platform intake.

package fake

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"strconv"
	"strings"

	accessv1 "github.com/k-ztop/spec/gen/go/ztop/access/v1"
	"github.com/twmb/franz-go/pkg/kgo"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/structpb"
)

// ServeSyslog reads RFC 5425 frames ("LEN SP MSG", octet counting) from TCP or TLS connections;
// a line that does not start with a length is read as one newline-terminated message (RFC 6587).
func (p *Platform) ServeSyslog(l net.Listener, source string) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			if tc, ok := c.(*tls.Conn); ok {
				if err := tc.HandshakeContext(context.Background()); err != nil {
					return
				}
			}
			br := bufio.NewReader(c)
			for {
				msg, err := readFrame(br)
				if err != nil {
					return
				}
				if e, err := ParseSyslog(source, msg); err != nil {
					slog.Info("syslog dropped", "reason", Reason(err))
				} else if err := p.Accept(e); err != nil {
					slog.Info("syslog dropped", "reason", Reason(err))
				}
			}
		}()
	}
}

func readFrame(br *bufio.Reader) (string, error) {
	b, err := br.Peek(1)
	if err != nil {
		return "", err
	}
	if b[0] >= '1' && b[0] <= '9' {
		n, err := br.ReadString(' ')
		if err != nil {
			return "", err
		}
		size, err := strconv.Atoi(strings.TrimSpace(n))
		if err != nil || size <= 0 || size > 64<<10 {
			return "", errors.New("bad frame length")
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", err
		}
		return string(buf), nil
	}
	line, err := br.ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
}

// GRPC is the AccessService (P7).
type GRPC struct {
	accessv1.UnimplementedAccessServiceServer
	P *Platform
}

// Evaluate implements AccessService.Evaluate.
func (g GRPC) Evaluate(_ context.Context, in *accessv1.EvaluateRequest) (*accessv1.EvaluateResponse, error) {
	req := Request{
		Subject:  Entity{Type: in.GetSubject().GetType(), ID: in.GetSubject().GetId(), Properties: in.GetSubject().GetProperties().AsMap()},
		Resource: Entity{Type: in.GetResource().GetType(), ID: in.GetResource().GetId(), Properties: in.GetResource().GetProperties().AsMap()},
		Action:   Action{Name: in.GetAction().GetName()},
	}
	d := g.P.Decide(req)
	out := &accessv1.EvaluateResponse{Decision: d.Decision, Context: &accessv1.DecisionContext{
		DecisionId: d.Context.DecisionID, ReasonCodes: d.Context.ReasonCodes, PolicyRevision: d.Context.PolicyRevision,
		Ttl: ttl32(d.Context.TTL), Result: d.Context.Result}}
	for _, o := range d.Context.Obligations {
		b, _ := json.Marshal(o.Params)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		params, _ := structpb.NewStruct(m)
		out.Context.Obligations = append(out.Context.Obligations, &accessv1.Obligation{Type: o.Type, Params: params})
	}
	return out, nil
}

// ServeGRPC serves AccessService on l.
func (p *Platform) ServeGRPC(l net.Listener) error {
	s := grpc.NewServer()
	accessv1.RegisterAccessServiceServer(s, GRPC{P: p})
	return s.Serve(l)
}

// ConsumeKafka reads SIEM records or CloudEvents from a topic (DS-9 I4) until ctx ends. The offset
// is committed after the record is taken.
func (p *Platform) ConsumeKafka(ctx context.Context, brokers []string, topic, group string, opts ...kgo.Opt) error {
	cl, err := kgo.NewClient(append([]kgo.Opt{kgo.SeedBrokers(brokers...), kgo.ConsumerGroup(group), kgo.ConsumeTopics(topic), kgo.DisableAutoCommit()}, opts...)...)
	if err != nil {
		return err
	}
	defer cl.Close()
	src := "kafka/" + topic
	for {
		fs := cl.PollFetches(ctx)
		if ctx.Err() != nil {
			return nil
		}
		fs.EachRecord(func(r *kgo.Record) {
			e, err := ParseBody(src, r.Value)
			if err == nil {
				err = p.Accept(e)
			}
			if err != nil {
				slog.Info("kafka dropped", "reason", Reason(err), "partition", r.Partition, "offset", r.Offset)
			}
		})
		if err := cl.CommitUncommittedOffsets(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("kafka commit", "err", err)
		}
	}
}

// ttl32 clamps a TTL in seconds to the int32 range of the gRPC field.
func ttl32(ttl int) int32 {
	switch {
	case ttl > math.MaxInt32:
		return math.MaxInt32
	case ttl < math.MinInt32:
		return math.MinInt32
	}
	return int32(ttl)
}
