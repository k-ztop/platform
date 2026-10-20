// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Entry point of the fake platform test tool that stands in for a K-ZTOP install.

// ztop-sample-fake-platform stands in for a K-ZTOP install while the DS-9 caller and feed samples
// are developed and tested: PEP Agent windows + PIP intake with the demo policy, all in memory.
// TEST TOOL ONLY - it does not verify tokens. Listens on loopback by default.
//
//	ztop-sample-fake-platform -listen 127.0.0.1:8280 -grpc-listen 127.0.0.1:8281 -syslog-listen 127.0.0.1:6514
//
// A real ztop-pep-agent can sit in front of it: -pdp-url and -f5-url both point at -listen.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/k-ztop/platform/samples/fake-platform/fake"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ztop-sample-fake-platform:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("ztop-sample-fake-platform", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8280", "HTTP: AuthZEN, OPA Data API, auth_request, PIP intake, /fake/token")
	grpcListen := fs.String("grpc-listen", "", "gRPC AccessService address (empty = off)")
	syslogListen := fs.String("syslog-listen", "", "syslog TCP address, RFC 5425 framing (empty = off; TLS is the samples' job to show, the fake takes plain TCP)")
	kafka := fs.String("kafka-brokers", "", "Kafka brokers to consume SIEM records from (comma separated, empty = off)")
	topic := fs.String("kafka-topic", "ztop-siem", "Kafka topic")
	resources := fs.String("resources-file", "", "resource registry JSON [{id|name, n2sf_grade, obligations}] (like the management server's resources)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	for _, a := range []string{*listen, *grpcListen, *syslogListen} {
		if a == "" {
			continue
		}
		if host, _, err := net.SplitHostPort(a); err != nil || !net.ParseIP(host).IsLoopback() {
			return fmt.Errorf("%q: the fake listens on loopback only (it trusts every token)", a)
		}
	}
	p := fake.New()
	if *resources != "" {
		b, err := os.ReadFile(*resources)
		var rs []fake.Resource
		if err == nil {
			err = json.Unmarshal(b, &rs)
		}
		if err != nil {
			return fmt.Errorf("resources file: %w", err)
		}
		p.SetResources(rs)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 4)
	srv := &http.Server{Addr: *listen, Handler: p.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { errc <- srv.ListenAndServe() }()
	if *grpcListen != "" {
		l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *grpcListen)
		if err != nil {
			return err
		}
		go func() { errc <- p.ServeGRPC(l) }()
	}
	if *syslogListen != "" {
		l, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *syslogListen)
		if err != nil {
			return err
		}
		go func() { errc <- p.ServeSyslog(l, "syslog") }()
	}
	if *kafka != "" {
		go func() { errc <- p.ConsumeKafka(ctx, strings.Split(*kafka, ","), *topic, "ztop-sample-fake") }()
	}
	slog.Info("fake platform (test tool, tokens not verified)", "http", *listen, "grpc", *grpcListen, "syslog", *syslogListen, "kafka", *kafka)
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	}
}
