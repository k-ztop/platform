// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Health check probe that calls /healthz of a running service.

package shell

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// Probe asks a running service on listen for GET /healthz (204), over HTTPS when the service
// serves TLS (so the server logs no "HTTP request to an HTTPS server"), else over HTTP. It
// returns the process exit code for -healthcheck.
func Probe(listen string, useTLS bool) int {
	c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}}} //nolint:gosec // local liveness probe of our own process only
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+listen+"/healthz", nil)
	if err != nil {
		return 1
	}
	res, err := c.Do(req)
	if err != nil {
		return 1
	}
	_ = res.Body.Close()
	if res.StatusCode == http.StatusNoContent {
		return 0
	}
	return 1
}

// Listen opens a TCP listener (net.ListenConfig, so the call carries a context).
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, "tcp", addr)
}
