// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Tests for dialing a host name through a fixed address while keeping the Host header.

package mtls

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// DialVia reaches a host name that does not resolve through a fixed address; Host stays the URL's.
func TestDialVia(t *testing.T) {
	var host string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { host = r.Host }))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	hc := DialVia(&http.Client{}, addr)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://default.ztop.invalid/pep/v1/x", nil)
	res, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if host != "default.ztop.invalid" {
		t.Fatalf("Host %q", host)
	}
	if DialVia(hc, "") != hc {
		t.Fatal("empty addr must return the client")
	}
}
