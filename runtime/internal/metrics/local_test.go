// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2027-01-01
// Purpose: Tests of who may read /metrics (LocalOnly): plain HTTP and TLS without a client CA.

package metrics

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHandlerAnswersThisServerOnly(t *testing.T) {
	r := New()
	r.Counter("ztop_x_total", "X.").Inc()
	for _, c := range []struct {
		name, remote string
		header       [2]string
		want         int
	}{
		{"loopback", "127.0.0.1:4000", [2]string{}, 200},
		{"loopback, another address", "127.0.0.9:4000", [2]string{}, 200},
		{"IPv6 loopback", "[::1]:4000", [2]string{}, 200},
		{"another host", "192.0.2.1:4000", [2]string{}, 403},
		{"no address", "", [2]string{}, 403},
		{"another host naming loopback", "192.0.2.1:4000", [2]string{"X-Forwarded-For", "127.0.0.1"}, 403},
		{"entry point", "127.0.0.1:4000", [2]string{"X-Forwarded-For", "192.0.2.1"}, 403},
		{"entry point, forged loopback client", "127.0.0.1:4000", [2]string{"X-Forwarded-For", "127.0.0.1"}, 403},
		{"entry point, other header", "127.0.0.1:4000", [2]string{"X-Forwarded-Host", "t.example"}, 403},
		{"entry point, certificate header", "127.0.0.1:4000", [2]string{"X-Forwarded-Tls-Client-Cert", "AA=="}, 403},
		{"entry point, empty value", "127.0.0.1:4000", [2]string{"X-Real-Ip", ""}, 403},
		{"Forwarded", "127.0.0.1:4000", [2]string{"Forwarded", "for=127.0.0.1"}, 403},
		{"Via", "127.0.0.1:4000", [2]string{"Via", "1.1 entry"}, 403},
	} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil)
		req.RemoteAddr = c.remote
		if c.header[0] != "" {
			req.Header.Set(c.header[0], c.header[1])
		}
		w := httptest.NewRecorder()
		r.Handler().ServeHTTP(w, req)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
	}
}

// Over TLS a request without a client certificate is refused, unless the component said that its
// listener has no client CA (ztop-scim): then the other two checks decide.
func TestHandlerOnTLSWithoutCertificate(t *testing.T) {
	for _, c := range []struct {
		name, header string
		noCert       bool
		want         int
	}{
		{"certificate wanted", "", false, 403},
		{"no client CA", "", true, 200},
		{"no client CA, entry point", "X-Forwarded-For", true, 403},
	} {
		r := New()
		r.NoClientCert = c.noCert
		ts := httptest.NewTLSServer(r.Handler())
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL, nil)
		if c.header != "" {
			req.Header.Set(c.header, "192.0.2.1")
		}
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != c.want {
			t.Errorf("%s: %d, want %d", c.name, res.StatusCode, c.want)
		}
		ts.Close()
	}
}
