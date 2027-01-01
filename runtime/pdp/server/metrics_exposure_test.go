// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2027-01-01
// Purpose: Tests that the PDP's /metrics answers the local collector and nobody behind an entry point that strips /pdp.

package server_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/internal/metrics"
	"github.com/k-ztop/platform/runtime/pdp/server"
)

// keyPair issues a client certificate with its key, with a PEP URI SAN when pep is set.
func (ca testCA) keyPair(t *testing.T, cn, pep string) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if pep != "" {
		u, _ := url.Parse("urn:ztop:pep:" + pep)
		tpl.URIs = []*url.URL{u}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

func TestMetricsNotThroughAnEntryPoint(t *testing.T) {
	ca := newTestCA(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	srv := server.New(server.Config{Tenant: "default", PublicBase: "https://default.test", Metrics: metrics.New()})
	ts := httptest.NewUnstartedServer(srv)
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientCAs: roots, ClientAuth: tls.VerifyClientCertIfGiven} // as ztop-pdp
	ts.StartTLS()
	defer ts.Close()
	client := func(certs ...tls.Certificate) *http.Transport {
		tr := ts.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.Certificates = certs
		t.Cleanup(tr.CloseIdleConnections)
		return tr
	}
	do := func(rt http.RoundTripper, method, u string, h map[string]string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, u, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range h {
			req.Header.Set(k, v)
		}
		res, err := rt.RoundTrip(req) // no redirects followed
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}

	// the local collector with its own certificate
	prom := client(ca.keyPair(t, "ztop-prometheus", ""))
	if c, b := do(prom, http.MethodGet, ts.URL+"/metrics", nil); c != 200 || !strings.Contains(b, "ztop_pdp_decisions_total") {
		t.Fatalf("collector: %d %s", c, b)
	}
	// on loopback without a certificate, or with a PEP's
	if c, _ := do(client(), http.MethodGet, ts.URL+"/metrics", nil); c != 403 {
		t.Errorf("no certificate: %d", c)
	}
	if c, _ := do(client(ca.keyPair(t, "pep-a", "pep-a")), http.MethodGet, ts.URL+"/metrics", nil); c != 403 {
		t.Errorf("PEP certificate: %d", c)
	}
	// the health check needs none
	if c, _ := do(client(), http.MethodGet, ts.URL+"/healthz", nil); c != 204 {
		t.Errorf("healthz: %d", c)
	}

	target, _ := url.Parse(ts.URL)
	for name, forward := range map[string]bool{"forwarding headers": true, "no forwarding headers": false} {
		// an entry point whose own rule for /pdp/metrics is missing
		entry := httptest.NewServer(http.StripPrefix("/pdp", &httputil.ReverseProxy{Transport: client(), Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			if forward {
				p.SetXForwarded()
			}
		}}))
		defer entry.Close()
		for _, p := range []string{"/pdp/metrics", "/pdp/metrics?x=1", "/pdp//metrics", "/pdp/metrics/", "/pdp/./metrics", "/pdp/%6detrics", "/pdp/%2Fmetrics",
			"/pdp/access/../metrics", "/pdp/%2e%2e/metrics", "/pdp/access/v1/%2e%2e/%2e%2e/metrics", "/pdp/METRICS"} {
			for _, h := range []map[string]string{nil, {"X-Forwarded-For": "127.0.0.1", "X-Real-Ip": "127.0.0.1"},
				{"Connection": "X-Forwarded-For, X-Real-Ip, X-Forwarded-Host, X-Forwarded-Proto"},
				{"X-Forwarded-Tls-Client-Cert": relay(ca.leaf(t, "ztop-prometheus", ""))}} {
				for _, m := range []string{http.MethodGet, http.MethodHead} {
					if c, b := do(http.DefaultTransport, m, entry.URL+p, h); c == 200 || strings.Contains(b, "ztop_pdp_") {
						t.Errorf("%s: %s %s %v answered %d", name, m, p, h, c)
					}
				}
			}
		}
		// the normal routes still go through
		if c, _ := do(http.DefaultTransport, http.MethodGet, entry.URL+"/pdp/.well-known/authzen-configuration", nil); c != 200 {
			t.Errorf("%s: metadata %d", name, c)
		}
		if c, _ := do(http.DefaultTransport, http.MethodPost, entry.URL+"/pdp/access/v1/evaluation", nil); c == 403 || c == 404 {
			t.Errorf("%s: evaluation %d", name, c)
		}
	}
}
