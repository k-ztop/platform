// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for trusting forwarded client certificates only from trusted proxies and the right CA.

package mtls

import (
	"crypto/tls"
	"crypto/x509"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

// IN-01: a trusted proxy's forwarded certificate counts when it verifies against the CA; the
// header from any other address, or a certificate from another CA, is ignored.
func TestForwarded(t *testing.T) {
	p, caFile := newPKI(t)
	cf, _ := p.issue(t, "pep-a", "urn:ztop:pep:pep-a", false)
	pemBytes, _ := os.ReadFile(cf) //nolint:gosec // test file
	roots := x509.NewCertPool()
	caPEM, _ := os.ReadFile(caFile) //nolint:gosec // test file
	roots.AppendCertsFromPEM(caPEM)
	f := &Forwarded{Trusted: []string{"127.0.0.1"}, Roots: roots}
	// Traefik form: URL-escaped, BEGIN/END lines removed, first of a list
	body := strings.NewReplacer("-----BEGIN CERTIFICATE-----", "", "-----END CERTIFICATE-----", "", "\n", "").Replace(string(pemBytes))
	header := url.QueryEscape(body) + ",other"
	r := httptest.NewRequest("POST", "/access/v1/evaluation", nil) //nolint:noctx // test request
	r.RemoteAddr = "127.0.0.1:40000"
	r.Header.Set(ForwardedHeader, header)
	if c := f.Cert(r); c == nil || c.URIs[0].String() != "urn:ztop:pep:pep-a" {
		t.Fatalf("trusted proxy: %v", c)
	}
	r.RemoteAddr = "10.0.0.9:40000"
	if c := f.Cert(r); c != nil {
		t.Fatal("untrusted address accepted")
	}
	// a network (the cluster's pod network: Traefik's pod address changes)
	fn := &Forwarded{Trusted: []string{"127.0.0.1", " 10.42.0.0/16"}, Roots: roots}
	r.RemoteAddr = "10.42.3.7:40000"
	if c := fn.Cert(r); c == nil {
		t.Fatal("address in a trusted network refused")
	}
	r.RemoteAddr = "10.43.0.1:40000"
	if c := fn.Cert(r); c != nil {
		t.Fatal("address outside the trusted network accepted")
	}
	r.RemoteAddr = "127.0.0.1:40000"
	// Traefik 3.7 form: the DER base64 as it is, '+' and '/' not escaped (a '+' must not
	// become a space); issue until the base64 has a '+'
	raw := body
	for i := 0; !strings.Contains(raw, "+") && i < 50; i++ {
		rf, _ := p.issue(t, "pep-a", "urn:ztop:pep:pep-a", false)
		rb, _ := os.ReadFile(rf) //nolint:gosec // test file
		raw = strings.NewReplacer("-----BEGIN CERTIFICATE-----", "", "-----END CERTIFICATE-----", "", "\n", "").Replace(string(rb))
	}
	if !strings.Contains(raw, "+") {
		t.Fatal("no certificate with '+' in its base64")
	}
	r.Header.Set(ForwardedHeader, raw)
	if c := f.Cert(r); c == nil {
		t.Fatal("raw base64 with '+' refused")
	}
	// full PEM form works too
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set(ForwardedHeader, url.QueryEscape(string(pemBytes)))
	if f.Cert(r) == nil {
		t.Fatal("full PEM refused")
	}
	// another CA
	other, _ := newPKI(t)
	of, _ := other.issue(t, "pep-x", "urn:ztop:pep:pep-x", false)
	ob, _ := os.ReadFile(of) //nolint:gosec // test file
	r.Header.Set(ForwardedHeader, url.QueryEscape(string(ob)))
	if f.Cert(r) != nil {
		t.Fatal("certificate of another CA accepted")
	}
	// direct mTLS wins
	direct := &x509.Certificate{}
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{direct}}
	if f.Cert(r) != direct {
		t.Fatal("direct certificate not preferred")
	}
	var nilF *Forwarded
	if nilF.Cert(r) != direct {
		t.Fatal("nil Forwarded must still return the direct certificate")
	}
}
