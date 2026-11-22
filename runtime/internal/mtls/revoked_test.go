// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: Tests for refusing forwarded sender certificates named in the revocation list.

package mtls

import (
	"crypto/x509"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A forwarded certificate whose serial is in the list counts as none, from the next look at
// the file; a missing file revokes nothing, a broken one revokes everything.
func TestForwardedRevoked(t *testing.T) {
	p, caFile := newPKI(t)
	cf, _ := p.issue(t, "siem-sender", "", false)
	pemBytes, _ := os.ReadFile(cf) //nolint:gosec // test file
	blk, _ := pem.Decode(pemBytes)
	c, _ := x509.ParseCertificate(blk.Bytes)
	roots := x509.NewCertPool()
	caPEM, _ := os.ReadFile(caFile) //nolint:gosec // test file
	roots.AppendCertsFromPEM(caPEM)
	list := filepath.Join(t.TempDir(), "revoked.txt")
	rv := &Revoked{File: list}
	f := &Forwarded{Trusted: []string{"127.0.0.1"}, Roots: roots, Revoked: rv}
	r := httptest.NewRequest("POST", "/context/v1/direct-pdp/observations", nil) //nolint:noctx // test request
	r.RemoteAddr = "127.0.0.1:40000"
	r.Header.Set(ForwardedHeader, string(pemBytes))
	if f.Cert(r) == nil {
		t.Fatal("no list: certificate refused")
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(list, []byte(s), 0o600); err != nil { //nolint:gosec // t.TempDir path
			t.Fatal(err)
		}
		// a new time and size, so the list is read again
		_ = os.Chtimes(list, time.Now(), time.Now().Add(time.Duration(len(s))*time.Second))
		rv.checked = time.Time{} // the clock may not have moved since the last look
	}
	write("# revoked sender certificates\nabcdef\n")
	if f.Cert(r) == nil {
		t.Fatal("other serial: certificate refused")
	}
	write("abcdef\n" + c.SerialNumber.Text(16) + "  # cn=siem-sender\n")
	if f.Cert(r) != nil {
		t.Fatal("revoked certificate accepted")
	}
	write("not a serial\n")
	if f.Cert(r) != nil {
		t.Fatal("broken list: certificate accepted")
	}
	_ = os.Remove(list)
	rv.checked = time.Time{}
	if f.Cert(r) == nil {
		t.Fatal("list removed: certificate refused")
	}
	if m, err := ParseRevoked([]byte("0A:BC\n00ff\n")); err != nil || !m["abc"] || !m["ff"] {
		t.Errorf("ParseRevoked = %v, %v", m, err)
	}
}

// PF-3: a verified forwarded certificate is remembered no longer than Remember nor past the end
// of validity of its chain, and verified again after that; Remember < 0 remembers nothing.
func TestForwardedRemembered(t *testing.T) {
	p, caFile := newPKI(t)
	cf, _ := p.issue(t, "pep-a", "urn:ztop:pep:pep-a", false)
	pemBytes, _ := os.ReadFile(cf) //nolint:gosec // test file
	blk, _ := pem.Decode(pemBytes)
	c, _ := x509.ParseCertificate(blk.Bytes)
	roots := x509.NewCertPool()
	caPEM, _ := os.ReadFile(caFile) //nolint:gosec // test file
	roots.AppendCertsFromPEM(caPEM)
	r := httptest.NewRequest("POST", "/access/v1/evaluation", nil) //nolint:noctx // test request
	r.RemoteAddr = "127.0.0.1:40000"
	r.Header.Set(ForwardedHeader, string(pemBytes))
	v := string(pemBytes)

	f := &Forwarded{Trusted: []string{"127.0.0.1"}, Roots: roots, Remember: 100000 * time.Hour}
	before := time.Now()
	if f.Cert(r) == nil {
		t.Fatal("certificate refused")
	}
	e, ok := f.seen[v]
	if !ok || e.until.After(c.NotAfter) {
		t.Fatalf("remembered %v until %v, certificate valid until %v", ok, e.until, c.NotAfter)
	}
	f.Remember = time.Minute
	f.seen = nil
	if f.Cert(r) == nil {
		t.Fatal("certificate refused")
	}
	if e = f.seen[v]; e.until.Before(before.Add(time.Minute)) || e.until.After(time.Now().Add(time.Minute)) {
		t.Fatalf("remembered until %v, want one minute", e.until)
	}
	// past its time the entry is dropped and the certificate verified again
	f.seen[v] = verified{c: e.c, until: time.Now().Add(-time.Second)}
	if f.Cert(r) == nil || !f.seen[v].until.After(time.Now()) {
		t.Fatal("expired entry not verified again")
	}
	// a remembered certificate is never taken for another header value
	r2 := r.Clone(r.Context())
	r2.Header.Set(ForwardedHeader, "bm90IGEgY2VydGlmaWNhdGU=")
	if f.Cert(r2) != nil {
		t.Fatal("other header value accepted")
	}
	off := &Forwarded{Trusted: []string{"127.0.0.1"}, Roots: roots, Remember: -1}
	if off.Cert(r) == nil || len(off.seen) != 0 {
		t.Fatal("Remember < 0: remembered or refused")
	}
}
