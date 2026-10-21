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
