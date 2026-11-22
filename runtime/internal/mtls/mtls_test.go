// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for mutual TLS server and client behavior with a generated test PKI.

package mtls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type pki struct {
	dir    string
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	serial int64
}

func (p *pki) issue(t *testing.T, name string, uri string, server bool) (string, string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.serial++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}}
	if server {
		tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	if uri != "" {
		u, _ := url.Parse(uri)
		tpl.URIs = []*url.URL{u}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.ca, &k.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	cf, kf := filepath.Join(p.dir, name+".pem"), filepath.Join(p.dir, name+".key")
	_ = os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600)
	return cf, kf
}

func newPKI(t *testing.T) (*pki, string) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	ca, _ := x509.ParseCertificate(der)
	p := &pki{dir: t.TempDir(), ca: ca, caKey: k, serial: 1}
	caFile := filepath.Join(p.dir, "ca.pem")
	_ = os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	return p, caFile
}

// RT-27: F2 needs a component certificate from the CA; PEPs only where allowed; open paths.
func TestRequire(t *testing.T) {
	p, caFile := newPKI(t)
	srvCert, srvKey := p.issue(t, "server", "", true)
	compCert, compKey := p.issue(t, "pdp", "", false)
	pepCert, pepKey := p.issue(t, "pep", PEPPrefix+"pep-1", false)
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	for _, allowPEP := range []bool{false, true} {
		ts := httptest.NewUnstartedServer(Require(ok, Policy{AllowPEP: allowPEP, Paths: []string{"/pip/v1/"}}))
		tc, err := ServerTLS(caFile)
		if err != nil {
			t.Fatal(err)
		}
		kp, _ := tls.LoadX509KeyPair(srvCert, srvKey)
		tc.Certificates = []tls.Certificate{kp}
		ts.TLS = tc
		ts.StartTLS()
		call := func(cert, key, path string) int {
			c, err := Client(cert, key, caFile, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ts.URL+path, nil)
			res, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			return res.StatusCode
		}
		if s := call("", "", "/pip/v1/attributes"); s != 401 {
			t.Errorf("no certificate: %d", s)
		}
		if s := call(compCert, compKey, "/pip/v1/attributes"); s != 204 {
			t.Errorf("component: %d", s)
		}
		want := 403
		if allowPEP {
			want = 204
		}
		if s := call(pepCert, pepKey, "/pip/v1/attributes"); s != want {
			t.Errorf("PEP (allow %v): %d, want %d", allowPEP, s, want)
		}
		if s := call("", "", "/ssf/v1/push"); s != 204 {
			t.Errorf("path outside the policy: %d", s)
		}
		ts.Close()
	}
}
