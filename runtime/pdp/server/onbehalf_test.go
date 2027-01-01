// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-11-25
// Purpose: Tests of calls a platform component makes on behalf of a PEP: who may relay, the
//          relayed certificate's checks, and that decisions and token cnf belong to the real PEP.

package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/internal/mtls"
	"github.com/k-ztop/platform/runtime/pdp/server"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) testCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test PEP CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return testCA{c, k}
}

// leaf issues a client certificate named cn, with a PEP URI SAN when pep is set.
func (ca testCA) leaf(t *testing.T, cn, pep string) *x509.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	n, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if pep != "" {
		u, _ := url.Parse("urn:ztop:pep:" + pep)
		tpl.URIs = []*url.URL{u}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &k.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func relay(c *x509.Certificate) string { return base64.StdEncoding.EncodeToString(c.Raw) }

func evalVia(srv *server.Server, conn *x509.Certificate, relayed string, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/access/v1/evaluation", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if relayed != "" {
		r.Header.Set(server.OnBehalfOfHeader, relayed)
	}
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{conn}, VerifiedChains: [][]*x509.Certificate{{conn}}}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	return w
}

func TestOnBehalfOfPEP(t *testing.T) {
	ca, other := newTestCA(t), newTestCA(t)
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	gw := ca.leaf(t, "ztop-api-gateway-default", "")
	stranger := ca.leaf(t, "ztop-radius-default", "")
	pep := ca.leaf(t, "pep-a", "pep-a")
	pepB := ca.leaf(t, "pep-b", "pep-b")
	foreign := other.leaf(t, "pep-a", "pep-a") // right name, wrong CA

	reg := server.NewPepRegistry()
	sum := sha256.Sum256(pep.Raw)
	if err := reg.Set([]byte(`[{"name":"pep-a","enrollment":"enrolled","cert_fingerprint":"sha256:` + hex.EncodeToString(sum[:]) +
		`"},{"name":"pep-b","enrollment":"revoked"}]`)); err != nil {
		t.Fatal(err)
	}
	signer, err := server.NewTokenSigner()
	if err != nil {
		t.Fatal(err)
	}
	srv := server.New(server.Config{Tenant: "default", PublicBase: "https://default.test", Peps: reg, Signer: signer,
		Forwarded: &mtls.Forwarded{Roots: roots}, OnBehalfOf: []string{"ztop-api-gateway-default"}})
	srv.SetBundle(riskBundle(t))
	permit := `{"subject":{"type":"user","id":"u-1","properties":{"issuer":"https://idp.test","acr":"loa2"}},` +
		`"resource":{"type":"app","id":"a"},"action":{"name":"read"},"context":{"session_id":"s-1"}}`

	// the gateway for pep-a: decided as pep-a, the token bound to pep-a's certificate
	w := evalVia(srv, gw, relay(pep), permit)
	if w.Code != 200 {
		t.Fatalf("on behalf of pep-a: %d %s", w.Code, w.Body)
	}
	var d struct {
		Decision bool `json:"decision"`
		Context  struct {
			Token string `json:"decision_token"`
		} `json:"context"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &d)
	if !d.Decision || d.Context.Token == "" {
		t.Fatalf("no permit with a token: %s", w.Body)
	}
	parts := strings.Split(d.Context.Token, ".")
	pb, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct {
		Cnf map[string]string `json:"cnf"`
	}
	_ = json.Unmarshal(pb, &claims)
	if want := base64.RawURLEncoding.EncodeToString(sum[:]); claims.Cnf["x5t#S256"] != want {
		t.Fatalf("cnf %v, want pep-a's certificate %s", claims.Cnf, want)
	}
	gsum := sha256.Sum256(gw.Raw)
	if claims.Cnf["x5t#S256"] == base64.RawURLEncoding.EncodeToString(gsum[:]) {
		t.Fatal("token bound to the gateway")
	}

	// refusals
	pepIDBody := strings.Replace(permit, `"session_id":"s-1"`, `"session_id":"s-1","pep_id":"pep-z"`, 1)
	for name, c := range map[string]struct {
		conn    *x509.Certificate
		relayed string
		body    string
	}{
		"a component not allowed to relay":  {stranger, relay(pep), permit},
		"a PEP relaying for another PEP":    {pep, relay(pepB), permit},
		"relayed certificate of another CA": {gw, relay(foreign), permit},
		"relayed component certificate":     {gw, relay(stranger), permit},
		"relayed PEP not enrolled":          {gw, relay(pepB), permit},
		"garbage":                           {gw, "not-a-certificate", permit},
		"context.pep_id of another PEP":     {gw, relay(pep), pepIDBody},
	} {
		if w := evalVia(srv, c.conn, c.relayed, c.body); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403 (%s)", name, w.Code, w.Body)
		}
	}
	// without the header the gateway is the platform component it is (no token bound to a PEP)
	if w := evalVia(srv, gw, "", permit); w.Code != 200 {
		t.Fatalf("gateway as itself: %d %s", w.Code, w.Body)
	}
	// nobody may relay when the list is empty
	closed := server.New(server.Config{Tenant: "default", PublicBase: "https://default.test", Peps: reg, Signer: signer,
		Forwarded: &mtls.Forwarded{Roots: roots}})
	closed.SetBundle(riskBundle(t))
	if w := evalVia(closed, gw, relay(pep), permit); w.Code != http.StatusForbidden {
		t.Fatalf("empty list: %d", w.Code)
	}
}
