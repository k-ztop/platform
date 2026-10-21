// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: Tests that only PEPs registered with the tenant get decisions with a PEP certificate.

package server_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/pdp/server"
)

const evalBody = `{"subject":{"type":"user","id":"u-1"},"resource":{"type":"app","id":"a"},"action":{"name":"read"}}`

func evalAs(srv *server.Server, cert *x509.Certificate) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/access/v1/evaluation", strings.NewReader(evalBody))
	r.Header.Set("Content-Type", "application/json")
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert}}}
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	return w
}

func pepCert(uri string) *x509.Certificate {
	u, _ := url.Parse(uri)
	return &x509.Certificate{Raw: []byte(uri), Subject: pkix.Name{CommonName: "cn"}, URIs: []*url.URL{u}}
}

// A PEP certificate needs a registered PEP whose enrollment is not revoked; component
// certificates (no PEP URI) and the time before a first list keep working.
func TestUnregisteredPEPRefused(t *testing.T) {
	reg := server.NewPepRegistry()
	srv := server.New(server.Config{Tenant: "default", PublicBase: "https://default.test", Peps: reg})
	srv.SetBundle(riskBundle(t))
	if w := evalAs(srv, pepCert("urn:ztop:pep:pep-b")); w.Code != 200 {
		t.Fatalf("before a first list: %d %s", w.Code, w.Body)
	}
	if err := reg.Set([]byte(`[{"name": "pep-a"}, {"name": "pep-r", "enrollment": "revoked"}]`)); err != nil {
		t.Fatal(err)
	}
	for uri, want := range map[string]int{
		"urn:ztop:pep:pep-a":                       200,
		"urn:ztop:pep:pep-b":                       403, // not registered
		"urn:ztop:pep:pep-r":                       403, // enrollment revoked
		"urn:ztop:pep:source-sender:siem-instfu-1": 403, // a sender certificate of the tenant PEP CA
	} {
		if w := evalAs(srv, pepCert(uri)); w.Code != want {
			t.Errorf("%s: %d, want %d (%s)", uri, w.Code, want, w.Body)
		}
	}
	comp := &x509.Certificate{Raw: []byte("radius"), Subject: pkix.Name{CommonName: "ztop-radius-default"}}
	if w := evalAs(srv, comp); w.Code != 200 {
		t.Errorf("component certificate: %d %s", w.Code, w.Body)
	}
}

// A PEP enrolled after the last read is found by reading the list again at once.
func TestNewPEPFoundAtOnce(t *testing.T) {
	var withNew atomic.Bool
	var reads atomic.Int32
	mgmt := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reads.Add(1)
		items := []map[string]any{{"metadata": map[string]any{"name": "builtin-default"}, "spec": map[string]any{}}}
		if withNew.Load() {
			items = append(items, map[string]any{"metadata": map[string]any{"name": "pep-new"}, "spec": map[string]any{"enrollment": "enrolled"}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
	}))
	defer mgmt.Close()
	reg := server.NewPepRegistry()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go (&server.PepFetcher{Base: mgmt.URL, Interval: time.Hour}).Run(ctx, reg)
	for i := 0; reg.Len() == 0; i++ {
		if i > 200 {
			t.Fatal("first list not read")
		}
		time.Sleep(10 * time.Millisecond)
	}
	srv := server.New(server.Config{Tenant: "default", PublicBase: "https://default.test", Peps: reg})
	srv.SetBundle(riskBundle(t))
	withNew.Store(true)
	if w := evalAs(srv, pepCert("urn:ztop:pep:pep-new")); w.Code != 200 {
		t.Fatalf("new PEP: %d %s", w.Code, w.Body)
	}
	// an unknown one reads again at most every few seconds, not on every request
	before := reads.Load()
	for i := 0; i < 5; i++ {
		if w := evalAs(srv, pepCert("urn:ztop:pep:pep-unknown")); w.Code != 403 {
			t.Fatalf("unknown PEP: %d", w.Code)
		}
	}
	if n := reads.Load() - before; n > 1 {
		t.Errorf("%d reads for 5 refused requests", n)
	}
}
