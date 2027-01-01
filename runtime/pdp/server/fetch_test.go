// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for bundle fetching, signature checks and conditional requests.

package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/k-ztop/platform/runtime/pdp/server"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

type bundleServer struct {
	content []byte
	sigs    []policy.Signature
	etag    string
	rev     string // "" = fixtures.Revision
	hits    atomic.Int64
	notMod  atomic.Int64
}

func (b *bundleServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.hits.Add(1)
	if r.URL.Path != "/bundles/v1/conformance/latest" {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("If-None-Match") == b.etag {
		b.notMod.Add(1)
		w.WriteHeader(http.StatusNotModified)
		return
	}
	sj, _ := json.Marshal(b.sigs)
	w.Header().Set("ETag", b.etag)
	rev := b.rev
	if rev == "" {
		rev = fixtures.Revision
	}
	w.Header().Set("X-Ztop-Bundle-Revision", rev)
	w.Header().Set("X-Ztop-Bundle-Signatures", base64.RawURLEncoding.EncodeToString(sj))
	_, _ = w.Write(b.content)
}

func newBundle(t *testing.T, s *policy.Signer) *bundleServer {
	raw, _ := json.Marshal(fixtures.BundleContent())
	c, err := policy.Canonical(raw)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.Sign([]byte(c))
	if err != nil {
		t.Fatal(err)
	}
	return &bundleServer{content: []byte(c), sigs: []policy.Signature{sig}, etag: `"` + policy.Digest(c) + `"`}
}

func signer(t *testing.T) *policy.Signer {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, err := policy.NewSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBundleFetch(t *testing.T) {
	ctx := context.Background()
	s := signer(t)
	pub := s.Public().(*ecdsa.PublicKey)
	if server.Kid(pub) != s.Kid {
		t.Fatalf("kid %s, signer kid %s", server.Kid(pub), s.Kid)
	}
	trusted := map[string]*ecdsa.PublicKey{s.Kid: pub}
	fetcher := func(base string, stub bool) *server.BundleFetcher {
		return &server.BundleFetcher{Base: base, PolicySet: fixtures.PolicySet, HTTP: http.DefaultClient,
			Trusted: trusted, AllowStub: stub, Log: slog.Default()}
	}

	t.Run("install then 304", func(t *testing.T) {
		bs := newBundle(t, s)
		ts := httptest.NewServer(bs)
		defer ts.Close()
		srv := server.New(server.Config{Tenant: "default"})
		f := fetcher(ts.URL, false)
		if err := f.Once(ctx, srv); err != nil {
			t.Fatal(err)
		}
		if srv.Bundle() == nil || srv.Bundle().Revision != fixtures.Revision {
			t.Fatal("bundle not installed")
		}
		if err := f.Once(ctx, srv); err != nil || bs.notMod.Load() != 1 {
			t.Fatalf("second fetch: err %v, 304s %d", err, bs.notMod.Load())
		}
	})
	t.Run("untrusted key refused", func(t *testing.T) {
		ts := httptest.NewServer(newBundle(t, signer(t)))
		defer ts.Close()
		srv := server.New(server.Config{Tenant: "default"})
		if err := fetcher(ts.URL, false).Once(ctx, srv); err == nil || srv.Bundle() != nil {
			t.Fatal("bundle from an untrusted key was installed")
		}
	})
	t.Run("tampered content refused", func(t *testing.T) {
		bs := newBundle(t, s)
		bs.content = append([]byte(nil), bs.content...)
		bs.content[len(bs.content)-2] ^= 1
		ts := httptest.NewServer(bs)
		defer ts.Close()
		srv := server.New(server.Config{Tenant: "default"})
		if err := fetcher(ts.URL, false).Once(ctx, srv); err == nil {
			t.Fatal("tampered bundle installed")
		}
	})
	t.Run("stub signature only with AllowStub", func(t *testing.T) {
		bs := newBundle(t, s)
		bs.sigs = []policy.Signature{{Alg: "stub-hs256", Kid: "stub", Sig: "AAAA"}}
		ts := httptest.NewServer(bs)
		defer ts.Close()
		srv := server.New(server.Config{Tenant: "default"})
		if err := fetcher(ts.URL, false).Once(ctx, srv); err == nil {
			t.Fatal("stub signature accepted without AllowStub")
		}
		if err := fetcher(ts.URL, true).Once(ctx, srv); err != nil || srv.Bundle() == nil {
			t.Fatalf("AllowStub: %v", err)
		}
	})
}

func TestEmptyPepsFile(t *testing.T) {
	if err := server.NewPepRegistry().Set([]byte("\n")); err != nil {
		t.Fatalf("empty peps file: %v", err)
	}
}

// C4-12: a 401 or 403 drops the cached runtime token, so a token taken before the management
// server registered the client is not kept until it expires.
func TestBundleFetchForgetsRefusedToken(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
		var forgot atomic.Int64
		f := &server.BundleFetcher{Base: ts.URL, PolicySet: fixtures.PolicySet, HTTP: http.DefaultClient, Log: slog.Default(),
			Token:  func(context.Context) (string, error) { return "t", nil },
			Forget: func() { forgot.Add(1) }}
		if err := f.Once(context.Background(), server.New(server.Config{Tenant: "default"})); err == nil || forgot.Load() != 1 {
			t.Errorf("%d: err %v, forgot %d (want 1)", code, err, forgot.Load())
		}
		ts.Close()
	}
}
