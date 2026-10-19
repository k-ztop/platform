// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for decision token verification in the Go PEP SDK.

package dtoken

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

type signer struct {
	key *ecdsa.PrivateKey
	kid string
}

func newSigner(kid string) signer {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return signer{key: k, kid: kid}
}

func (s signer) jwk() map[string]any {
	b, _ := s.key.PublicKey.Bytes()
	return map[string]any{"kty": "EC", "crv": "P-256", "kid": s.kid, "alg": "ES256", "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(b[1:33]), "y": base64.RawURLEncoding.EncodeToString(b[33:65])}
}

func (s signer) sign(typ string, claims map[string]any) string {
	h, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": s.kid, "typ": typ})
	p, _ := json.Marshal(claims)
	signed := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	d := sha256.Sum256([]byte(signed))
	r, sv, _ := ecdsa.Sign(rand.Reader, s.key, d[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sv.FillBytes(sig[32:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

var now = time.Date(2026, 10, 18, 9, 0, 0, 0, time.UTC)

func claims() map[string]any {
	return map[string]any{"iss": "https://default.example.test/pdp", "sub": "u-1", "ztop_idp": "https://idp.example.test",
		"sid": "s-1", "aud": "/doc", "ztop_res": map[string]any{"type": "web_page", "id": "/doc"}, "ztop_act": "read",
		"acr": "loa2", "amr": []any{"pwd", "otp"}, "auth_time": now.Unix() - 100, "decision_id": "0192f000-0000-7000-8000-000000000001",
		"policy_rev": "default:base@3", "rev_gen": 4, "obl": []any{"watermark"}, "iat": now.Unix() - 10, "nbf": now.Unix() - 10,
		"exp": now.Unix() + 290, "jti": "0192f000-0000-7000-8000-0000000000aa", "cnf": map[string]any{"x5t#S256": "thumb"}}
}

func expect() Expect {
	return Expect{Issuer: "https://default.example.test/pdp", Audience: "/doc", Subject: "u-1", SubjectIdP: "https://idp.example.test",
		Session: "s-1", ResType: "web_page", ResID: "/doc", Action: "read", CertThumb: "thumb", PolicyRev: "default:base@3",
		RevGen: 4, Handled: []string{"watermark"}, Now: now}
}

// jwksServer serves the current signer's key and counts fetches.
func jwksServer(cur *atomic.Pointer[signer], fetches *atomic.Int64) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{cur.Load().jwk()}})
	}))
}

func TestProfile(t *testing.T) {
	s := newSigner("k1")
	var cur atomic.Pointer[signer]
	cur.Store(&s)
	var fetches atomic.Int64
	ts := jwksServer(&cur, &fetches)
	defer ts.Close()
	keys := &JWKSSource{URL: ts.URL, MinRefresh: time.Nanosecond}
	ctx := context.Background()
	c0 := claims()
	c0["ztop_obl"] = []any{map[string]any{"type": "watermark", "params": map[string]any{"text": "kim"}}}
	got, err := Verify(ctx, s.sign(Type, c0), keys, expect())
	if err != nil {
		t.Fatalf("valid token: %v", err)
	}
	if len(got.Obligations) != 1 || got.Obligations[0].Params["text"] != "kim" {
		t.Errorf("obligations with params: %+v", got.Obligations)
	}
	bad := map[string]func(e *Expect, c map[string]any){
		"other resource":    func(e *Expect, _ map[string]any) { e.Audience, e.ResID = "/other", "/other" },
		"other action":      func(e *Expect, _ map[string]any) { e.Action = "write" },
		"other subject":     func(e *Expect, _ map[string]any) { e.Subject = "u-2" },
		"other session":     func(e *Expect, _ map[string]any) { e.Session = "s-2" },
		"other certificate": func(e *Expect, _ map[string]any) { e.CertThumb = "other" },
		"expired":           func(e *Expect, _ map[string]any) { e.Now = now.Add(time.Hour) },
		"newer policy":      func(e *Expect, _ map[string]any) { e.PolicyRev = "default:base@4" },
		"newer revocations": func(e *Expect, _ map[string]any) { e.RevGen = 5 },
		"revoked jti": func(e *Expect, _ map[string]any) {
			e.Revoked = func(j string) bool { return j == "0192f000-0000-7000-8000-0000000000aa" }
		},
		"unhandled duty":     func(e *Expect, _ map[string]any) { e.Handled = nil },
		"auth too old":       func(e *Expect, _ map[string]any) { e.MaxAuthAge = time.Minute },
		"no auth_time":       func(e *Expect, c map[string]any) { e.MaxAuthAge = time.Hour; delete(c, "auth_time") },
		"other issuer":       func(e *Expect, _ map[string]any) { e.Issuer = "https://other.example.test/pdp" },
		"other idp":          func(e *Expect, _ map[string]any) { e.SubjectIdP = "https://evil.example.test" },
		"not yet valid":      func(e *Expect, _ map[string]any) { e.Now = now.Add(-time.Hour) },
		"other policy set":   func(e *Expect, _ map[string]any) { e.PolicyRev = "default:other@1" },
		"tampered audience":  func(_ *Expect, c map[string]any) { c["aud"] = "/other" },
		"session-less token": func(_ *Expect, c map[string]any) { delete(c, "sid") },
	}
	for name, f := range bad {
		e, c := expect(), claims()
		f(&e, c)
		_, err := Verify(ctx, s.sign(Type, c), keys, e)
		var r *Rejected
		if !errors.As(err, &r) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	if _, err := Verify(ctx, s.sign("JWT", claims()), keys, expect()); err == nil {
		t.Error("typ JWT accepted")
	}
	forged := newSigner("k1")
	if _, err := Verify(ctx, forged.sign(Type, claims()), keys, expect()); err == nil {
		t.Error("token signed by another key with the same kid accepted")
	}
	// The PDP restarted with a new instance key: an unknown kid refreshes the JWKS once.
	s2 := newSigner("k2")
	cur.Store(&s2)
	time.Sleep(20 * time.Millisecond) // MinRefresh 1 ns: on Windows the monotonic clock moves in ticks of up to ~16 ms
	before := fetches.Load()
	if _, err := Verify(ctx, s2.sign(Type, claims()), keys, expect()); err != nil {
		t.Errorf("rotated key: %v", err)
	}
	if fetches.Load() != before+1 {
		t.Errorf("JWKS fetched %d times for the rotated key, want 1", fetches.Load()-before)
	}
}
