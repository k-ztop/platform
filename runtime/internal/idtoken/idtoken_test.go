// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Created: 2026-11-27
// Purpose: Tests for issuer entries of an external sign-in provider (amr_map, ca_file, unknown fields).

package idtoken

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

type testIdP struct {
	key *ecdsa.PrivateKey
	iss string
}

func newTestIdP(t *testing.T, iss string) *testIdP {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testIdP{key: k, iss: iss}
}

func (f *testIdP) jwks(w http.ResponseWriter, _ *http.Request) {
	pub, _ := f.key.PublicKey.Bytes() //nolint:staticcheck // test JWK
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256",
		"x": base64.RawURLEncoding.EncodeToString(pub[1:33]), "y": base64.RawURLEncoding.EncodeToString(pub[33:65])}}})
}

func (f *testIdP) sign(claims map[string]any) string {
	h, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": "k1", "typ": "JWT"})
	c := map[string]any{"iss": f.iss, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range claims {
		c[k] = v
	}
	p, _ := json.Marshal(c)
	signed := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	d := sha256.Sum256([]byte(signed))
	r, s, _ := ecdsa.Sign(rand.Reader, f.key, d[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// The contract's human-idps.json loads (discovery, ca_file, amr_map); amr values are mapped.
func TestLoadContractFileAndAMRMap(t *testing.T) {
	idp := newTestIdP(t, "https://partner-idp.test")
	srv := httptest.NewServer(http.HandlerFunc(idp.jwks))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "human-idps.json")
	body := `[{"name":"partner","issuer":"https://partner-idp.test","discovery":"https://partner-idp.test/.well-known/openid-configuration",
	  "jwks_uri":"` + srv.URL + `","audiences":["partner-app"],"claim_mappings":[{"from":"azp","to":"client_id"}],
	  "amr_map":{"motp":"otp"},"ca_file":"","future_field":true}]`
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := LoadIssuers(file)
	if err != nil || len(list) != 1 || list[0].AMRMap["motp"] != "otp" || list[0].Discovery == "" {
		t.Fatalf("load %+v %v", list, err)
	}
	v, err := New(list, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := v.Verify(context.Background(), idp.sign(map[string]any{"sub": "u1", "aud": "partner-app", "azp": "partner-app",
		"acr": "2", "amr": []any{"pwd", "motp", "otp", "mfa"}, "sid": "s1"}))
	if err != nil {
		t.Fatal(err)
	}
	if r.Issuer != "partner" || v.Name("https://partner-idp.test") != "partner" || v.Name("https://other") != "" {
		t.Errorf("issuer name %q", r.Issuer)
	}
	if got := r.Properties["amr"]; !reflect.DeepEqual(got, []any{"pwd", "otp", "mfa"}) {
		t.Errorf("amr %v", got)
	}
	if r.Properties["client_id"] != "partner-app" || r.Properties["sid"] != "s1" {
		t.Errorf("properties %v", r.Properties)
	}
	if _, err := v.Verify(context.Background(), idp.sign(map[string]any{"sub": "u1", "aud": "other-app"})); err == nil {
		t.Error("wrong audience accepted")
	}
	// VerifySigned: no sub or exp needed, audience still checked
	name, c, err := v.VerifySigned(context.Background(), idp.sign(map[string]any{"aud": "partner-app", "exp": nil, "sid": "s1"}))
	if err != nil || name != "partner" || c["sid"] != "s1" {
		t.Errorf("VerifySigned %q %v %v", name, c, err)
	}
	if _, _, err := v.VerifySigned(context.Background(), idp.sign(map[string]any{"aud": "x"})); err == nil {
		t.Error("VerifySigned: wrong audience accepted")
	}
	other := newTestIdP(t, "https://partner-idp.test")
	if _, _, err := v.VerifySigned(context.Background(), other.sign(map[string]any{"aud": "partner-app"})); err == nil {
		t.Error("VerifySigned: foreign signature accepted")
	}
}

// ca_file: the JWKS of that issuer is fetched trusting the file's CA (the default client does not).
func TestCAFile(t *testing.T) {
	idp := newTestIdP(t, "https://partner-idp.test")
	srv := httptest.NewTLSServer(http.HandlerFunc(idp.jwks))
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	tok := idp.sign(map[string]any{"sub": "u1", "aud": "a"})
	plain, _ := New([]Issuer{{Name: "partner", Issuer: idp.iss, JWKSURI: srv.URL, Audiences: []string{"a"}}}, nil)
	if _, err := plain.Verify(context.Background(), tok); err == nil {
		t.Fatal("JWKS over an untrusted certificate accepted")
	}
	v, err := New([]Issuer{{Name: "partner", Issuer: idp.iss, JWKSURI: srv.URL, Audiences: []string{"a"}, CAFile: ca}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), tok); err != nil {
		t.Fatalf("with ca_file: %v", err)
	}
	if _, err := New([]Issuer{{Name: "partner", Issuer: idp.iss, JWKSURI: srv.URL, CAFile: filepath.Join(t.TempDir(), "none.pem")}}, nil); err == nil {
		t.Error("a missing ca_file accepted")
	}
}
