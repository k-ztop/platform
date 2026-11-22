// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance cases for the ztop-crypto internal API: profile, keys, JWKS, signing and certificates.

package cases

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"strings"
	"time"

	"github.com/k-ztop/platform/testkit/kit"
)

// ztop-crypto (B6) internal API (KR-12, draft) - the JSON form of the crypto SPI
// (ztop.spi.crypto.v1 Sign/Verify/Wrap/Unwrap) plus key inventory, JWKS and PEP certificates:
//
//	GET  /crypto/v1/profile                 {profile, fips140, algorithms{sign, wrap}}
//	GET  /crypto/v1/keys                    public key inventory (Key kind fields, no secrets)
//	POST /crypto/v1/keys                    {purpose, algorithm} -> key
//	GET  /crypto/v1/jwks?purpose=…          JWK Set
//	POST /crypto/v1/keys/{kid}:sign|verify|wrap|unwrap|derive
//	POST /crypto/v1/certificates            {csr, pep_id} -> {certificate_chain} (MS-27)
//
// Algorithms outside the profile's allow list are refused (M-CRY-01, D92).

type cryptoProfile struct {
	Profile    string `json:"profile"`
	FIPS140    bool   `json:"fips140"`
	Algorithms struct {
		Sign []string `json:"sign"`
		Wrap []string `json:"wrap"`
		Mac  []string `json:"mac"`
	} `json:"algorithms"`
}

func profile(t *kit.T) cryptoProfile {
	r := t.Get(kit.TargetCrypto, "/crypto/v1/profile")
	t.ExpectStatus(r, 200)
	var p cryptoProfile
	r.JSON(t, &p)
	return p
}

func newKey(t *kit.T, purpose, alg string) string {
	r := t.Post(kit.TargetCrypto, "/crypto/v1/keys", map[string]any{"purpose": purpose, "algorithm": alg})
	t.ExpectStatus(r, 201)
	var k struct {
		Kid string `json:"kid"`
	}
	r.JSON(t, &k)
	if k.Kid == "" {
		t.Fatalf("created key has no kid")
	}
	return k.Kid
}

func cryptoCall(t *kit.T, kid, op string, body map[string]any) *kit.Resp {
	return t.Do(kit.TargetCrypto, kit.Req{Method: http.MethodPost, Path: "/crypto/v1/keys/" + kid + ":" + op, Body: body, Raw: true})
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func cryptoCases() []kit.Case {
	cr := kit.TargetCrypto
	return []kit.Case{
		{ID: "T-CRY-01", Title: "암호 프로파일 조회: pqc·fips·kcmvp 중 하나, 허용 목록에 none·HMAC 없음", Target: cr,
			Refs: []string{"D92", "M-CRY-01", "UT-07"}, Run: func(t *kit.T) {
				p := profile(t)
				t.Check(has([]string{"pqc", "fips", "kcmvp"}, p.Profile), "profile %q", p.Profile)
				t.Check(len(p.Algorithms.Sign) > 0, "no signing algorithm")
				for _, a := range p.Algorithms.Sign {
					t.Check(a != "none" && !strings.HasPrefix(a, "HS"), "symmetric or none algorithm %s allowed", a)
				}
				if p.Profile == "fips" {
					t.Check(p.FIPS140, "fips profile without FIPS 140-3 mode")
					for _, a := range p.Algorithms.Sign {
						t.Check(a != "EdDSA" && !strings.HasPrefix(a, "ML-DSA"), "%s is not a FIPS 140-3 approved algorithm here", a)
					}
				}
				if p.Profile == "pqc" {
					t.Check(has(p.Algorithms.Sign, "ML-DSA-65"), "pqc profile without ML-DSA-65")
				}
			}},
		{ID: "T-CRY-02", Title: "허용 알고리즘마다 서명·검증 왕복, 바뀐 데이터는 검증 실패", Target: cr,
			Refs: []string{"ZT-COM-13", "UT-05", "기초설계 3.4 암호 SPI"}, Run: func(t *kit.T) {
				for _, alg := range profile(t).Algorithms.Sign {
					kid := newKey(t, "bundle_signing", alg)
					data := []byte("testkit " + alg)
					r := cryptoCall(t, kid, "sign", map[string]any{"algorithm": alg, "data": b64u(data)})
					if !t.Check(r.Status == 200, "%s sign: %d %s", alg, r.Status, string(r.Body)) {
						continue
					}
					var s struct {
						Signature string `json:"signature"`
						Kid       string `json:"kid"`
					}
					r.JSON(t, &s)
					t.Check(s.Kid == kid, "%s: kid %q", alg, s.Kid)
					ok := func(d []byte) bool {
						v := cryptoCall(t, kid, "verify", map[string]any{"algorithm": alg, "data": b64u(d), "signature": s.Signature})
						var out struct {
							Valid bool `json:"valid"`
						}
						v.JSON(t, &out)
						return v.Status == 200 && out.Valid
					}
					t.Check(ok(data), "%s: own signature does not verify", alg)
					t.Check(!ok(append(data, '!')), "%s: signature verifies over other data", alg)
				}
			}},
		{ID: "T-CRY-03", Title: "프로파일 밖 알고리즘(HS256·none·RS1)은 거부 (Problem)", Target: cr,
			Refs: []string{"M-CRY-01", "D92", "UT-09"}, Run: func(t *kit.T) {
				for _, alg := range []string{"HS256", "none", "RS1"} {
					r := t.Do(cr, kit.Req{Method: http.MethodPost, Path: "/crypto/v1/keys", Raw: true,
						Body: map[string]any{"purpose": "bundle_signing", "algorithm": alg}})
					t.ExpectProblem(r, 400, "invalid_request")
				}
				alg := profile(t).Algorithms.Sign[0]
				kid := newKey(t, "bundle_signing", alg)
				r := cryptoCall(t, kid, "sign", map[string]any{"algorithm": "HS256", "data": b64u([]byte("x"))})
				t.ExpectProblem(r, 400, "invalid_request")
			}},
		{ID: "T-CRY-04", Title: "키 감싸기·풀기 왕복 (프로파일에 감싸기 알고리즘이 있을 때)", Target: cr,
			Refs: []string{"M-CRY-02", "기초설계 3.4 암호 SPI"}, Run: func(t *kit.T) {
				p := profile(t)
				if len(p.Algorithms.Wrap) == 0 {
					t.Skipf("profile %s has no key wrapping algorithm in 0.9", p.Profile)
				}
				alg := p.Algorithms.Wrap[0]
				kid := newKey(t, "key_wrapping", alg)
				dek := make([]byte, 32)
				_, _ = rand.Read(dek)
				r := cryptoCall(t, kid, "wrap", map[string]any{"algorithm": alg, "plaintext_key": b64u(dek)})
				t.ExpectStatus(r, 200)
				var w struct {
					Wrapped string `json:"wrapped_key"`
				}
				r.JSON(t, &w)
				t.Check(w.Wrapped != "" && w.Wrapped != b64u(dek), "wrapped key equals the plaintext")
				u := cryptoCall(t, kid, "unwrap", map[string]any{"algorithm": alg, "wrapped_key": w.Wrapped})
				t.ExpectStatus(u, 200)
				var out struct {
					Key string `json:"plaintext_key"`
				}
				u.JSON(t, &out)
				t.Check(out.Key == b64u(dek), "unwrap does not return the key")
				bad := []byte(w.Wrapped)
				bad[len(bad)/2] ^= 1
				t.Check(cryptoCall(t, kid, "unwrap", map[string]any{"algorithm": alg, "wrapped_key": string(bad)}).Status == 400, "tampered wrapped key accepted")
			}},
		{ID: "T-CRY-05", Title: "JWKS·키 목록에 비밀 값이 없음 (공개 정보만)", Target: cr,
			Refs: []string{"기초설계 4.7 Key(공개 정보만)", "UT-07"}, Run: func(t *kit.T) {
				kid := newKey(t, "token_signing", profile(t).Algorithms.Sign[0])
				for _, path := range []string{"/crypto/v1/jwks?purpose=token_signing", "/crypto/v1/keys"} {
					r := t.Get(cr, path)
					t.ExpectStatus(r, 200)
					body := string(r.Body)
					t.Check(strings.Contains(body, kid), "%s does not list %s", path, kid)
					for _, secret := range []string{`"d"`, `"private`, `"seed"`, `"k"`} {
						t.Check(!strings.Contains(body, secret), "%s contains %s", path, secret)
					}
				}
			}},
		{ID: "T-CRY-06", Title: "없는 키 → 404 not_found", Target: cr,
			Refs: []string{"UT-09"}, Run: func(t *kit.T) {
				r := cryptoCall(t, "no-such-kid", "sign", map[string]any{"algorithm": "ES256", "data": b64u([]byte("x"))})
				t.ExpectProblem(r, 404, "not_found")
			}},
		{ID: "T-CRY-07", Title: "PEP 인증서 발급: CSR → 테넌트 PEP CA 체인, URI SAN urn:ztop:pep:<id>, 클라이언트 인증 용도", Target: cr,
			Refs: []string{"MS-27", "ZT-PEP-08", "E5"}, Run: func(t *kit.T) {
				k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "anything"}}, k)
				r := t.Post(cr, "/crypto/v1/certificates", map[string]any{"pep_id": "pep-tk-01",
					"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))})
				t.ExpectStatus(r, 201)
				var out struct {
					Chain []string `json:"certificate_chain"`
				}
				r.JSON(t, &out)
				if !t.Check(len(out.Chain) >= 2, "chain has %d certificates, want leaf + CA", len(out.Chain)) {
					return
				}
				parse := func(s string) *x509.Certificate {
					b, _ := pem.Decode([]byte(s))
					if b == nil {
						t.Fatalf("certificate is not PEM")
					}
					c, err := x509.ParseCertificate(b.Bytes)
					if err != nil {
						t.Fatalf("%v", err)
					}
					return c
				}
				leaf, ca := parse(out.Chain[0]), parse(out.Chain[len(out.Chain)-1])
				pool := x509.NewCertPool()
				pool.AddCert(ca)
				_, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
				t.Check(err == nil, "leaf does not verify as a client certificate: %v", err)
				t.Check(len(leaf.URIs) == 1 && leaf.URIs[0].String() == "urn:ztop:pep:pep-tk-01", "URI SAN %v", leaf.URIs)
				t.Check(leaf.Subject.CommonName == "pep-tk-01", "CN %q (CSR subject must not be trusted)", leaf.Subject.CommonName)
				t.Check(leaf.NotAfter.Sub(leaf.NotBefore) <= 400*24*time.Hour, "validity %s too long", leaf.NotAfter.Sub(leaf.NotBefore))
				t.Check(!leaf.IsCA, "leaf is a CA")
			}},
		{ID: "T-CRY-08", Title: "서명이 맞지 않는 CSR·잘못된 pep_id 거부", Target: cr,
			Refs: []string{"MS-27", "UT-09"}, Run: func(t *kit.T) {
				k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "x"}}, k)
				csr[len(csr)-3] ^= 1
				r := t.Do(cr, kit.Req{Method: http.MethodPost, Path: "/crypto/v1/certificates", Raw: true, Body: map[string]any{"pep_id": "pep-x",
					"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))}})
				t.ExpectProblem(r, 400, "invalid_request")
				good, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, k)
				r = t.Do(cr, kit.Req{Method: http.MethodPost, Path: "/crypto/v1/certificates", Raw: true, Body: map[string]any{"pep_id": "../evil id",
					"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: good}))}})
				t.ExpectProblem(r, 400, "invalid_request")
			}},
		{ID: "T-CRY-09", Title: "마스킹 키(HS256): 파생 서브키는 부를 때마다 같고 32바이트, 마스킹 키가 아니면 거부", Target: cr,
			Refs: []string{"D80", "UT-07", "RT-15"}, Run: func(t *kit.T) {
				p := profile(t)
				if !has(p.Algorithms.Mac, "HS256") {
					t.NotImplf("profile %s has no mac algorithm HS256", p.Profile)
				}
				kid := newKey(t, "masking", "HS256")
				derive := func(kid string) (int, string) {
					r := cryptoCall(t, kid, "derive", map[string]any{"algorithm": "HS256"})
					var d struct {
						Kid string `json:"kid"`
						Key string `json:"key"`
					}
					if r.Status == 200 {
						r.JSON(t, &d)
						t.Check(d.Kid == kid, "derived kid %q, want %q", d.Kid, kid)
					}
					return r.Status, d.Key
				}
				st, a := derive(kid)
				if st != 200 {
					t.Fatalf("derive on a masking key: status %d, want 200", st)
				}
				_, b := derive(kid)
				raw, err := base64.RawURLEncoding.DecodeString(a)
				t.Check(err == nil && len(raw) == 32, "subkey is %d bytes, want 32", len(raw))
				t.Check(a == b, "two derivations differ: masking would not correlate")
				sig := newKey(t, "token_signing", "ES256")
				r := cryptoCall(t, sig, "derive", map[string]any{"algorithm": "ES256"})
				t.Check(r.Status == 400, "derive on a signing key: %d, want 400", r.Status)
				r = t.Post(kit.TargetCrypto, "/crypto/v1/keys", map[string]any{"purpose": "masking", "algorithm": "ES256"})
				t.Check(r.Status/100 == 4, "masking key with ES256: %d, want refused", r.Status)
			}},
	}
}
