// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Signs decision tokens with a per-instance ES256 key.

package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
)

// TokenSigner issues decision tokens (D21) with an ES256 key of this PDP instance. Until RP-02
// is decided the key is made at start and published in the tenant JWKS (KR-5, draft); every
// restart rotates it, so receivers must refresh the JWKS on an unknown kid.
type TokenSigner struct {
	key *ecdsa.PrivateKey
	kid string
	now func() time.Time
}

// NewTokenSigner makes a fresh instance key.
func NewTokenSigner() (*TokenSigner, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(spki)
	return &TokenSigner{key: k, kid: base64.RawURLEncoding.EncodeToString(h[:12]), now: time.Now}, nil
}

// JWK returns the public key.
func (t *TokenSigner) JWK() map[string]any {
	b, _ := t.key.PublicKey.Bytes() // 0x04 || X || Y
	return map[string]any{"kty": "EC", "crv": "P-256", "kid": t.kid, "alg": "ES256", "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(b[1:33]), "y": base64.RawURLEncoding.EncodeToString(b[33:65])}
}

// ErrNoIssuer: the request names no IdP (subject.properties.issuer), so the permit gets no
// decision token (ztop_idp is a required claim). A PEP that does not use decision tokens sends
// such requests on every decision: a normal answer, not a failure.
var ErrNoIssuer = errors.New("subject.properties.issuer missing: no ztop_idp for the token")

// Issue signs the token of a permit. It returns the token and its jti.
// revGen is the current revocation generation (RT-02).
func (t *TokenSigner) Issue(iss string, req map[string]any, res policy.Result, decisionID, rev, x5t, acr string, revGen int64) (string, string, error) {
	idp := str(path(req, "subject", "properties", "issuer"))
	if idp == "" {
		return "", "", ErrNoIssuer
	}
	now := t.now().Unix()
	amr := []string{}
	if l, ok := path(req, "subject", "properties", "amr").([]any); ok && acr != "" {
		for _, v := range l {
			if s, ok := v.(string); ok {
				amr = append(amr, s)
			}
		}
	}
	jti := newUUIDv7()
	claims := map[string]any{
		"iss": iss, "sub": str(path(req, "subject", "id")), "ztop_idp": idp,
		"aud":      str(path(req, "resource", "id")), // KR-5: aud = the protected resource
		"ztop_res": map[string]any{"type": str(path(req, "resource", "type")), "id": str(path(req, "resource", "id"))},
		"ztop_act": str(path(req, "action", "name")),
		"acr":      acr, "amr": amr, "decision_id": decisionID, "policy_rev": rev, "rev_gen": revGen,
		"obl": res.ObligationTypes(), "iat": now, "nbf": now, "exp": now + int64(res.TTL), "jti": jti,
		"cnf": map[string]any{"x5t#S256": x5t},
	}
	if len(res.Obligations) > 0 {
		obl := make([]any, 0, len(res.Obligations))
		for _, o := range res.Obligations {
			obl = append(obl, o)
		}
		claims["ztop_obl"] = obl // types with params, signed (KR-24)
	}
	if sid := str(path(req, "context", "session_id")); sid != "" {
		claims["sid"] = sid
	}
	// auth_time of the subject when the PEP passes it (step-up max_age check, review 4-11).
	if at, ok := num(path(req, "subject", "properties", "auth_time")); ok && at > 0 {
		claims["auth_time"] = int64(at)
	}
	hb, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": t.kid, "typ": "ztop-dt+jwt"})
	pb, err := json.Marshal(claims)
	if err != nil {
		return "", "", err
	}
	signed := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	d := sha256.Sum256([]byte(signed))
	r, sv, err := ecdsa.Sign(rand.Reader, t.key, d[:])
	if err != nil {
		return "", "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sv.FillBytes(sig[32:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig), jti, nil
}

func num(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}
