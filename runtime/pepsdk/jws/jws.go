// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Compact JWS verification with public JWKs for decision tokens.

// Package jws verifies compact JWS with public JWKs (decision tokens). Only asymmetric
// algorithms; "none" and HMAC are always refused. A copy of runtime/internal/jose so the SDK
// has no dependency on runtime internals (it moves to k-ztop/sdk later).
package jws

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// JWK is a public JSON Web Key (RFC 7517).
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	K   string `json:"k,omitempty"` // symmetric - must never appear in a JWKS
}

// JWKS is a JWK Set.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWS is a parsed compact JWS.
type JWS struct {
	Header    map[string]any
	Payload   []byte
	Signed    []byte // header.payload
	Signature []byte
}

// ParseJWS splits a compact JWS.
func ParseJWS(s string) (*JWS, error) {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS (3 parts)")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	var h map[string]any
	if err := json.Unmarshal(hb, &h); err != nil {
		return nil, fmt.Errorf("header: %w", err)
	}
	p, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("payload: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	return &JWS{Header: h, Payload: p, Signed: []byte(parts[0] + "." + parts[1]), Signature: sig}, nil
}

// Alg returns the header alg.
func (j *JWS) Alg() string { s, _ := j.Header["alg"].(string); return s }

// Kid returns the header kid.
func (j *JWS) Kid() string { s, _ := j.Header["kid"].(string); return s }

// AllowedAlgs is the asymmetric allow list (algorithm registry, basic design 3.1).
var AllowedAlgs = map[string]bool{"ES256": true, "ES384": true, "EdDSA": true, "RS256": true, "PS256": true}

// Verify checks the signature with the key of the same kid in set.
func (j *JWS) Verify(set JWKS) error {
	alg := j.Alg()
	if !AllowedAlgs[alg] {
		return fmt.Errorf("algorithm %q is not allowed", alg)
	}
	for _, k := range set.Keys {
		if k.Kid != "" && k.Kid != j.Kid() {
			continue
		}
		if k.Alg != "" && k.Alg != alg {
			continue
		}
		pub, err := k.Public()
		if err != nil {
			return err
		}
		return verifySig(alg, pub, j.Signed, j.Signature)
	}
	return fmt.Errorf("no key with kid %q", j.Kid())
}

// Public converts a JWK into a Go public key.
func (k JWK) Public() (crypto.PublicKey, error) {
	switch k.Kty {
	case "EC":
		var c elliptic.Curve
		switch k.Crv {
		case "P-256":
			c = elliptic.P256()
		case "P-384":
			c = elliptic.P384()
		default:
			return nil, fmt.Errorf("curve %q", k.Crv)
		}
		size := (c.Params().BitSize + 7) / 8
		x, err1 := base64.RawURLEncoding.DecodeString(k.X)
		y, err2 := base64.RawURLEncoding.DecodeString(k.Y)
		if err1 != nil || err2 != nil || len(x) != size || len(y) != size {
			return nil, errors.New("bad EC key")
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(c, append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil, fmt.Errorf("bad EC key: %w", err)
		}
		return pub, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("curve %q", k.Crv)
		}
		b, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(b) != ed25519.PublicKeySize {
			return nil, errors.New("bad Ed25519 key")
		}
		return ed25519.PublicKey(b), nil
	case "RSA":
		n, err1 := b64int(k.N)
		e, err2 := b64int(k.E)
		if err1 != nil || err2 != nil || n.BitLen() < 2048 {
			return nil, errors.New("bad or short RSA key")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	case "oct":
		return nil, errors.New("symmetric key in a JWKS")
	}
	return nil, fmt.Errorf("kty %q", k.Kty)
}

func verifySig(alg string, pub crypto.PublicKey, signed, sig []byte) error {
	switch alg {
	case "ES256", "ES384":
		p, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("key type does not match alg")
		}
		size := 32
		var h []byte
		if alg == "ES384" {
			size = 48
			s := sha512.Sum384(signed)
			h = s[:]
		} else {
			s := sha256.Sum256(signed)
			h = s[:]
		}
		if len(sig) != 2*size {
			return errors.New("bad ECDSA signature length")
		}
		r := new(big.Int).SetBytes(sig[:size])
		s := new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(p, h, r, s) {
			return errors.New("signature does not verify")
		}
		return nil
	case "EdDSA":
		p, ok := pub.(ed25519.PublicKey)
		if !ok || !ed25519.Verify(p, signed, sig) {
			return errors.New("signature does not verify")
		}
		return nil
	case "RS256", "PS256":
		p, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("key type does not match alg")
		}
		h := sha256.Sum256(signed)
		if alg == "RS256" {
			return rsa.VerifyPKCS1v15(p, crypto.SHA256, h[:], sig)
		}
		return rsa.VerifyPSS(p, crypto.SHA256, h[:], sig, nil)
	}
	return fmt.Errorf("algorithm %q", alg)
}

func b64int(s string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, errors.New("bad base64url integer")
	}
	return new(big.Int).SetBytes(b), nil
}
