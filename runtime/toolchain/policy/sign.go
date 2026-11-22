// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: ES256 signing of policy bundle content and signature types.

package policy

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
)

// Signature is a Bundle.signatures entry. sig = base64url of the ES256 signature (r||s) over
// the canonical content bytes (MS-30 header X-Ztop-Bundle-Signatures carries the list).
type Signature struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Sig string `json:"sig"`
}

// Signer signs bundle content. 0.9: an ES256 key file; ztop-crypto (B6) replaces it.
type Signer struct {
	key *ecdsa.PrivateKey
	Kid string
}

// LoadSigner reads a PKCS#8 or SEC1 EC P-256 private key (PEM).
func LoadSigner(file string) (*Signer, error) {
	b, err := os.ReadFile(file) //nolint:gosec // path from the operator's configuration
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM block in " + file)
	}
	var k any
	if k, err = x509.ParsePKCS8PrivateKey(blk.Bytes); err != nil {
		if k, err = x509.ParseECPrivateKey(blk.Bytes); err != nil {
			return nil, fmt.Errorf("signing key: %w", err)
		}
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve.Params().Name != "P-256" {
		return nil, errors.New("signing key must be EC P-256 (ES256)")
	}
	return NewSigner(ec)
}

// NewSigner wraps a key; kid is the base64url SHA-256 of the SPKI.
func NewSigner(k *ecdsa.PrivateKey) (*Signer, error) {
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(spki)
	return &Signer{key: k, Kid: base64.RawURLEncoding.EncodeToString(h[:16])}, nil
}

// Public returns the public key.
func (s *Signer) Public() crypto.PublicKey { return &s.key.PublicKey }

// Sign signs content.
func (s *Signer) Sign(content []byte) (Signature, error) {
	d := sha256.Sum256(content)
	r, v, err := ecdsa.Sign(rand.Reader, s.key, d[:])
	if err != nil {
		return Signature{}, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	v.FillBytes(sig[32:])
	return Signature{Alg: "ES256", Kid: s.Kid, Sig: base64.RawURLEncoding.EncodeToString(sig)}, nil
}

// VerifyBundle checks that at least one signature verifies with a trusted key. The stub
// algorithm of the management server's test double (stub-hs256) and every symmetric
// algorithm are refused.
func VerifyBundle(content []byte, sigs []Signature, trusted map[string]*ecdsa.PublicKey) error {
	d := sha256.Sum256(content)
	for _, s := range sigs {
		if s.Alg != "ES256" {
			continue
		}
		pub, ok := trusted[s.Kid]
		if !ok {
			continue
		}
		raw, err := base64.RawURLEncoding.DecodeString(s.Sig)
		if err != nil || len(raw) != 64 {
			continue
		}
		if ecdsa.Verify(pub, d[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])) {
			return nil
		}
	}
	return errors.New("no valid bundle signature from a trusted key")
}
