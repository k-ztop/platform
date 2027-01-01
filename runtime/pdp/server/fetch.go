// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Polls the management server for policy bundles and installs them after signature and digest checks.

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
)

// BundleFetcher polls the management server for the latest published bundle of a policy set
// (GET /bundles/v1/{set}/latest, ETag / If-None-Match → 304) and installs it after checking
// the signatures (X-Ztop-Bundle-Signatures, MS-30) and the digest. A bundle that fails any
// check is refused and the previous one stays in use.
type BundleFetcher struct {
	Base      string // management server base URL (tenant admin host)
	PolicySet string
	HTTP      *http.Client
	Token     func(ctx context.Context) (string, error) // runtime role token (Bundle:get); nil = mTLS only
	Forget    func()                                    // drops a cached token after 401/403 (nil = none)
	Trusted   map[string]*ecdsa.PublicKey               // kid -> bundle signing key
	// AllowStub accepts the management server's test signature (stub-hs256) without checking.
	// Development only, never with real policies.
	AllowStub bool
	// Guard refuses a revision older than the installed one (nil = not checked).
	Guard *BundleGuard
	// Link is told of every round: a round that ends without an error is a contact with the
	// centre (nil = not tracked).
	Link     *CentralLink
	Interval time.Duration
	Log      *slog.Logger

	etag string
}

// LoadTrustedKeys reads PEM public keys (PKIX); kid is the base64url SHA-256 of the SPKI,
// first 16 bytes, the same as policy.NewSigner.
func LoadTrustedKeys(file string) (map[string]*ecdsa.PublicKey, error) {
	b, err := os.ReadFile(file) //nolint:gosec // operator's configuration
	if err != nil {
		return nil, err
	}
	out := map[string]*ecdsa.PublicKey{}
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		ec, ok := k.(*ecdsa.PublicKey)
		if !ok {
			return nil, errors.New("bundle keys must be EC P-256")
		}
		out[Kid(ec)] = ec
	}
	if len(out) == 0 {
		return nil, errors.New("no public key in " + file)
	}
	return out, nil
}

// Kid returns the key ID of a bundle signing key.
func Kid(k *ecdsa.PublicKey) string {
	spki, _ := x509.MarshalPKIXPublicKey(k)
	h := sha256.Sum256(spki)
	return base64.RawURLEncoding.EncodeToString(h[:16])
}

// Run polls until ctx ends.
func (f *BundleFetcher) Run(ctx context.Context, srv *Server) {
	if f.Interval == 0 {
		f.Interval = 10 * time.Second
	}
	for {
		if err := f.Round(ctx, srv); err != nil {
			f.Log.Warn("bundle fetch", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(f.Interval):
		}
	}
}

// Round is one poll: Once, and its result told to Link (a round without an error is a contact
// with the centre; an answer that cannot be used - an error status, a bundle that fails a check -
// is not, so the PDP does not count itself in contact with a centre it cannot take policy from).
func (f *BundleFetcher) Round(ctx context.Context, srv *Server) error {
	err := f.Once(ctx, srv)
	f.Link.Report(err == nil)
	return err
}

// Once fetches and installs the latest bundle if it changed.
func (f *BundleFetcher) Once(ctx context.Context, srv *Server) error {
	u := strings.TrimRight(f.Base, "/") + "/bundles/v1/" + url.PathEscape(f.PolicySet) + "/latest"
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	if f.etag != "" {
		req.Header.Set("If-None-Match", f.etag)
	}
	if f.Token != nil {
		tok, err := f.Token(cctx)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	res, err := f.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusNotModified:
		return nil
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		if f.Forget != nil {
			f.Forget() // a fresh token on the next round
		}
		return fmt.Errorf("bundle server answered %d", res.StatusCode)
	default:
		return fmt.Errorf("bundle server answered %d", res.StatusCode)
	}
	content, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return err
	}
	rev := res.Header.Get("X-Ztop-Bundle-Revision")
	if rev == "" {
		return errors.New("no X-Ztop-Bundle-Revision")
	}
	digest := policy.Digest(string(content))
	if et := strings.Trim(res.Header.Get("ETag"), `"`); et != "" && et != digest {
		return fmt.Errorf("bundle %s: ETag %s does not match the content digest %s", rev, et, digest)
	}
	sigs, err := decodeSignatures(res.Header.Get("X-Ztop-Bundle-Signatures"))
	if err != nil {
		return fmt.Errorf("bundle %s: %w", rev, err)
	}
	if err := policy.VerifyBundle(content, sigs, f.Trusted); err != nil {
		if !f.AllowStub || !onlyStub(sigs) {
			return fmt.Errorf("bundle %s refused: %w", rev, err)
		}
		f.Log.Warn("bundle accepted with the stub signature (development only)", "revision", rev)
	}
	if f.Guard != nil {
		// the fetched form has no signed validity period: no expiry
		if err := f.Guard.Install(ctx, srv, rev, digest, content, time.Time{}); err != nil {
			return err
		}
	} else {
		b, err := policy.LoadWith(ctx, rev, content, srv.Engines())
		if err != nil {
			return fmt.Errorf("bundle %s: %w", rev, err)
		}
		srv.SetBundle(b)
	}
	f.etag = res.Header.Get("ETag")
	f.Log.Info("bundle installed", "revision", rev, "digest", digest)
	return nil
}

// decodeSignatures reads the header: base64url of a JSON list of {alg, kid, sig} (MS-30, draft).
func decodeSignatures(h string) ([]policy.Signature, error) {
	if h == "" {
		return nil, errors.New("no X-Ztop-Bundle-Signatures")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(h, "="))
	if err != nil {
		return nil, errors.New("X-Ztop-Bundle-Signatures is not base64url")
	}
	var sigs []policy.Signature
	if err := json.Unmarshal(raw, &sigs); err != nil {
		return nil, errors.New("X-Ztop-Bundle-Signatures is not a JSON list")
	}
	return sigs, nil
}

func onlyStub(sigs []policy.Signature) bool {
	for _, s := range sigs {
		if s.Alg != "stub-hs256" {
			return false
		}
	}
	return len(sigs) > 0
}
