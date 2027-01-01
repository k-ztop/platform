// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-12-25
// Purpose: Checks every bundle before it is installed: signed file bundles, revision order and the validity period.

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
)

// A signed file bundle (ztop-pdp -bundle-file) carries the bundle to a PDP that cannot reach the
// management server (a separated network, through a cross-domain solution):
//
//	{
//	  "format":     "ztop-bundle-file/v1",
//	  "manifest":   {"type": "ztop-bundle-manifest/v1", "revision": "<tenant>:<set>@<n>",
//	                 "engine": "opa", "digest": "sha256:<hex>", "created_at": "<RFC 3339>",
//	                 "not_after": "<RFC 3339>"},
//	  "signatures": [{"alg": "ES256", "kid": "...", "sig": "..."}],
//	  "content":    { ... bundle content ... }
//	}
//
// signatures sign the canonical JSON (policy.Canonical) of manifest, with the bundle signing key
// and the same algorithm as the content signature of the management server (policy.Signer.Sign).
// manifest.digest is policy.Digest of the canonical content, so the signature covers the
// revision, the validity period and the content together: none of them can be changed or moved
// to another bundle. type, revision and digest are required; engine, created_at and not_after
// are optional (no not_after = the bundle does not expire). Any other manifest member is refused:
// a signed statement this PDP does not understand must not be dropped silently.
const (
	FileBundleFormat   = "ztop-bundle-file/v1"
	BundleManifestType = "ztop-bundle-manifest/v1"
	// DefaultExpiryGrace is how long a bundle is still used after manifest.not_after.
	DefaultExpiryGrace = 24 * time.Hour
)

// BundleManifest is the signed part of a file bundle.
type BundleManifest struct {
	Type      string `json:"type"`
	Revision  string `json:"revision"`
	Engine    string `json:"engine,omitempty"`
	Digest    string `json:"digest"`
	CreatedAt string `json:"created_at,omitempty"`
	NotAfter  string `json:"not_after,omitempty"`
}

type fileBundle struct {
	Format     string             `json:"format"`
	Manifest   json.RawMessage    `json:"manifest"`
	Signatures []policy.Signature `json:"signatures"`
	Content    json.RawMessage    `json:"content"`
	// the unsigned development form {revision, engine, content} (testkit fixture `bundle`)
	Revision string `json:"revision"`
}

// SignFileBundle builds a signed file bundle from bundle content (any JSON form): the reference
// for whoever writes the file. m.Type and m.Digest are filled in.
func SignFileBundle(s *policy.Signer, m BundleManifest, content []byte) ([]byte, error) {
	c, err := policy.Canonical(content)
	if err != nil {
		return nil, err
	}
	m.Type, m.Digest = BundleManifestType, policy.Digest(c)
	mj, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	mc, err := policy.Canonical(mj)
	if err != nil {
		return nil, err
	}
	sig, err := s.Sign([]byte(mc))
	if err != nil {
		return nil, err
	}
	return json.Marshal(map[string]any{"format": FileBundleFormat, "manifest": json.RawMessage(mc),
		"signatures": []policy.Signature{sig}, "content": json.RawMessage(c)})
}

// BundleGuard decides whether a bundle may be installed, for both ways a bundle arrives (file
// and fetch): a file bundle's signature and digest, the revision order (never back to an older
// revision, also after a restart when StateFile is set) and the validity period.
type BundleGuard struct {
	Trusted map[string]*ecdsa.PublicKey // kid -> bundle signing key
	// AllowStub accepts bundles nobody can verify: the stub-hs256 signature and the unsigned
	// development file {revision, engine, content}. Development only, never with real policies.
	AllowStub bool
	// Grace is how long a bundle is used after its not_after; after that every request is denied.
	Grace time.Duration
	// StateFile keeps the highest revision installed per policy set, so a restart does not forget
	// it. Empty = memory only.
	StateFile string
	Now       func() time.Time // nil = time.Now
	Log       *slog.Logger

	mu     sync.Mutex
	floors map[string]bundleFloor // "<tenant>:<set>" -> highest revision installed
}

type bundleFloor struct {
	N      uint64 `json:"n"`
	Digest string `json:"digest"`
}

type bundleState struct {
	Floors map[string]bundleFloor `json:"floors"`
}

// LoadState reads StateFile. A missing file is an empty state; a file that cannot be read or
// parsed is an error (the PDP must not start as if nothing had ever been installed).
func (g *BundleGuard) LoadState() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.floors = map[string]bundleFloor{}
	if g.StateFile == "" {
		return nil
	}
	b, err := os.ReadFile(g.StateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var st bundleState
	if err := json.Unmarshal(b, &st); err != nil {
		return fmt.Errorf("%s: %w", g.StateFile, err)
	}
	if st.Floors != nil {
		g.floors = st.Floors
	}
	return nil
}

func (g *BundleGuard) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// splitRevision reads <tenant>:<set>@<n>.
func splitRevision(rev string) (string, uint64, error) {
	i := strings.LastIndexByte(rev, '@')
	if i <= 0 || !strings.Contains(rev[:i], ":") {
		return "", 0, fmt.Errorf("revision %q is not <tenant>:<set>@<n>", rev)
	}
	n, err := strconv.ParseUint(rev[i+1:], 10, 64)
	if err != nil {
		return "", 0, fmt.Errorf("revision %q is not <tenant>:<set>@<n>", rev)
	}
	return rev[:i], n, nil
}

// Admit refuses a revision older than the highest one installed for its policy set, and other
// content under that same revision.
func (g *BundleGuard) Admit(rev, digest string) error {
	set, n, err := splitRevision(rev)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	f, ok := g.floors[set]
	switch {
	case !ok || n > f.N:
		return nil
	case n < f.N:
		return fmt.Errorf("revision %s is older than the installed revision %s@%d", rev, set, f.N)
	case digest != f.Digest:
		return fmt.Errorf("revision %s was installed with other content (digest %s, now %s)", rev, f.Digest, digest)
	}
	return nil
}

// Commit records an installed revision, in StateFile first: when that cannot be written the
// bundle must not be installed (a restart would accept an older one).
func (g *BundleGuard) Commit(rev, digest string) error {
	set, n, err := splitRevision(rev)
	if err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.floors == nil {
		g.floors = map[string]bundleFloor{}
	}
	if f, ok := g.floors[set]; ok && f.N == n && f.Digest == digest {
		return nil
	}
	next := map[string]bundleFloor{}
	for k, v := range g.floors {
		next[k] = v
	}
	next[set] = bundleFloor{N: n, Digest: digest}
	if g.StateFile != "" {
		b, _ := json.Marshal(bundleState{Floors: next})
		tmp, err := os.CreateTemp(filepath.Dir(g.StateFile), filepath.Base(g.StateFile)+".*")
		if err != nil {
			return fmt.Errorf("bundle state: %w", err)
		}
		_, werr := tmp.Write(b)
		if serr := tmp.Sync(); werr == nil {
			werr = serr
		}
		if cerr := tmp.Close(); werr == nil {
			werr = cerr
		}
		if werr == nil {
			werr = os.Rename(tmp.Name(), g.StateFile)
		}
		if werr != nil {
			_ = os.Remove(tmp.Name())
			return fmt.Errorf("bundle state: %w", werr)
		}
	}
	g.floors = next
	return nil
}

// verifySigs accepts signatures of a trusted key, or only stub signatures when AllowStub is on.
func verifySigs(signed []byte, sigs []policy.Signature, trusted map[string]*ecdsa.PublicKey, allowStub bool) (stub bool, err error) {
	if err := policy.VerifyBundle(signed, sigs, trusted); err != nil {
		if !allowStub || !onlyStub(sigs) {
			return false, err
		}
		return true, nil
	}
	return false, nil
}

// InstallFile checks the file bundle in raw and installs it. On any error nothing changes: the
// server keeps the bundle it has.
func (g *BundleGuard) InstallFile(ctx context.Context, srv *Server, raw []byte) (string, error) {
	var f fileBundle
	if err := json.Unmarshal(raw, &f); err != nil {
		return "", fmt.Errorf("bundle file: %w", err)
	}
	var m BundleManifest
	var notAfter time.Time
	if f.Format == "" && len(f.Manifest) == 0 {
		if !g.AllowStub {
			return "", errors.New("bundle file refused: not signed (no manifest and signatures)")
		}
		c, err := policy.Canonical(f.Content)
		if err != nil {
			return "", fmt.Errorf("bundle content: %w", err)
		}
		m = BundleManifest{Revision: f.Revision, Digest: policy.Digest(c)}
		g.Log.Warn("unsigned bundle file accepted (development only)", "revision", m.Revision)
	} else {
		if f.Format != FileBundleFormat {
			return "", fmt.Errorf("bundle file refused: format %q, want %s", f.Format, FileBundleFormat)
		}
		mc, err := policy.Canonical(f.Manifest)
		if err != nil {
			return "", fmt.Errorf("bundle file refused: manifest: %w", err)
		}
		stub, err := verifySigs([]byte(mc), f.Signatures, g.Trusted, g.AllowStub)
		if err != nil {
			return "", fmt.Errorf("bundle file refused: %w", err)
		}
		dec := json.NewDecoder(bytes.NewReader(f.Manifest))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&m); err != nil {
			return "", fmt.Errorf("bundle file refused: manifest: %w", err)
		}
		if m.Type != BundleManifestType {
			return "", fmt.Errorf("bundle file refused: manifest type %q, want %s", m.Type, BundleManifestType)
		}
		c, err := policy.Canonical(f.Content)
		if err != nil {
			return "", fmt.Errorf("bundle %s refused: content: %w", m.Revision, err)
		}
		if d := policy.Digest(c); d != m.Digest {
			return "", fmt.Errorf("bundle %s refused: content digest %s does not match the signed digest %s", m.Revision, d, m.Digest)
		}
		if m.NotAfter != "" {
			if notAfter, err = time.Parse(time.RFC3339, m.NotAfter); err != nil {
				return "", fmt.Errorf("bundle %s refused: not_after: %w", m.Revision, err)
			}
		}
		if stub {
			g.Log.Warn("bundle accepted with the stub signature (development only)", "revision", m.Revision)
		}
	}
	if err := g.Install(ctx, srv, m.Revision, m.Digest, f.Content, notAfter); err != nil {
		return "", err
	}
	return m.Revision, nil
}

// Install is the last step of both ways: revision order, validity period, compile, record,
// switch. content was verified by the caller; a zero notAfter means no expiry.
func (g *BundleGuard) Install(ctx context.Context, srv *Server, rev, digest string, content []byte, notAfter time.Time) error {
	if err := g.Admit(rev, digest); err != nil {
		return fmt.Errorf("bundle refused: %w", err)
	}
	var deadline time.Time
	if !notAfter.IsZero() {
		deadline = notAfter.Add(g.Grace)
		now := g.now()
		if !now.Before(deadline) {
			return fmt.Errorf("bundle %s refused: expired at %s (grace %s)", rev, notAfter.UTC().Format(time.RFC3339), g.Grace)
		}
		if !now.Before(notAfter) {
			g.Log.Warn("bundle is past its not_after; used until the grace time ends", "revision", rev,
				"not_after", notAfter.UTC().Format(time.RFC3339), "denied_from", deadline.UTC().Format(time.RFC3339))
		}
	}
	b, err := policy.LoadWith(ctx, rev, content, srv.Engines())
	if err != nil {
		return fmt.Errorf("bundle %s: %w", rev, err)
	}
	if err := g.Commit(rev, digest); err != nil {
		return fmt.Errorf("bundle %s refused: %w", rev, err)
	}
	srv.SetBundleUntil(b, notAfter, deadline)
	return nil
}
