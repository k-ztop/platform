// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-12-25
// Purpose: Tests that file bundles are refused unless signed, unchanged, newer and inside their validity period.

package server_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/pdp/server"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// fileBundle signs the fixture content as revision default:conformance@n. note changes the
// content without changing what it decides.
func fileBundle(t *testing.T, s *policy.Signer, n, note, notAfter string) []byte {
	t.Helper()
	c := fixtures.BundleContent()
	if note != "" {
		c["x_note"] = note
	}
	raw, _ := json.Marshal(c)
	b, err := server.SignFileBundle(s, server.BundleManifest{Revision: "default:conformance@" + n, Engine: "opa",
		CreatedAt: "2026-12-25T00:00:00Z", NotAfter: notAfter}, raw)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func guardFor(s *policy.Signer) *server.BundleGuard {
	g := &server.BundleGuard{Log: quiet, Grace: time.Hour}
	if s != nil {
		g.Trusted = map[string]*ecdsa.PublicKey{s.Kid: s.Public().(*ecdsa.PublicKey)}
	}
	return g
}

// edit changes one member of the file bundle's top-level object.
func edit(t *testing.T, file []byte, f func(m map[string]json.RawMessage)) []byte {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(file, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	out, _ := json.Marshal(m)
	return out
}

func TestFileBundleSignature(t *testing.T) {
	ctx := context.Background()
	s := signer(t)
	good := fileBundle(t, s, "2", "", "")
	unsigned, _ := json.Marshal(fixtures.BundleFile())

	refused := map[string][]byte{
		"content changed": edit(t, good, func(m map[string]json.RawMessage) {
			m["content"] = bytes.Replace(m["content"], []byte(`"risk_deny":`), []byte(`"risk_deny":1`), 1)
		}),
		"manifest revision changed": edit(t, good, func(m map[string]json.RawMessage) {
			m["manifest"] = bytes.Replace(m["manifest"], []byte("@2"), []byte("@9"), 1)
		}),
		"manifest not_after added": edit(t, good, func(m map[string]json.RawMessage) {
			m["manifest"] = bytes.Replace(m["manifest"], []byte(`{"created_at"`), []byte(`{"not_after":"2099-01-01T00:00:00Z","created_at"`), 1)
		}),
		"no signatures":    edit(t, good, func(m map[string]json.RawMessage) { delete(m, "signatures") }),
		"empty signatures": edit(t, good, func(m map[string]json.RawMessage) { m["signatures"] = []byte("[]") }),
		"stub signature": edit(t, good, func(m map[string]json.RawMessage) {
			m["signatures"] = []byte(`[{"alg":"stub-hs256","kid":"stub","sig":"AAAA"}]`)
		}),
		"signed by another key":                fileBundle(t, signer(t), "2", "", ""),
		"unsigned {revision, engine, content}": unsigned,
		"another format":                       edit(t, good, func(m map[string]json.RawMessage) { m["format"] = []byte(`"ztop-bundle-file/v9"`) }),
		"not JSON":                             []byte("{"),
	}
	for name, file := range refused {
		t.Run(name, func(t *testing.T) {
			srv := server.New(server.Config{Tenant: "default", Log: quiet})
			if _, err := guardFor(s).InstallFile(ctx, srv, file); err == nil || srv.Bundle() != nil {
				t.Fatalf("installed (err %v)", err)
			}
		})
	}
	if !bytes.Contains(refused["content changed"], []byte(`"risk_deny":1`)) {
		t.Fatal("the content was not changed: the case tests nothing")
	}

	t.Run("signed bundle installed", func(t *testing.T) {
		srv := server.New(server.Config{Tenant: "default", Log: quiet})
		rev, err := guardFor(s).InstallFile(ctx, srv, good)
		if err != nil || rev != "default:conformance@2" || srv.Bundle() == nil || srv.Bundle().Revision != rev {
			t.Fatalf("rev %q, err %v", rev, err)
		}
	})
	t.Run("a refused bundle keeps the previous one", func(t *testing.T) {
		srv := server.New(server.Config{Tenant: "default", Log: quiet})
		g := guardFor(s)
		if _, err := g.InstallFile(ctx, srv, good); err != nil {
			t.Fatal(err)
		}
		for name, file := range refused {
			if _, err := g.InstallFile(ctx, srv, file); err == nil {
				t.Errorf("%s: installed", name)
			}
		}
		if b := srv.Bundle(); b == nil || b.Revision != "default:conformance@2" {
			t.Fatalf("bundle now %v", b)
		}
	})
	t.Run("a manifest member the PDP does not know is refused", func(t *testing.T) {
		mc, _ := policy.Canonical([]byte(`{"type":"ztop-bundle-manifest/v1","revision":"default:conformance@2","digest":"sha256:00","not_before":"2099-01-01T00:00:00Z"}`))
		sig, _ := s.Sign([]byte(mc))
		sj, _ := json.Marshal([]policy.Signature{sig})
		file := edit(t, good, func(m map[string]json.RawMessage) { m["manifest"], m["signatures"] = []byte(mc), sj })
		srv := server.New(server.Config{Tenant: "default", Log: quiet})
		if _, err := guardFor(s).InstallFile(ctx, srv, file); err == nil || !strings.Contains(err.Error(), "not_before") {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("bundle content signed as a manifest is refused", func(t *testing.T) {
		// the management server signs content with the same key: that signature must not pass for a manifest
		var m map[string]json.RawMessage
		_ = json.Unmarshal(good, &m)
		sig, _ := s.Sign(m["content"])
		sj, _ := json.Marshal([]policy.Signature{sig})
		file := edit(t, good, func(f map[string]json.RawMessage) { f["manifest"], f["signatures"] = m["content"], sj })
		srv := server.New(server.Config{Tenant: "default", Log: quiet})
		if _, err := guardFor(s).InstallFile(ctx, srv, file); err == nil || srv.Bundle() != nil {
			t.Fatalf("installed (err %v)", err)
		}
	})
	t.Run("AllowStub accepts the stub signature and the unsigned file", func(t *testing.T) {
		for name, file := range map[string][]byte{"stub": refused["stub signature"], "unsigned": unsigned} {
			srv := server.New(server.Config{Tenant: "default", Log: quiet})
			g := guardFor(s)
			g.AllowStub = true
			if _, err := g.InstallFile(ctx, srv, file); err != nil || srv.Bundle() == nil {
				t.Errorf("%s: %v", name, err)
			}
			// the stub option does not open the checks a stub bundle can still pass
			if _, err := g.InstallFile(ctx, srv, refused["content changed"]); err == nil {
				t.Errorf("%s: changed content installed with AllowStub", name)
			}
		}
	})
}

func TestBundleRevisionOrder(t *testing.T) {
	ctx := context.Background()
	s := signer(t)
	state := filepath.Join(t.TempDir(), "bundle-state.json")
	newGuard := func(file string) *server.BundleGuard {
		g := guardFor(s)
		g.StateFile = file
		if err := g.LoadState(); err != nil {
			t.Fatal(err)
		}
		return g
	}
	srv := server.New(server.Config{Tenant: "default", Log: quiet})
	g := newGuard(state)
	install := func(g *server.BundleGuard, srv *server.Server, n, note string) error {
		_, err := g.InstallFile(ctx, srv, fileBundle(t, s, n, note, ""))
		return err
	}
	if err := install(g, srv, "2", ""); err != nil {
		t.Fatal(err)
	}
	if err := install(g, srv, "1", ""); err == nil || !strings.Contains(err.Error(), "older") {
		t.Fatalf("older revision: %v", err)
	}
	if srv.Bundle().Revision != "default:conformance@2" {
		t.Fatalf("bundle now %s", srv.Bundle().Revision)
	}
	if err := install(g, srv, "2", ""); err != nil {
		t.Fatalf("the same bundle again: %v", err)
	}
	if err := install(g, srv, "2", "other"); err == nil {
		t.Fatal("other content under the installed revision was installed")
	}
	if err := install(g, srv, "10", ""); err != nil { // numbers, not strings: 10 > 2
		t.Fatal(err)
	}

	t.Run("after a restart with the state file", func(t *testing.T) {
		srv := server.New(server.Config{Tenant: "default", Log: quiet})
		g := newGuard(state)
		if err := install(g, srv, "2", ""); err == nil || srv.Bundle() != nil {
			t.Fatalf("older revision installed after a restart: %v", err)
		}
		if err := install(g, srv, "10", ""); err != nil {
			t.Fatalf("the installed revision again: %v", err)
		}
	})
	t.Run("state file that cannot be written refuses the bundle", func(t *testing.T) {
		srv := server.New(server.Config{Tenant: "default", Log: quiet})
		g := newGuard(filepath.Join(t.TempDir(), "no-such-dir", "state.json"))
		if err := install(g, srv, "3", ""); err == nil || srv.Bundle() != nil {
			t.Fatalf("installed without recording the revision: %v", err)
		}
	})
	t.Run("broken state file stops", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "state.json")
		_ = os.WriteFile(f, []byte("{"), 0o600)
		g := guardFor(s)
		g.StateFile = f
		if err := g.LoadState(); err == nil {
			t.Fatal("a broken state file was read as an empty one")
		}
	})
	t.Run("revision without a number", func(t *testing.T) {
		raw, _ := json.Marshal(fixtures.BundleContent())
		file, _ := server.SignFileBundle(s, server.BundleManifest{Revision: "latest"}, raw)
		srv := server.New(server.Config{Tenant: "default", Log: quiet})
		if _, err := guardFor(s).InstallFile(ctx, srv, file); err == nil {
			t.Fatal("installed")
		}
	})
	t.Run("fetched bundles too", func(t *testing.T) {
		bs := newBundle(t, s)
		ts := httptest.NewServer(bs)
		defer ts.Close()
		srv := server.New(server.Config{Tenant: "default", Log: quiet})
		g := guardFor(s)
		f := &server.BundleFetcher{Base: ts.URL, PolicySet: fixtures.PolicySet, HTTP: http.DefaultClient, Trusted: g.Trusted, Guard: g, Log: quiet}
		bs.rev = "default:conformance@5"
		if err := f.Once(ctx, srv); err != nil {
			t.Fatal(err)
		}
		bs.rev, bs.etag = "default:conformance@4", "" // an older answer (no ETag: not a 304)
		if err := f.Once(ctx, srv); err == nil || !strings.Contains(err.Error(), "older") {
			t.Fatalf("older fetched revision: %v", err)
		}
		if srv.Bundle().Revision != "default:conformance@5" {
			t.Fatalf("bundle now %s", srv.Bundle().Revision)
		}
	})
}

func TestBundleExpiry(t *testing.T) {
	ctx := context.Background()
	s := signer(t)
	notAfter := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	now := notAfter.Add(-time.Hour)
	clock := func() time.Time { return now }
	srv := server.New(server.Config{Tenant: "default", Insecure: true, Log: quiet})
	srv.SetClock(clock)
	g := guardFor(s) // grace 1h
	g.Now = clock
	if _, err := g.InstallFile(ctx, srv, fileBundle(t, s, "2", "", notAfter.Format(time.RFC3339))); err != nil {
		t.Fatal(err)
	}
	// decided asks one evaluation: the revision that decided and whether it was the no-bundle denial
	decided := func() (string, bool) {
		body := `{"subject":{"type":"user","id":"u-alice"},"resource":{"type":"doc","id":"d1"},"action":{"name":"read"},"context":{"pep_id":"pep-test"}}`
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/access/v1/evaluation", strings.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("evaluation answered %d: %s", w.Code, w.Body)
		}
		var d struct {
			Decision bool `json:"decision"`
			Context  struct {
				ReasonCodes    []string `json:"reason_codes"`
				PolicyRevision string   `json:"policy_revision"`
			} `json:"context"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		none := d.Context.PolicyRevision == "default:"+server.NoBundleRevision
		if none && (d.Decision || len(d.Context.ReasonCodes) != 1 || d.Context.ReasonCodes[0] != "DENY_NO_POLICY") {
			t.Fatalf("without a bundle: decision %v, reasons %v", d.Decision, d.Context.ReasonCodes)
		}
		return d.Context.PolicyRevision, none
	}
	if rev, none := decided(); none || rev != "default:conformance@2" {
		t.Fatalf("valid bundle: decided by %s", rev)
	}
	now = notAfter.Add(30 * time.Minute) // past not_after, inside the grace time
	if rev, none := decided(); none || srv.Bundle() == nil {
		t.Fatalf("inside the grace time: decided by %s", rev)
	}
	now = notAfter.Add(time.Hour) // the grace time is over
	if rev, none := decided(); !none || srv.Bundle() != nil {
		t.Fatalf("after the grace time: decided by %s, bundle %v", rev, srv.Bundle())
	}

	t.Run("an expired bundle is not installed", func(t *testing.T) {
		if _, err := g.InstallFile(ctx, srv, fileBundle(t, s, "3", "", notAfter.Format(time.RFC3339))); err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("a newer bundle ends the denial", func(t *testing.T) {
		if _, err := g.InstallFile(ctx, srv, fileBundle(t, s, "4", "", now.Add(time.Hour).Format(time.RFC3339))); err != nil {
			t.Fatal(err)
		}
		if rev, none := decided(); none || rev != "default:conformance@4" {
			t.Fatalf("new bundle: decided by %s", rev)
		}
	})
	t.Run("past not_after but inside the grace time is installed", func(t *testing.T) {
		if _, err := g.InstallFile(ctx, srv, fileBundle(t, s, "5", "", now.Add(-time.Minute).Format(time.RFC3339))); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("not_after cannot be moved", func(t *testing.T) {
		file := fileBundle(t, s, "6", "", notAfter.Format(time.RFC3339))
		moved := bytes.Replace(file, []byte("2027-01-10"), []byte("2037-01-10"), 1)
		if bytes.Equal(file, moved) {
			t.Fatal("not_after not found in the file")
		}
		if _, err := g.InstallFile(ctx, srv, moved); err == nil {
			t.Fatal("a bundle with a moved not_after was installed")
		}
	})
	t.Run("not_after that is not a time", func(t *testing.T) {
		if _, err := g.InstallFile(ctx, srv, fileBundle(t, s, "7", "", "tomorrow")); err == nil {
			t.Fatal("installed")
		}
	})
}
