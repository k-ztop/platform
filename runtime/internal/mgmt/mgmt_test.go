// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Tests for resource kind plural names and the management resource watcher.

package mgmt

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestPlural(t *testing.T) {
	for k, want := range map[string]string{"RadiusClient": "radius-clients", "IdentityProvider": "identity-providers",
		"CatalogEntry": "catalog-entries", "Policy": "policies", "Source": "sources", "Playbook": "playbooks", "Key": "keys",
		"SiemTarget": "siem-targets", "Pep": "peps"} {
		if got := Plural(k); got != want {
			t.Errorf("%s: %s, want %s", k, got, want)
		}
	}
}

func TestWatch(t *testing.T) {
	var mu sync.Mutex
	names := []string{"b", "a", "c"}
	down := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer tok" || r.URL.Path != "/mgmt/v1/radius-clients" {
			w.WriteHeader(403)
			return
		}
		if down {
			w.WriteHeader(503)
			return
		}
		// two pages
		var items []any
		next := ""
		if r.URL.Query().Get("page_token") == "" {
			for _, n := range names[:2] {
				items = append(items, map[string]any{"kind": "RadiusClient", "metadata": map[string]any{"name": n}, "spec": map[string]any{"nas_ip": "10.0.0.1"}})
			}
			next = "p2"
		} else {
			for _, n := range names[2:] {
				items = append(items, map[string]any{"kind": "RadiusClient", "metadata": map[string]any{"name": n}, "spec": map[string]any{"nas_ip": "10.0.0.2"}})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items, "next_page_token": next})
	}))
	defer srv.Close()
	var applied []Set
	w := &Watch{Client: &Client{Base: srv.URL, Token: func(context.Context) (string, error) { return "tok", nil }},
		Kinds: []string{"RadiusClient"}, Apply: func(s Set) error { applied = append(applied, s); return nil }}
	ctx := context.Background()
	if ok, err := w.Once(ctx); !ok || err != nil {
		t.Fatalf("first read: %v %v", ok, err)
	}
	got := applied[0]["RadiusClient"]
	if len(got) != 3 || got[0].Metadata.Name != "a" || got[2].Metadata.Name != "c" {
		t.Fatalf("pages or order: %v", got)
	}
	type spec struct {
		Name  string
		NasIP string `json:"nas_ip"`
	}
	specs, errs := Specs(got, func(s *spec, n string) { s.Name = n })
	if len(errs) != 0 || specs[2].Name != "c" || specs[2].NasIP != "10.0.0.2" {
		t.Fatalf("specs %v %v", specs, errs)
	}
	if ok, _ := w.Once(ctx); ok {
		t.Fatal("unchanged set applied again")
	}
	mu.Lock()
	down = true
	mu.Unlock()
	if _, err := w.Once(ctx); err == nil || len(applied) != 1 {
		t.Fatal("failed read must keep the last set")
	}
	mu.Lock()
	down, names = false, []string{"a", "b", "d"}
	mu.Unlock()
	if ok, _ := w.Once(ctx); !ok {
		t.Fatal("change not applied")
	}
	// Apply refusing keeps the digest: retried on the next read
	w.Apply = func(Set) error { return errors.New("bad") }
	mu.Lock()
	names = []string{"x", "y", "z"}
	mu.Unlock()
	if _, err := w.Once(ctx); err == nil {
		t.Fatal("apply error not reported")
	}
	w.Apply = func(s Set) error { applied = append(applied, s); return nil }
	if ok, _ := w.Once(ctx); !ok {
		t.Fatal("refused set not retried")
	}
}

func TestSecretFile(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "nas-1"), []byte("s"), 0o600)
	if p, err := SecretFile(dir, "nas-1"); err != nil || p != filepath.Join(dir, "nas-1") {
		t.Fatalf("%q %v", p, err)
	}
	for _, bad := range []string{"../x", "a/b", "", ".hidden", "missing"} {
		if _, err := SecretFile(dir, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// C4-12: the management server's 401 or 403 drops the cached token (the next round asks again).
func TestForgetOnRefusal(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
		forgot := 0
		c := &Client{Base: srv.URL, HTTP: srv.Client(), Token: func(context.Context) (string, error) { return "t", nil },
			Forget: func() { forgot++ }}
		if _, err := c.List(context.Background(), "Source"); err == nil {
			t.Errorf("%d: no error", code)
		}
		want := 0
		if code != http.StatusInternalServerError {
			want = 1
		}
		if forgot != want {
			t.Errorf("%d: forgot %d, want %d", code, forgot, want)
		}
		srv.Close()
	}
}
