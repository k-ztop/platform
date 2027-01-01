// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-12-25
// Purpose: Tests that the PDP's bundle file is checked when it is read at start and when it changes.

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/pdp/server"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

func TestBundleFileIsVerified(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, err := policy.NewSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	content, _ := json.Marshal(fixtures.BundleContent())
	signed := func(rev string) []byte {
		b, err := server.SignFileBundle(s, server.BundleManifest{Revision: rev}, content)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	file := filepath.Join(t.TempDir(), "bundle.json")
	write := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	guard := &server.BundleGuard{Trusted: map[string]*ecdsa.PublicKey{s.Kid: &k.PublicKey}, Log: log}
	srv := server.New(server.Config{Tenant: "default", Log: log})

	// the unsigned development file is refused without -bundle-allow-stub
	unsigned, _ := json.Marshal(fixtures.BundleFile())
	write(unsigned)
	if err := loadBundle(ctx, srv, guard, file, log); err == nil || srv.Bundle() != nil {
		t.Fatalf("unsigned bundle file installed (err %v)", err)
	}
	// an empty file is no bundle yet, not an error
	write(nil)
	if err := loadBundle(ctx, srv, guard, file, log); err != nil || srv.Bundle() != nil {
		t.Fatalf("empty file: err %v", err)
	}
	write(signed("default:conformance@2"))
	bundleWatchEvery = 20 * time.Millisecond
	if err := startBundleFile(ctx, srv, guard, file, log); err != nil || srv.Bundle() == nil {
		t.Fatalf("signed bundle file: %v", err)
	}

	// the watcher installs a newer file and keeps the bundle when an older or unsigned one arrives
	waitRev := func(want string) {
		t.Helper()
		for i := 0; i < 200; i++ {
			if srv.Bundle().Revision == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("bundle %s, want %s", srv.Bundle().Revision, want)
	}
	write(signed("default:conformance@3"))
	waitRev("default:conformance@3")
	for _, bad := range [][]byte{signed("default:conformance@1"), unsigned} {
		write(bad)
		time.Sleep(150 * time.Millisecond)
		if got := srv.Bundle().Revision; got != "default:conformance@3" {
			t.Fatalf("bundle %s after a refused file, want @3 kept", got)
		}
	}
	write(signed("default:conformance@4"))
	waitRev("default:conformance@4")
}

// onInstall runs f once, when the first bundle file has been installed.
type onInstall struct {
	slog.Handler
	once *sync.Once
	f    func()
}

func (h onInstall) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == "bundle installed from the file" {
		h.once.Do(h.f)
	}
	return h.Handler.Handle(ctx, r)
}

// A file replaced right after it was read at start, before the watcher looks at it for the first
// time, is installed too (the watcher used to take the replaced file for the one already read).
func TestBundleFileReplacedDuringStart(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := policy.NewSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	content, err := json.Marshal(fixtures.BundleContent())
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "bundle.json")
	write := func(rev string) {
		b, err := server.SignFileBundle(s, server.BundleManifest{Revision: rev}, content)
		if err == nil {
			err = os.WriteFile(file, b, 0o600)
		}
		if err != nil {
			t.Error(err)
		}
	}
	write("default:conformance@2")
	log := slog.New(onInstall{slog.NewTextHandler(io.Discard, nil), new(sync.Once), func() { write("default:conformance@3") }})
	guard := &server.BundleGuard{Trusted: map[string]*ecdsa.PublicKey{s.Kid: &k.PublicKey}, Log: log}
	srv := server.New(server.Config{Tenant: "default", Log: log})

	bundleWatchEvery = 20 * time.Millisecond
	if err := startBundleFile(ctx, srv, guard, file, log); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(3 * time.Second); srv.Bundle().Revision != "default:conformance@3"; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("bundle %s, want the file written during the start (@3)", srv.Bundle().Revision)
		}
	}
}
