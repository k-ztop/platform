// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-11-27
// Purpose: Tests of the PDP's revocation store at start-up and of its installer setting name.

package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/pdp/server"
)

// The installer writes ZTOP_PDP_REVOCATION_DSN_FILE (runtime/ops, runtime.go): the flag must read it.
func TestRevocationDSNEnvName(t *testing.T) {
	t.Setenv("ZTOP_PDP_REVOCATION_DSN_FILE", "/run/credentials/ztop-pdp@default.service/revocation-dsn")
	if got := env("REVOCATION_DSN_FILE", ""); got != "/run/credentials/ztop-pdp@default.service/revocation-dsn" {
		t.Fatalf("env(REVOCATION_DSN_FILE) = %q", got)
	}
}

func TestOpenRevocationsMemoryWithoutFile(t *testing.T) {
	s, closeFn, err := openRevocations(context.Background(), "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil || closeFn != nil {
		t.Fatalf("err %v, close %v", err, closeFn != nil)
	}
	if _, ok := s.(*server.MemoryRevocations); !ok {
		t.Fatalf("store %T, want memory", s)
	}
}

func TestOpenRevocationsMissingFileStops(t *testing.T) {
	if _, _, err := openRevocations(context.Background(), filepath.Join(t.TempDir(), "none"), slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("a missing DSN file must stop the PDP")
	}
}

// A database that does not answer at start (PostgreSQL not up yet, or the PDP before the
// management server's grant) does not stop the PDP: the SQL store is kept, and its calls fail
// (503 for a revocation) until the database answers.
func TestOpenRevocationsUnreachableDatabaseDegrades(t *testing.T) {
	f := filepath.Join(t.TempDir(), "revocation-dsn")
	if err := os.WriteFile(f, []byte("postgres://ztop_default_pdp:x@127.0.0.1:1/ztop?sslmode=disable&connect_timeout=1&search_path=ztop_default\n"), 0o600); err != nil { //nolint:gosec // G101: a test value
		t.Fatal(err)
	}
	s, closeFn, err := openRevocations(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("unreachable database stopped the PDP: %v", err)
	}
	defer func() { _ = closeFn() }()
	if _, ok := s.(*server.SQLRevocations); !ok {
		t.Fatalf("store %T, want SQL (no silent fallback to memory)", s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := s.Gen(ctx); err == nil {
		t.Fatal("Gen on an unreachable database succeeded")
	}
	if _, err := s.Revoke(ctx, []server.IssuedToken{{JTI: "j", Exp: time.Now().Add(time.Minute)}}); err == nil {
		t.Fatal("Revoke on an unreachable database succeeded")
	}
}

func TestOpenRevocationsMalformedDSNStops(t *testing.T) {
	f := filepath.Join(t.TempDir(), "revocation-dsn")
	if err := os.WriteFile(f, []byte("postgres://%zz\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openRevocations(context.Background(), f, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("a malformed DSN must stop the PDP")
	}
}
