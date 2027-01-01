// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Store for revoked decision tokens with revocation generations.

package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/k-ztop/platform/runtime/internal/problem"
	modelv1 "github.com/k-ztop/spec/gen/go/model/v1"
)

// RevocationStore keeps revoked decision tokens (token_revocations, RT-02). Every revocation
// gets a new generation; receivers with an older revocation list re-evaluate every token issued
// after it (verification profile, basic design 3.1).
type RevocationStore interface {
	// Revoke records the jtis and returns the generation that covers them.
	Revoke(ctx context.Context, jtis []IssuedToken) (int64, error)
	// Gen returns the newest generation (also revocations written by others, e.g. the manager).
	Gen(ctx context.Context) (int64, error)
}

// IssuedToken is one decision token this PDP issued.
type IssuedToken struct {
	JTI     string
	Subject string // sub
	Session string // sid
	Exp     time.Time
}

// MemoryRevocations keeps revocations in memory (development, tests, a single instance).
type MemoryRevocations struct {
	mu   sync.Mutex
	gen  int64
	JTIs map[string]time.Time
}

// Revoke implements RevocationStore.
func (m *MemoryRevocations) Revoke(_ context.Context, jtis []IssuedToken) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.JTIs == nil {
		m.JTIs = map[string]time.Time{}
	}
	for _, t := range jtis {
		m.gen++
		m.JTIs[t.JTI] = t.Exp
	}
	return m.gen, nil
}

// Gen implements RevocationStore.
func (m *MemoryRevocations) Gen(context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.gen, nil
}

// SQLRevocations writes the tenant schema's token_revocations table (manager migration V0003,
// one row and generation per jti).
type SQLRevocations struct{ DB *sql.DB }

// Revoke implements RevocationStore in one transaction.
func (s *SQLRevocations) Revoke(ctx context.Context, jtis []IssuedToken) (int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	for _, t := range jtis {
		if _, err := tx.ExecContext(ctx, `INSERT INTO token_revocations (jti, expires_at) VALUES ($1, $2)`, t.JTI, t.Exp); err != nil {
			return 0, err
		}
	}
	var gen int64
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(rev_gen), 0) FROM token_revocations`).Scan(&gen); err != nil {
		return 0, err
	}
	return gen, tx.Commit()
}

// Gen implements RevocationStore.
func (s *SQLRevocations) Gen(ctx context.Context) (int64, error) {
	var gen int64
	err := s.DB.QueryRowContext(ctx, `SELECT coalesce(max(rev_gen), 0) FROM token_revocations`).Scan(&gen)
	return gen, err
}

// revocations is the PDP side: the index of the tokens this instance issued and the current
// generation stamped on new tokens.
type revocations struct {
	store RevocationStore
	gen   atomic.Int64
	mu    sync.Mutex
	index map[string]IssuedToken
}

func newRevocations(store RevocationStore) *revocations {
	return &revocations{store: store, index: map[string]IssuedToken{}}
}

// issued remembers a token until it expires.
func (r *revocations) issued(t IssuedToken) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.index[t.JTI] = t
	if len(r.index)%1024 == 0 {
		now := time.Now()
		for k, v := range r.index {
			if now.After(v.Exp) {
				delete(r.index, k)
			}
		}
	}
}

// match returns the unexpired tokens of a session, a subject or the given jtis.
func (r *revocations) match(session, subject string, jtis []string) []IssuedToken {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	want := map[string]bool{}
	for _, j := range jtis {
		want[j] = true
	}
	var out []IssuedToken
	for _, t := range r.index {
		if now.After(t.Exp) {
			continue
		}
		if (session != "" && t.Session == session) || (subject != "" && t.Subject == subject) || want[t.JTI] {
			out = append(out, t)
		}
	}
	return out
}

// refresh reads the newest generation (revocations by others) until ctx ends.
func (r *revocations) refresh(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if g, err := r.store.Gen(ctx); err == nil && g > r.gen.Load() {
			r.gen.Store(g)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// revokeTokens serves POST /access/v1/token-revocations (RT-02, spec [draft]). Only K-ZTOP
// components may call it: a verified client certificate that is not a PEP's, or Insecure mode.
func (s *Server) revokeTokens(w http.ResponseWriter, r *http.Request) {
	if s.rev == nil {
		problem.Write(w, r, http.StatusServiceUnavailable, "unavailable", "token revocation is not configured")
		return
	}
	if cert := s.cfg.Forwarded.Cert(r); cert != nil {
		for _, u := range cert.URIs {
			if strings.HasPrefix(u.String(), "urn:ztop:pep:") {
				problem.Write(w, r, http.StatusForbidden, "forbidden", "a PEP cannot revoke decision tokens")
				return
			}
		}
	} else if !s.cfg.Insecure {
		problem.Write(w, r, http.StatusUnauthorized, "unauthenticated", "client certificate required")
		return
	}
	var req modelv1.TokenRevocationRequest
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err := json.Unmarshal(b, &req); err != nil {
		problem.Write(w, r, http.StatusBadRequest, "invalid_request", "body is not a TokenRevocationRequest")
		return
	}
	session, subject, reason := deref(req.SessionID), "", deref(req.Reason)
	if req.Subject != nil {
		subject = req.Subject.ID
	}
	if session == "" && subject == "" && len(req.Jtis) == 0 {
		problem.Write(w, r, http.StatusBadRequest, "invalid_request", "give session_id, subject or jtis",
			problem.FieldError{Path: "", Code: "required", Message: "one of session_id, subject, jtis"})
		return
	}
	toks := s.rev.match(session, subject, req.Jtis)
	gen := s.rev.gen.Load()
	if len(toks) > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		g, err := s.rev.store.Revoke(ctx, toks)
		if err != nil {
			s.cfg.Log.Error("token revocation", "err", err)
			problem.Write(w, r, http.StatusServiceUnavailable, "unavailable", "revocation store is not available")
			return
		}
		if g > gen {
			s.rev.gen.Store(g)
			gen = g
		}
	}
	s.cfg.Log.Info("decision tokens revoked", "revoked", len(toks), "rev_gen", gen, "session", session != "",
		"subject", subject != "", "reason", reason)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(modelv1.TokenRevocationResponse{Revoked: len(toks), RevGen: int(gen)})
}

// revokeSession revokes the unexpired decision tokens of one session (an approved revoke_session).
// The count and generation are logged; a store failure is logged (the PEP then keeps the tokens
// until they expire).
func (s *Server) revokeSession(session, reason string) (int, int64) {
	if s.rev == nil || session == "" {
		return 0, 0
	}
	toks := s.rev.match(session, "", nil)
	gen := s.rev.gen.Load()
	if len(toks) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		g, err := s.rev.store.Revoke(ctx, toks)
		if err != nil {
			s.cfg.Log.Error("session token revocation", "err", err, "reason", reason)
			return 0, gen
		}
		if g > gen {
			s.rev.gen.Store(g)
			gen = g
		}
	}
	s.cfg.Log.Info("decision tokens revoked", "revoked", len(toks), "rev_gen", gen, "session", true, "reason", reason)
	return len(toks), gen
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
