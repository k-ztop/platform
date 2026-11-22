// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: PDP HTTP server exposing AuthZEN endpoints, decision tokens and decision events.

// Package server is ztop-pdp: the PDG (F1 AuthZEN 1.0 endpoints) in front of the decision core
// of runtime/toolchain/policy (Trust Algorithm + OPA), plus decision tokens (D21) and decision
// events (F3).
package server

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/k-ztop/platform/runtime/internal/mtls"

	"github.com/k-ztop/platform/runtime/internal/idtoken"
	"github.com/k-ztop/platform/runtime/internal/metrics"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
)

// Config of one tenant PDP.
type Config struct {
	// Forwarded reads the PEP certificate a trusted TLS-terminating proxy forwarded (IN-01:
	// Traefik passTLSClientCert); a direct mTLS certificate wins. nil = direct mTLS only.
	Forwarded *mtls.Forwarded
	// Engines are the external policy engines bundles may use (RT-21); empty = OPA only.
	Engines    policy.LoadOptions
	Tenant     string // tenant ID (D2: default)
	PublicBase string // tenant host URL, e.g. https://default.ztop.example.org (D34)
	Instance   string // instance name in the event source, e.g. pdp-0
	// Insecure accepts requests without a client certificate and trusts context.pep_id.
	// Development and conformance runs only; decision tokens are not issued without a
	// certificate (cnf is mandatory).
	Insecure bool
	PIP      AttributeSource // nil: no F2 (risk and clearance stages see no values)
	Events   *Publisher      // nil: no decision events
	Peps     *PepRegistry
	Signer   *TokenSigner
	// Revocations records revoked decision tokens (RT-02); nil = no revocation endpoint and
	// rev_gen 0 in every token.
	Revocations RevocationStore
	// IDTokens verifies subject tokens (subject.properties.id_token) of the trusted issuers
	// (RT-25); nil = tokens are not accepted (the property is dropped).
	IDTokens *idtoken.Verifier
	// Metrics turns on GET /metrics (RT-28, optional profile); nil = off.
	Metrics *metrics.Registry
	Log     *slog.Logger
	// PIPTimeout bounds the F2 call inside a decision.
	PIPTimeout time.Duration
	// ActionCallers are the component certificate names that may ask for action decisions
	// (the management server's client certificate); empty = any K-ZTOP component, never a PEP.
	ActionCallers []string
	// ActionPolicy is the response policy for action requests (RFC 0001 3.8).
	ActionPolicy ActionPolicy
}

// Server is the HTTP handler.
type Server struct {
	cfg    Config
	bundle atomic.Pointer[policy.Bundle]
	mux    *http.ServeMux
	rev    *revocations
	mDec   *metrics.Counter
	mLat   *metrics.Histogram
	// noIssuer: PEPs already told about (their permits carry no decision token)
	noIssuer sync.Map
	pipWarn  warnEvery
	mPIPErr  *metrics.Counter
}

// ContextWarnEvery bounds the "F2 attributes unavailable" warnings (PF-3: under overload every
// decision past the PIP time limit wrote one, hundreds a second, and the journal's rate limit
// then dropped the other warnings with them).
var ContextWarnEvery = time.Minute

// warnEvery writes the first warning, then at most one per ContextWarnEvery with how many
// happened since the last one and the latest error.
type warnEvery struct {
	mu   sync.Mutex
	last time.Time
	n    int
}

func (w *warnEvery) note(log *slog.Logger, err error) {
	now := time.Now()
	w.mu.Lock()
	w.n++
	if !w.last.IsZero() && now.Sub(w.last) < ContextWarnEvery {
		w.mu.Unlock()
		return
	}
	n := w.n
	w.last, w.n = now, 0
	w.mu.Unlock()
	log.Warn("F2 attributes unavailable", "err", err, "unavailable_since_last_warning", n)
}

// New builds the server. Load a bundle with SetBundle before serving decisions.
func New(cfg Config) *Server {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Instance == "" {
		cfg.Instance = "pdp-0"
	}
	if cfg.PIPTimeout == 0 {
		cfg.PIPTimeout = 300 * time.Millisecond
	}
	if cfg.Peps == nil {
		cfg.Peps = NewPepRegistry()
	}
	s := &Server{cfg: cfg, mux: http.NewServeMux()}
	if cfg.Revocations != nil {
		s.rev = newRevocations(cfg.Revocations)
	}
	if cfg.Metrics != nil {
		s.mDec = cfg.Metrics.Counter("ztop_pdp_decisions_total", "PDP decisions by outcome and first reason code.")
		s.mLat = cfg.Metrics.Histogram("ztop_pdp_decision_seconds", "Time to decide one request.", nil)
		s.mPIPErr = cfg.Metrics.Counter("ztop_pdp_context_unavailable_total", "Decisions whose attributes could not be read (PIP or PCH error or time limit).")
		s.mux.Handle("GET /metrics", cfg.Metrics.Handler())
		if ev := cfg.Events; ev != nil && ev.Publisher != nil {
			// decision events are access records: a loss must show (PF-3)
			cfg.Metrics.Gauge("ztop_pdp_decision_events_dropped", "Decision events dropped since start (queue full, or ztop-events did not take the batch after the retries).", func() float64 { return float64(ev.Dropped()) })
			cfg.Metrics.Gauge("ztop_pdp_decision_events_refused", "Decision events ztop-events refused since start (do not match the spec; not sent again).", func() float64 { return float64(ev.Refused()) })
			cfg.Metrics.Gauge("ztop_pdp_decision_events_queued", "Decision events waiting to be sent to ztop-events.", func() float64 { return float64(ev.Queued()) })
		}
	}
	s.mux.HandleFunc("POST /access/v1/evaluation", s.evaluation)
	s.mux.HandleFunc("POST /access/v1/evaluations", s.evaluations)
	s.mux.HandleFunc("GET /.well-known/authzen-configuration", s.metadata)
	s.mux.HandleFunc("GET /.well-known/jwks.json", s.jwks)
	s.mux.HandleFunc("POST /access/v1/token-revocations", s.revokeTokens)
	s.mux.HandleFunc("POST /context/v1/action-decisions", s.actionDecisions)
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	return s
}

// RunRevocations keeps the revocation generation current (revocations written by other
// instances or the manager) until ctx ends.
func (s *Server) RunRevocations(ctx context.Context) {
	if s.rev != nil {
		s.rev.refresh(ctx, 5*time.Second)
	}
}

// SetBundle switches to a new bundle atomically.
// The bundle's required_context is logged once: what decisions ask the PCH for, per entity.
func (s *Server) SetBundle(b *policy.Bundle) {
	if b != nil {
		var subj, dev, req []string
		for _, r := range b.RequiredContextItems() {
			if r.View != policy.ViewDevice && !slices.Contains(subj, r.Name) {
				subj = append(subj, r.Name)
			}
			if (r.View == policy.ViewDevice || r.View == policy.ViewAttributes && policy.DeviceCombined(r.Name)) && !slices.Contains(dev, r.Name) {
				dev = append(dev, r.Name)
			}
			if r.Required {
				req = append(req, r.View+":"+r.Name)
			}
		}
		s.cfg.Log.Info("bundle required_context", "revision", b.Revision, "subject", subj, "device", dev, "required", req)
		for _, w := range b.Warnings() {
			s.cfg.Log.Warn("bundle accepted with a warning", "revision", b.Revision, "warning", w)
		}
	}
	s.bundle.Store(b)
}

// Bundle returns the current bundle (nil before the first load).
func (s *Server) Bundle() *policy.Bundle { return s.bundle.Load() }

// ServeHTTP echoes X-Request-ID (AuthZEN 10.1) and dispatches.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if id := r.Header.Get("X-Request-ID"); id != "" {
		w.Header().Set("X-Request-ID", id)
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) issuer() string { return strings.TrimRight(s.cfg.PublicBase, "/") + "/pdp" }

func (s *Server) metadata(w http.ResponseWriter, _ *http.Request) {
	base := strings.TrimRight(s.cfg.PublicBase, "/")
	writeJSON(w, http.StatusOK, map[string]any{
		"policy_decision_point":       s.issuer(),
		"access_evaluation_endpoint":  base + "/access/v1/evaluation",
		"access_evaluations_endpoint": base + "/access/v1/evaluations",
	})
}

func (s *Server) jwks(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/jwk-set+json")
	w.Header().Set("Cache-Control", "max-age=300")
	keys := []any{}
	if s.cfg.Signer != nil {
		keys = append(keys, s.cfg.Signer.JWK())
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
}

// caller is the authenticated PEP.
type caller struct {
	pepID string
	x5t   string // x5t#S256 of the client certificate, "" without one
}

// authenticate derives the PEP from the client certificate (mTLS, E5). Without a certificate
// only Insecure mode accepts the request and takes context.pep_id as given.
func (s *Server) authenticate(r *http.Request, claimed string) (caller, int, string) {
	if cert := s.cfg.Forwarded.Cert(r); cert != nil {
		id := certIdentity(cert)
		if claimed != "" && claimed != id {
			return caller{}, http.StatusForbidden, "context.pep_id does not match the client certificate"
		}
		// A PEP certificate (urn:ztop:pep:, enrolment or the tenant PEP CA) counts only for a PEP
		// enrolled with the tenant with this certificate pinned (the management server's rule
		// for F5 calls); component certificates (internal CA, no PEP URI) are the platform's
		// own callers.
		sum := sha256.Sum256(cert.Raw)
		if s.cfg.Peps != nil && mtls.IsPEP(cert) {
			if ok, _ := s.cfg.Peps.Registered(r.Context(), id, "sha256:"+hex.EncodeToString(sum[:])); !ok {
				s.cfg.Log.Warn("PEP not enrolled with this certificate", "pep_id", id)
				return caller{}, http.StatusForbidden, "the PEP is not enrolled with the tenant with this certificate (not registered, enrollment re-issued or revoked)"
			}
		}
		return caller{pepID: id, x5t: base64.RawURLEncoding.EncodeToString(sum[:])}, 0, ""
	}
	if s.cfg.Insecure {
		return caller{pepID: claimed}, 0, ""
	}
	return caller{}, http.StatusUnauthorized, "client certificate required"
}

// certIdentity is the PEP ID in a client certificate: the first URI SAN of the form
// urn:ztop:pep:<id>, else the subject CN (KR, draft until F5 enrollment fixes the format).
func certIdentity(c *x509.Certificate) string {
	for _, u := range c.URIs {
		if id, ok := strings.CutPrefix(u.String(), "urn:ztop:pep:"); ok {
			return id
		}
	}
	return c.Subject.CommonName
}

func (s *Server) evaluation(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	req, err := readRequest(r)
	if err != nil {
		authzenError(w, http.StatusBadRequest, err.Error())
		return
	}
	if msg := checkRequest(req); msg != "" {
		authzenError(w, http.StatusBadRequest, msg)
		return
	}
	c, code, msg := s.authenticate(r, str(path(req, "context", "pep_id")))
	if code != 0 {
		authzenError(w, code, msg)
		return
	}
	d, err := s.decide(r.Context(), req, c, r.Header.Get("X-Request-ID"), start)
	if err != nil {
		s.cfg.Log.Error("decision failed", "err", err)
		authzenError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) evaluations(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	body, err := readRequest(r)
	if err != nil {
		authzenError(w, http.StatusBadRequest, err.Error())
		return
	}
	items, _ := body["evaluations"].([]any)
	semantic := str(path(body, "options", "evaluations_semantic"))
	switch semantic {
	case "", "execute_all", "deny_on_first_deny", "permit_on_first_permit":
	default:
		authzenError(w, http.StatusBadRequest, "unknown evaluations_semantic")
		return
	}
	var reqs []map[string]any
	if len(items) == 0 {
		reqs = append(reqs, defaults(body, nil)) // AuthZEN 7.1: no evaluations = one request
	}
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			authzenError(w, http.StatusBadRequest, "evaluations[] items must be objects")
			return
		}
		reqs = append(reqs, defaults(body, m))
	}
	for i, q := range reqs {
		if msg := checkRequest(q); msg != "" {
			authzenError(w, http.StatusBadRequest, fmt.Sprintf("evaluations[%d]: %s", i, msg))
			return
		}
	}
	c, code, msg := s.authenticate(r, str(path(reqs[0], "context", "pep_id")))
	if code != 0 {
		authzenError(w, code, msg)
		return
	}
	for _, q := range reqs[1:] {
		if p := str(path(q, "context", "pep_id")); p != "" && p != c.pepID && c.x5t != "" {
			authzenError(w, http.StatusForbidden, "context.pep_id does not match the client certificate")
			return
		}
	}
	out := make([]any, 0, len(reqs))
	for _, q := range reqs {
		d, err := s.decide(r.Context(), q, c, r.Header.Get("X-Request-ID"), start)
		if err != nil {
			s.cfg.Log.Error("decision failed", "err", err)
			authzenError(w, http.StatusInternalServerError, "internal error")
			return
		}
		out = append(out, d)
		allow, _ := d["decision"].(bool)
		if (semantic == "deny_on_first_deny" && !allow) || (semantic == "permit_on_first_permit" && allow) {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"evaluations": out})
}

// defaults merges the top-level subject/action/resource/context into one item (AuthZEN 7.1).
func defaults(body, item map[string]any) map[string]any {
	q := map[string]any{}
	for _, k := range []string{"subject", "action", "resource", "context"} {
		if v, ok := body[k]; ok {
			q[k] = v
		}
		if v, ok := item[k]; ok {
			q[k] = v
		}
	}
	return q
}

func readRequest(r *http.Request) (map[string]any, error) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return nil, errors.New("cannot read body")
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, errors.New("body is not a JSON object")
	}
	return m, nil
}

// checkRequest enforces the AuthZEN required members.
func checkRequest(q map[string]any) string {
	for _, p := range [][]string{{"subject", "type"}, {"subject", "id"}, {"resource", "type"}, {"resource", "id"}, {"action", "name"}} {
		if str(path(q, p...)) == "" {
			return strings.Join(p, ".") + " is required"
		}
	}
	return ""
}

func authzenError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, msg)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func path(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

func str(v any) string { s, _ := v.(string); return s }

// Shutdown flushes pending events.
func (s *Server) Shutdown(ctx context.Context) {
	if s.cfg.Events != nil {
		s.cfg.Events.Close(ctx)
	}
}

// Engines returns the external policy engines for loading bundles (RT-21).
func (s *Server) Engines() policy.LoadOptions { return s.cfg.Engines }
