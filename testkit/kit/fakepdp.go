// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Controllable fake AuthZEN PDP for disconnect scenarios.

package kit

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// FakePDP is a controllable AuthZEN PDP for the disconnect scenarios: it answers, fails with
// 500, hangs, or is closed. It decides "permit with ttl" for every request unless Deny is set.
type FakePDP struct {
	URL   string
	Calls atomic.Int64

	mu    sync.Mutex
	mode  string // ok | error | slow
	ttl   int
	deny  bool
	srv   *http.Server
	ln    net.Listener
	addr  string
	delay time.Duration
}

// StartFakePDP listens on a free loopback port.
func StartFakePDP() (*FakePDP, error) {
	f := &FakePDP{mode: "ok", ttl: 300, delay: 5 * time.Second}
	if err := f.listen(""); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *FakePDP) listen(addr string) error {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: http.HandlerFunc(f.serve), ReadHeaderTimeout: 5 * time.Second}
	f.mu.Lock()
	f.ln = ln
	f.addr = ln.Addr().String()
	f.srv = srv
	f.mu.Unlock()
	f.URL = "http://" + ln.Addr().String()
	go func() { _ = srv.Serve(ln) }()
	return nil
}

// Set changes the behaviour: mode ok | error | slow, the permit ttl and deny-all.
func (f *FakePDP) Set(mode string, ttl int, deny bool) {
	f.mu.Lock()
	f.mode, f.ttl, f.deny = mode, ttl, deny
	f.mu.Unlock()
}

// Down closes the listener: connections are refused.
func (f *FakePDP) Down() {
	f.mu.Lock()
	srv := f.srv
	f.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

// Up listens again on the same address.
func (f *FakePDP) Up() error {
	var err error
	f.mu.Lock()
	addr := f.addr
	f.mu.Unlock()
	for i := 0; i < 20; i++ {
		if err = f.listen(addr); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return err
}

// Close stops the server.
func (f *FakePDP) Close() { f.Down() }

func (f *FakePDP) serve(w http.ResponseWriter, r *http.Request) {
	f.Calls.Add(1)
	f.mu.Lock()
	mode, ttl, deny, delay := f.mode, f.ttl, f.deny, f.delay
	f.mu.Unlock()
	if r.URL.Path != "/access/v1/evaluation" {
		http.NotFound(w, r)
		return
	}
	switch mode {
	case "error":
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	case "slow":
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	var req map[string]any
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	d := map[string]any{"decision": !deny, "context": map[string]any{
		"decision_id": UUIDv7(), "policy_revision": "default:fake@1",
		"reason_codes": []string{map[bool]string{true: "DENY_NO_POLICY", false: "ALLOW_POLICY"}[deny]},
		"ttl":          map[bool]int{true: 0, false: ttl}[deny],
	}}
	w.Header().Set("Content-Type", "application/json")
	if id := r.Header.Get("X-Request-ID"); id != "" {
		w.Header().Set("X-Request-ID", id)
	}
	_ = json.NewEncoder(w).Encode(d)
}

// ErrNotImplemented marks a helper (binary, hook) that exists but does not do the job yet.
// Cases report it as NOTIMPL.
var ErrNotImplemented = errors.New("not implemented")
