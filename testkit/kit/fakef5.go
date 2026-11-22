// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Controllable fake F5 Connect provider for PEP Agent test cases.

package kit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// FakeF5 is a controllable F5 Connect provider (REST binding, D67) for PEP Agent cases: it
// registers, records Status and Ack bodies, serves a config with an ETag and queues commands.
// Bodies the agent sends are checked against the spec schemas when a spec is given.
type FakeF5 struct {
	URL   string
	Token string // enrollment token the agent must send as a Bearer header
	PepID string

	spec *Spec
	srv  *http.Server

	mu       sync.Mutex
	hellos   []map[string]any
	statuses []map[string]any
	acks     map[string][]map[string]any // command_id -> acks
	problems []string
	config   map[string]any
	etag     int
	queue    []map[string]any
	seq      int
	revGen   int
	jtis     []string
}

// StartFakeF5 listens on a free loopback port.
func StartFakeF5(spec *Spec) (*FakeF5, error) {
	f := &FakeF5{Token: "tk-enroll-" + NewRequestID(), PepID: "pep-agent-tk", spec: spec,
		acks: map[string][]map[string]any{}, etag: 1,
		config: map[string]any{"heartbeat_interval_seconds": 1, "missed_heartbeats_disconnect": 3,
			"failsafe": "deny", "cache_ttl": 300,
			"bundle": map[string]any{"policy_set": "conformance", "revision": "default:conformance@1"}}}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	f.URL = "http://" + ln.Addr().String()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /pep/v1/registrations", f.register)
	mux.HandleFunc("POST /pep/v1/peps/{pep}/status", f.status)
	mux.HandleFunc("GET /pep/v1/peps/{pep}/config", f.getConfig)
	mux.HandleFunc("GET /pep/v1/peps/{pep}/commands", f.commands)
	mux.HandleFunc("POST /pep/v1/peps/{pep}/commands/{id}/ack", f.ack)
	f.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = f.srv.Serve(ln) }()
	return f, nil
}

// Close stops the server.
func (f *FakeF5) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = f.srv.Shutdown(ctx)
}

func (f *FakeF5) check(schema string, body []byte) {
	if f.spec == nil {
		return
	}
	if err := f.spec.Validate(schema, body); err != nil {
		f.mu.Lock()
		f.problems = append(f.problems, schema+": "+oneLine(err))
		f.mu.Unlock()
	}
}

func (f *FakeF5) read(w http.ResponseWriter, r *http.Request, schema string) (map[string]any, bool) {
	b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	f.check(schema, b)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return nil, false
	}
	return m, true
}

func (f *FakeF5) mine(w http.ResponseWriter, r *http.Request) bool {
	if r.PathValue("pep") != f.PepID {
		w.WriteHeader(http.StatusForbidden)
		return false
	}
	return true
}

func (f *FakeF5) register(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+f.Token {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"type":"`+IDBase+`problems/unauthenticated.md","title":"Unauthenticated","status":401}`)
		return
	}
	m, ok := f.read(w, r, "api/runtime/schemas/pep_hello.v1.schema.json")
	if !ok {
		return
	}
	f.mu.Lock()
	f.hellos = append(f.hellos, m)
	cfg := f.config
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"pep_id": f.PepID, "config": cfg})
}

func (f *FakeF5) status(w http.ResponseWriter, r *http.Request) {
	if !f.mine(w, r) {
		return
	}
	m, ok := f.read(w, r, "api/runtime/schemas/pep_status.v1.schema.json")
	if !ok {
		return
	}
	f.mu.Lock()
	f.statuses = append(f.statuses, m)
	f.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (f *FakeF5) getConfig(w http.ResponseWriter, r *http.Request) {
	if !f.mine(w, r) {
		return
	}
	f.mu.Lock()
	etag := `"` + strconv.Itoa(f.etag) + `"`
	cfg := f.config
	f.mu.Unlock()
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(cfg)
}

func (f *FakeF5) commands(w http.ResponseWriter, r *http.Request) {
	if !f.mine(w, r) {
		return
	}
	after, _ := strconv.Atoi(r.URL.Query().Get("after_seq"))
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	if wait > 60 {
		wait = 60
	}
	held, _ := strconv.Atoi(r.URL.Query().Get("rev_gen"))
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	for {
		f.mu.Lock()
		var out []any
		for _, c := range f.queue {
			if int(c["command_seq"].(int)) > after {
				out = append(out, c)
			}
		}
		var rev map[string]any
		if f.revGen > held {
			rev = map[string]any{"rev_gen": f.revGen, "full": true, "jtis": append([]string{}, f.jtis...)}
		}
		f.mu.Unlock()
		if len(out) > 0 || rev != nil || time.Now().After(deadline) {
			body := map[string]any{"commands": out}
			if out == nil {
				body["commands"] = []any{}
			}
			if rev != nil {
				body["revocation"] = rev
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(body)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (f *FakeF5) ack(w http.ResponseWriter, r *http.Request) {
	if !f.mine(w, r) {
		return
	}
	m, ok := f.read(w, r, "api/runtime/schemas/pep_ack.v1.schema.json")
	if !ok {
		return
	}
	f.mu.Lock()
	id := r.PathValue("id")
	f.acks[id] = append(f.acks[id], m)
	f.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

// Command queues a command and returns its id. ttl < 0 makes it already expired.
func (f *FakeF5) Command(typ, targetType, targetID string, ttl time.Duration) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	id := UUIDv7()
	now := time.Now().UTC()
	f.queue = append(f.queue, map[string]any{"command_id": id, "command_seq": f.seq, "type": typ,
		"target":    map[string]any{"type": targetType, "id": targetID},
		"issued_at": now.Format(time.RFC3339), "expires_at": now.Add(ttl).Format(time.RFC3339)})
	return id
}

// Redeliver queues the command with the given id again with a new seq (duplicate delivery).
func (f *FakeF5) Redeliver(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.queue {
		if c["command_id"] == id {
			f.seq++
			d := map[string]any{}
			for k, v := range c {
				d[k] = v
			}
			d["command_seq"] = f.seq
			f.queue = append(f.queue, d)
			return
		}
	}
}

// Revoke publishes a new revocation generation with the given jtis.
func (f *FakeF5) Revoke(jtis ...string) {
	f.mu.Lock()
	f.revGen++
	f.jtis = append(f.jtis, jtis...)
	f.mu.Unlock()
}

// SetConfig changes a config member and the ETag.
func (f *FakeF5) SetConfig(key string, v any) {
	f.mu.Lock()
	c := map[string]any{}
	for k, x := range f.config {
		c[k] = x
	}
	c[key] = v
	f.config = c
	f.etag++
	f.mu.Unlock()
}

// Hellos, Statuses, Acks and Problems return what was recorded.
func (f *FakeF5) Hellos() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.hellos...)
}

// Statuses returns the recorded Status bodies.
func (f *FakeF5) Statuses() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.statuses...)
}

// Acks returns the acks of a command.
func (f *FakeF5) Acks(id string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.acks[id]...)
}

// Problems returns schema violations of the agent's bodies.
func (f *FakeF5) Problems() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.problems...)
}

// WaitFor polls cond until it is true or the timeout passes.
func WaitFor(timeout time.Duration, cond func() bool) bool {
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		if cond() {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return cond()
}

// String describes the fake for messages.
func (f *FakeF5) String() string {
	return fmt.Sprintf("fake F5 %s (pep %s)", strings.TrimPrefix(f.URL, "http://"), f.PepID)
}
