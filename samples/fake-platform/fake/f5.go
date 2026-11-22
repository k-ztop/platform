// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Minimal F5 Connect provider of the fake platform, so a real PEP Agent can register and receive commands.

package fake

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// F5 is the part of the fake that plays the F5 Connect provider (REST binding D67) for a real
// ztop-pep-agent started with -f5-url: registration, status, config and long-polled commands with
// acks. When the PIP intake takes a SIEM incident the fake sends "reevaluate" for that user to every
// registered PEP, like the response engine after a signal (KF-PIP-13), so the agent drops its cached
// allow and the next request gets the new decision at once instead of after the cache ttl.
//
// No enrollment token or certificate is checked (test tool).
type F5 struct {
	mu     sync.Mutex
	peps   map[string]*pepState
	order  []string
	seq    int64
	wake   chan struct{} // closed and replaced when a command is queued
	failsf string
}

type pepState struct {
	ID         string    `json:"pep_id"`
	Type       string    `json:"pep_type"`
	Registered time.Time `json:"registered_at"`
	LastStatus time.Time `json:"last_status_at,omitzero"`
	Commands   []Command `json:"commands"`
	Acks       []Ack     `json:"acks"`
}

// Command is one F5 command (pep_command.v1 subset the agent reads).
type Command struct {
	CommandID  string         `json:"command_id"`
	CommandSeq int64          `json:"command_seq"`
	Type       string         `json:"type"`
	Target     Target         `json:"target"`
	IssuedAt   string         `json:"issued_at"`
	ExpiresAt  string         `json:"expires_at,omitempty"`
	Params     map[string]any `json:"params,omitempty"`
	Reason     string         `json:"reason,omitempty"`
	// pep_command.v1 optional fields (spec 922da7d)
	ControlID       string `json:"control_id,omitempty"`
	ControlRevision int64  `json:"control_revision,omitempty"`
	EffectKind      string `json:"effect_kind,omitempty"`
	EffectExpiresAt string `json:"effect_expires_at,omitempty"`
}

// Target of a command: user, device or session.
type Target struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Ack is what the PEP answered for a command.
type Ack struct {
	CommandID string `json:"command_id"`
	Result    string `json:"result"`
	Detail    string `json:"detail,omitempty"`
	AckedAt   string `json:"acked_at"`
	// PCH contract draft 3.10 (optional)
	ErrorCode       string `json:"error_code,omitempty"`
	AppliedRevision int64  `json:"applied_revision,omitempty"`
}

func newF5() *F5 {
	return &F5{peps: map[string]*pepState{}, wake: make(chan struct{}), failsf: "deny"}
}

// Send queues a command for every registered PEP and returns its id (empty when no PEP is registered).
func (f *F5) Send(typ string, target Target, params map[string]any, reason string) string {
	return f.SendCommand(Command{Type: typ, Target: target, Params: params, Reason: reason})
}

// SendCommand queues a command built by the caller (control_id, effect_kind...); id, sequence and times are filled in.
func (f *F5) SendCommand(c Command) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.peps) == 0 {
		return ""
	}
	// sequence numbers follow the clock: an agent remembers the last one it saw across restarts, and
	// the fake (in memory) starts again after its own restart
	now := time.Now().UTC()
	f.seq = max(f.seq+1, now.UnixMicro())
	c.CommandID, c.CommandSeq, c.IssuedAt = uuidv7(), f.seq, now.Format(time.RFC3339)
	if c.ExpiresAt == "" {
		c.ExpiresAt = now.Add(5 * time.Minute).Format(time.RFC3339)
	}
	for _, id := range f.order {
		f.peps[id].Commands = append(f.peps[id].Commands, c)
	}
	close(f.wake)
	f.wake = make(chan struct{})
	return c.CommandID
}

// PEPs returns the registered PEPs with their commands and acks (for tests and /fake/peps).
func (f *F5) PEPs() []pepState {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]pepState, 0, len(f.order))
	for _, id := range f.order {
		p := *f.peps[id]
		p.Commands = append([]Command{}, p.Commands...)
		p.Acks = append([]Ack{}, p.Acks...)
		out = append(out, p)
	}
	return out
}

func (f *F5) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.peps {
		p.Acks = nil
	}
}

func (f *F5) routes(mux *http.ServeMux) {
	mux.HandleFunc("POST /pep/v1/registrations", f.register)
	mux.HandleFunc("POST /pep/v1/peps/{id}/status", f.status)
	mux.HandleFunc("GET /pep/v1/peps/{id}/config", f.config)
	mux.HandleFunc("GET /pep/v1/peps/{id}/commands", f.commands)
	mux.HandleFunc("POST /pep/v1/peps/{id}/commands/{cid}/ack", f.ack)
	mux.HandleFunc("GET /fake/peps", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, f.PEPs()) })
	mux.HandleFunc("POST /fake/commands", func(w http.ResponseWriter, r *http.Request) {
		var c struct {
			Type            string         `json:"type"`
			Target          Target         `json:"target"`
			Params          map[string]any `json:"params"`
			ControlID       string         `json:"control_id"`
			ControlRevision int64          `json:"control_revision"`
			EffectKind      string         `json:"effect_kind"`
			EffectExpiresAt string         `json:"effect_expires_at"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&c); err != nil || c.Type == "" || c.Target.Type == "" || c.Target.ID == "" {
			problem(w, 400, "invalid_request", `{"type": "reevaluate|revoke_session|block_subject|…", "target": {"type", "id"}}`)
			return
		}
		id := f.SendCommand(Command{Type: c.Type, Target: c.Target, Params: c.Params, ControlID: c.ControlID,
			ControlRevision: c.ControlRevision, EffectKind: c.EffectKind, EffectExpiresAt: c.EffectExpiresAt, Reason: "fake: manual"})
		if id == "" {
			problem(w, 409, "no_pep", "no PEP Agent is registered")
			return
		}
		writeJSON(w, 202, map[string]any{"command_id": id})
	})
}

func (f *F5) register(w http.ResponseWriter, r *http.Request) {
	var hello struct {
		PepType string `json:"pep_type"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&hello)
	if hello.PepType == "" {
		hello.PepType = "app"
	}
	f.mu.Lock()
	id := ""
	for n := len(f.order) + 1; id == "" || f.peps[id] != nil; n++ {
		id = fmt.Sprintf("pep-%s-%02d", hello.PepType, n)
	}
	f.peps[id] = &pepState{ID: id, Type: hello.PepType, Registered: time.Now().UTC()}
	f.order = append(f.order, id)
	fs := f.failsf
	f.mu.Unlock()
	writeJSON(w, 201, map[string]any{"pep_id": id, "config": map[string]any{"failsafe": fs, "heartbeat_interval_seconds": 10}})
}

// pep finds the PEP of the path. An agent keeps its pep_id in its state dir across restarts, so a
// PEP the fake does not know (the fake was restarted, it keeps nothing) is taken as registered.
func (f *F5) pep(_ http.ResponseWriter, r *http.Request) *pepState {
	id := r.PathValue("id")
	p := f.peps[id]
	if p == nil {
		p = &pepState{ID: id, Type: "unknown", Registered: time.Now().UTC()}
		f.peps[id] = p
		f.order = append(f.order, id)
	}
	return p
}

func (f *F5) status(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.pep(w, r); p != nil {
		p.LastStatus = time.Now().UTC()
		w.WriteHeader(204)
	}
}

func (f *F5) config(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	p, fs := f.pep(w, r), f.failsf
	f.mu.Unlock()
	if p == nil {
		return
	}
	etag := `"` + fs + `"`
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(304)
		return
	}
	w.Header().Set("ETag", etag)
	writeJSON(w, 200, map[string]any{"failsafe": fs, "heartbeat_interval_seconds": 10})
}

// commands long-polls: answers at once when there are commands after after_seq, else waits up to wait seconds (at most 30).
func (f *F5) commands(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after_seq"), 10, 64)
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	wait = min(max(wait, 0), 30)
	deadline := time.After(time.Duration(wait) * time.Second)
	for {
		f.mu.Lock()
		p := f.pep(w, r)
		if p == nil {
			f.mu.Unlock()
			return
		}
		var out []Command
		for _, c := range p.Commands {
			if c.CommandSeq > after {
				out = append(out, c)
			}
		}
		wake := f.wake
		f.mu.Unlock()
		if len(out) > 0 {
			writeJSON(w, 200, map[string]any{"commands": out})
			return
		}
		select {
		case <-wake:
		case <-deadline:
			writeJSON(w, 200, map[string]any{"commands": []Command{}})
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (f *F5) ack(w http.ResponseWriter, r *http.Request) {
	var a Ack
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&a); err != nil {
		problem(w, 400, "invalid_request", "ack body")
		return
	}
	a.CommandID = r.PathValue("cid")
	f.mu.Lock()
	defer f.mu.Unlock()
	if p := f.pep(w, r); p != nil {
		p.Acks = append(p.Acks, a)
		w.WriteHeader(204)
	}
}
