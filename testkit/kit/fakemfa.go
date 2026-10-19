// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Controllable fake external authentication product that answers the reference REST relay protocol.

package kit

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// FakeMFA is a controllable external authentication product for the Keycloak relay step
// ztop-external-auth (KC-04, B과제 IT-02). It answers the reference REST protocol (rest adapter,
// relay v0):
//
//	POST /v1/transactions      {user_id, username, email?, method, acr?, client_id?, locale?}
//	  -> 201 {id, message, expires_in}
//	GET  /v1/transactions/{id} -> 200 {status: pending|approved|denied|expired, amr?}
//
// Each transaction stays pending for Answer.AfterPolls polls, then gives the answer of its
// user (Answers, else Default). With a Secret every call must carry it as a Bearer header.
type FakeMFA struct {
	URL       string
	Secret    string               // "" = no Authorization header checked
	Default   MFAAnswer            // answer for users not in Answers
	Answers   map[string]MFAAnswer // by username
	ExpiresIn int                  // seconds; default 60

	srv *http.Server

	mu       sync.Mutex
	txs      map[string]*mfaTx
	requests []map[string]any
	problems []string
}

// MFAAnswer is what the product says once the user acted.
type MFAAnswer struct {
	Status     string   // approved | denied | expired | pending (never answers)
	Amr        []string // reported with approved, e.g. ["hwk"] or ["mfa", "face"]
	AfterPolls int      // pending polls before the answer (a user who takes a while)
}

type mfaTx struct {
	user    string
	polls   int
	expires time.Time
}

// StartFakeMFA listens on addr ("" = a free loopback port). Keycloak's rest adapter accepts
// http only on the loopback address, so a live run starts it on the Keycloak host.
func StartFakeMFA(addr string) (*FakeMFA, error) {
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	f := &FakeMFA{Default: MFAAnswer{Status: "approved", Amr: []string{"mfa"}}, Answers: map[string]MFAAnswer{},
		ExpiresIn: 60, txs: map[string]*mfaTx{}}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	f.URL = "http://" + ln.Addr().String()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/transactions", f.start)
	mux.HandleFunc("GET /v1/transactions/{id}", f.poll)
	f.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = f.srv.Serve(ln) }()
	return f, nil
}

// Close stops the server.
func (f *FakeMFA) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = f.srv.Shutdown(ctx)
}

// Requests returns the transaction requests received so far (bodies as sent).
func (f *FakeMFA) Requests() []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]any(nil), f.requests...)
}

// Problems returns protocol problems seen in the relay's calls (missing fields, bad secret).
func (f *FakeMFA) Problems() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.problems...)
}

func (f *FakeMFA) problem(s string) {
	f.mu.Lock()
	f.problems = append(f.problems, s)
	f.mu.Unlock()
}

func (f *FakeMFA) authorized(w http.ResponseWriter, r *http.Request) bool {
	if f.Secret == "" {
		return true
	}
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+f.Secret)) == 1 {
		return true
	}
	f.problem(r.Method + " " + r.URL.Path + ": no or wrong Bearer secret")
	w.WriteHeader(http.StatusUnauthorized)
	return false
}

func (f *FakeMFA) start(w http.ResponseWriter, r *http.Request) {
	if !f.authorized(w, r) {
		return
	}
	var m map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&m); err != nil {
		f.problem("POST /v1/transactions: bad json")
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	for _, k := range []string{"user_id", "username", "method"} {
		if s, _ := m[k].(string); s == "" {
			f.problem("POST /v1/transactions: no " + k)
		}
	}
	user, _ := m["username"].(string)
	f.mu.Lock()
	id := NewRequestID()
	f.txs[id] = &mfaTx{user: user, expires: time.Now().Add(time.Duration(f.ExpiresIn) * time.Second)}
	f.requests = append(f.requests, m)
	exp := f.ExpiresIn
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "message": "testkit: 휴대폰 앱에서 승인하세요", "expires_in": exp})
}

func (f *FakeMFA) poll(w http.ResponseWriter, r *http.Request) {
	if !f.authorized(w, r) {
		return
	}
	f.mu.Lock()
	tx, ok := f.txs[r.PathValue("id")]
	var out map[string]any
	if ok {
		a, found := f.Answers[tx.user]
		if !found {
			a = f.Default
		}
		tx.polls++
		switch {
		case !time.Now().Before(tx.expires):
			out = map[string]any{"status": "expired"}
		case tx.polls <= a.AfterPolls || a.Status == "pending":
			out = map[string]any{"status": "pending"}
		default:
			out = map[string]any{"status": a.Status}
			if a.Status == "approved" && len(a.Amr) > 0 {
				out["amr"] = a.Amr
			}
		}
	}
	f.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
