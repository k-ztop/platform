// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Registry of PEP attribute contracts and capabilities fed from the management API or a file.

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// PepRegistry holds the attribute contract of each PEP (Pep.spec.attribute_contract) and which
// PEPs are registered. The list comes from the management API (PepFetcher, KR-4, RT-04) or, in
// development, from a file (-peps-file).
type PepRegistry struct {
	mu        sync.RWMutex
	contracts map[string][]string
	caps      map[string][]string // Pep.spec.capabilities (obligation and command types from Hello)
	known     map[string]bool     // registered PEPs whose enrollment is not revoked
	loaded    bool                // a list was read (from the management API or a file)

	// refresh reads the list again at once (PepFetcher.Run sets it), at most every
	// refreshEvery, so a PEP enrolled a moment ago need not wait for the next interval.
	refresh      func(context.Context) error
	refreshMu    sync.Mutex
	lastRefresh  time.Time
	refreshEvery time.Duration
}

// NewPepRegistry returns an empty registry.
func NewPepRegistry() *PepRegistry {
	return &PepRegistry{contracts: map[string][]string{}, known: map[string]bool{}, refreshEvery: 5 * time.Second}
}

// revokedEnrollment: Pep.spec.enrollment of a PEP whose enrollment was taken back.
const revokedEnrollment = "revoked"

// Set replaces the list: [{name, attribute_contract: [{name, source}]}].
func (r *PepRegistry) Set(doc []byte) error {
	var peps []struct {
		Name     string `json:"name"`
		Contract []struct {
			Name string `json:"name"`
		} `json:"attribute_contract"`
		Capabilities *[]string `json:"capabilities"`
		Enrollment   string    `json:"enrollment"`
	}
	if len(bytes.TrimSpace(doc)) > 0 {
		if err := json.Unmarshal(doc, &peps); err != nil {
			return err
		}
	}
	m, caps, known := map[string][]string{}, map[string][]string{}, map[string]bool{}
	for _, p := range peps {
		if p.Enrollment != revokedEnrollment {
			known[p.Name] = true
		}
		for _, c := range p.Contract {
			m[p.Name] = append(m[p.Name], c.Name)
		}
		if p.Capabilities != nil {
			caps[p.Name] = append([]string{}, *p.Capabilities...)
		}
	}
	r.replace(m, caps, known)
	return nil
}

func (r *PepRegistry) replace(m, caps map[string][]string, known map[string]bool) {
	r.mu.Lock()
	r.contracts, r.caps, r.known, r.loaded = m, caps, known, true
	r.mu.Unlock()
}

// Registered reports whether a PEP may ask for decisions: registered with the tenant and its
// enrollment not revoked. Until a first list is read every PEP is taken (the PDP keeps deciding
// while the management server is not reachable yet, B8), and the second result is false then.
// A PEP not in the list makes the registry read the list again at once (at most every
// refreshEvery) before it is refused.
func (r *PepRegistry) Registered(ctx context.Context, pep string) (ok, loaded bool) {
	r.mu.RLock()
	ok, loaded, refresh := r.known[pep], r.loaded, r.refresh
	r.mu.RUnlock()
	if ok || !loaded || refresh == nil {
		return ok || !loaded, loaded
	}
	r.refreshMu.Lock()
	if time.Since(r.lastRefresh) >= r.refreshEvery {
		r.lastRefresh = time.Now()
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_ = refresh(cctx) // a failed read keeps the list
		cancel()
	}
	r.refreshMu.Unlock()
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.known[pep], true
}

// Len returns the number of PEPs with a contract.
func (r *PepRegistry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.contracts)
}

// PepFetcher reads the Pep resources from the management API (M2 GET /mgmt/v1/peps, runtime
// role Pep:list, KR-4) every Interval. A failed read keeps the last list: decisions go on with
// the contracts the PDP had (B8).
type PepFetcher struct {
	Base     string // management server base URL (tenant admin host)
	HTTP     *http.Client
	Token    func(ctx context.Context) (string, error) // runtime role token; nil = mTLS only
	Interval time.Duration                             // default 30 s
	Log      *slog.Logger
}

// Run reads until ctx ends.
func (f *PepFetcher) Run(ctx context.Context, reg *PepRegistry) {
	if f.Interval == 0 {
		f.Interval = 30 * time.Second
	}
	if f.Log == nil {
		f.Log = slog.Default()
	}
	reg.mu.Lock()
	reg.refresh = func(c context.Context) error { return f.Once(c, reg) }
	reg.mu.Unlock()
	failing := false
	for {
		err := f.Once(ctx, reg)
		switch {
		case err != nil && !failing:
			f.Log.Warn("PEP contracts not read, keeping the last list", "err", err)
			failing = true
		case err == nil && failing:
			f.Log.Info("PEP contracts read again", "peps", reg.Len())
			failing = false
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(f.Interval):
		}
	}
}

// Once reads every page and replaces the registry.
func (f *PepFetcher) Once(ctx context.Context, reg *PepRegistry) error {
	hc := f.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	m, caps, known := map[string][]string{}, map[string][]string{}, map[string]bool{}
	token := ""
	for page := 0; page < 100; page++ {
		u := strings.TrimRight(f.Base, "/") + "/mgmt/v1/peps?page_size=200"
		if token != "" {
			u += "&page_token=" + url.QueryEscape(token)
		}
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		//nolint:gosec // the management URL is the operator's configuration
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
		if err != nil {
			cancel()
			return err
		}
		if f.Token != nil {
			t, err := f.Token(cctx)
			if err != nil {
				cancel()
				return err
			}
			req.Header.Set("Authorization", "Bearer "+t)
		}
		res, err := hc.Do(req) //nolint:gosec // see above
		if err != nil {
			cancel()
			return err
		}
		var list struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Spec struct {
					Contract []struct {
						Name string `json:"name"`
					} `json:"attribute_contract"`
					Capabilities *[]string `json:"capabilities"`
					Enrollment   string    `json:"enrollment"`
				} `json:"spec"`
			} `json:"items"`
			Next string `json:"next_page_token"`
		}
		if res.StatusCode != http.StatusOK {
			_ = res.Body.Close()
			cancel()
			return fmt.Errorf("GET /mgmt/v1/peps: status %d", res.StatusCode)
		}
		err = json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(&list)
		_ = res.Body.Close()
		cancel()
		if err != nil {
			return err
		}
		for _, p := range list.Items {
			if p.Spec.Enrollment != revokedEnrollment {
				known[p.Metadata.Name] = true
			}
			m[p.Metadata.Name] = []string{}
			for _, c := range p.Spec.Contract {
				m[p.Metadata.Name] = append(m[p.Metadata.Name], c.Name)
			}
			if p.Spec.Capabilities != nil {
				caps[p.Metadata.Name] = append([]string{}, *p.Spec.Capabilities...)
			}
		}
		if list.Next == "" {
			reg.replace(m, caps, known)
			return nil
		}
		token = list.Next
	}
	return errors.New("GET /mgmt/v1/peps: too many pages")
}

// LoadFile reads a peps file.
func (r *PepRegistry) LoadFile(file string) error {
	b, err := os.ReadFile(file) //nolint:gosec // path from the operator's configuration
	if err != nil {
		return err
	}
	return r.Set(b)
}

// Contract returns the property paths a PEP may supply.
func (r *PepRegistry) Contract(pep string) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.contracts[pep]
}

// Capabilities returns what a PEP reported it can carry out; nil when unknown (not checked).
// With a policy model a permit whose obligation the PEP cannot carry out is a deny.
func (r *PepRegistry) Capabilities(pep string) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.caps[pep]
}
