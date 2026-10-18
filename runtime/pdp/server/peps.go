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

// PepRegistry holds the attribute contract of each PEP (Pep.spec.attribute_contract). A PEP
// that is not registered has an empty contract. The list comes from the management API
// (PepFetcher) or, in development, from a file (-peps-file).
type PepRegistry struct {
	mu        sync.RWMutex
	contracts map[string][]string
}

// NewPepRegistry returns an empty registry.
func NewPepRegistry() *PepRegistry { return &PepRegistry{contracts: map[string][]string{}} }

// Set replaces the list: [{name, attribute_contract: [{name, source}]}].
func (r *PepRegistry) Set(doc []byte) error {
	var peps []struct {
		Name     string `json:"name"`
		Contract []struct {
			Name string `json:"name"`
		} `json:"attribute_contract"`
	}
	if len(bytes.TrimSpace(doc)) > 0 {
		if err := json.Unmarshal(doc, &peps); err != nil {
			return err
		}
	}
	m := map[string][]string{}
	for _, p := range peps {
		for _, c := range p.Contract {
			m[p.Name] = append(m[p.Name], c.Name)
		}
	}
	r.replace(m)
	return nil
}

func (r *PepRegistry) replace(m map[string][]string) {
	r.mu.Lock()
	r.contracts = m
	r.mu.Unlock()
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
	m := map[string][]string{}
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
			m[p.Metadata.Name] = []string{}
			for _, c := range p.Spec.Contract {
				m[p.Metadata.Name] = append(m[p.Metadata.Name], c.Name)
			}
		}
		if list.Next == "" {
			reg.replace(m)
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
