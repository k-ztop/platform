package server

import (
	"bytes"
	"encoding/json"
	"os"
	"sync"
)

// PepRegistry holds the attribute contract of each PEP (Pep.spec.attribute_contract). A PEP
// that is not registered has an empty contract. 0.9 development reads a file (-peps-file);
// reading Pep resources from the management API is a later step.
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
	r.mu.Lock()
	r.contracts = m
	r.mu.Unlock()
	return nil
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
