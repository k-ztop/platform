// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Spec checkout locator and JSON schema validation helpers for the testkit.

package kit

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
)

// IDBase is the prefix of every spec $id (D61, D113).
const IDBase = "https://github.com/k-ztop/spec/blob/main/"

// Spec is a k-ztop/spec checkout used for schema checks and catalogs.
type Spec struct {
	Dir      string
	mu       sync.Mutex
	compiler *jsonschema.Compiler
	cache    map[string]*jsonschema.Schema
}

// FindSpec locates the spec checkout: dir if set, else $ZTOP_SPEC_DIR, else the sibling
// checkout next to the platform repository (…/K-ZTOP/spec, the same default the management
// build uses, docs/development/java.md). It returns nil when none is found.
func FindSpec(dir string) *Spec {
	cands := []string{dir, os.Getenv("ZTOP_SPEC_DIR")}
	if wd, err := os.Getwd(); err == nil {
		for d := wd; ; d = filepath.Dir(d) {
			cands = append(cands, filepath.Join(d, "spec"), filepath.Join(d, "..", "spec"))
			if filepath.Dir(d) == d {
				break
			}
		}
	}
	for _, c := range cands {
		if c == "" {
			continue
		}
		if st, err := os.Stat(filepath.Join(c, "data-model", "decision.v1.schema.json")); err == nil && !st.IsDir() { //nolint:gosec // looking for the spec checkout the operator points at
			abs, _ := filepath.Abs(c)
			return NewSpec(abs)
		}
	}
	return nil
}

// NewSpec opens a spec checkout at dir.
func NewSpec(dir string) *Spec {
	c := jsonschema.NewCompiler()
	c.UseLoader(specLoader{dir: dir})
	c.AssertFormat()
	return &Spec{Dir: dir, compiler: c, cache: map[string]*jsonschema.Schema{}}
}

type specLoader struct{ dir string }

func (l specLoader) Load(url string) (any, error) {
	rel, ok := strings.CutPrefix(url, IDBase)
	if !ok {
		return nil, fmt.Errorf("schema %s is outside the spec", url)
	}
	b, err := os.ReadFile(filepath.Join(l.dir, filepath.FromSlash(rel)))
	if err != nil {
		return nil, err
	}
	return jsonschema.UnmarshalJSON(bytes.NewReader(b))
}

// Schema compiles the schema at a spec-relative path such as data-model/decision.v1.schema.json.
// A fragment selects a sub-schema: "api/runtime/schemas/x.json#/$defs/Y".
func (s *Spec) Schema(rel string) (*jsonschema.Schema, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sch, ok := s.cache[rel]; ok {
		return sch, nil
	}
	sch, err := s.compiler.Compile(IDBase + rel)
	if err != nil {
		return nil, err
	}
	s.cache[rel] = sch
	return sch, nil
}

// Validate checks a JSON document against a schema.
func (s *Spec) Validate(rel string, doc []byte) error {
	sch, err := s.Schema(rel)
	if err != nil {
		return fmt.Errorf("compile %s: %w", rel, err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		return fmt.Errorf("not JSON: %w", err)
	}
	return sch.Validate(inst)
}

// Catalog returns the codes of a catalog file in data-model/catalog (e.g. "reason_codes"), or
// of slots/slots.yaml for "slots".
func (s *Spec) Catalog(name string) (map[string]bool, error) {
	file := filepath.Join(s.Dir, "data-model", "catalog", name+".yaml")
	if name == "slots" {
		file = filepath.Join(s.Dir, "slots", "slots.yaml")
	}
	b, err := os.ReadFile(file) //nolint:gosec // file inside the spec checkout
	if err != nil {
		return nil, err
	}
	var c struct {
		Entries []struct {
			Code string `yaml:"code"`
		} `yaml:"entries"`
	}
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if len(c.Entries) == 0 {
		return nil, errors.New("empty catalog " + name)
	}
	out := map[string]bool{}
	for _, e := range c.Entries {
		out[e.Code] = true
	}
	return out, nil
}

// ValidateJSON checks doc against a spec schema. Without a spec checkout it only logs.
func (t *T) ValidateJSON(rel string, doc []byte) {
	if t.env.Spec == nil {
		t.Logf("no spec checkout: schema %s not checked", rel)
		return
	}
	if err := t.env.Spec.Validate(rel, doc); err != nil {
		t.Errorf("schema %s: %v", rel, oneLine(err))
	}
}

// RequireSpec skips the case when no spec checkout is available.
func (t *T) RequireSpec() *Spec {
	if t.env.Spec == nil {
		t.Skipf("no spec checkout (set -spec or ZTOP_SPEC_DIR)")
	}
	return t.env.Spec
}

func oneLine(err error) string {
	s := strings.ReplaceAll(err.Error(), "\n", " | ")
	if len(s) > 600 {
		s = s[:600] + "…"
	}
	return s
}
