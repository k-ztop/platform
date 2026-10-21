// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: Tests that build refuses a bundle whose required_context does not match the attribute catalog.

package policytool_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/runtime/toolchain/policytool"
)

func TestBuildChecksRequiredContext(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, err := policy.NewSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	build := func(rule string, catalog any) error {
		src := "package p\nimport rego.v1\ndefault decision := {\"allow\": false}\ndecision := {\"allow\": true} if " + rule + "\n"
		in := map[string]any{"revision": "default:s@1", "engine": "opa", "content": map[string]any{
			"policy_set": map[string]any{"policies": []any{"p"}},
			"policies":   map[string]any{"p": map[string]any{"spec": map[string]any{"engine": "opa", "language": "rego", "source": map[string]any{"inline": src}}}},
		}}
		if catalog != nil {
			in["catalog"] = catalog
		}
		b, _ := json.Marshal(in)
		var out bytes.Buffer
		return policytool.Run(context.Background(), []string{"build"}, bytes.NewReader(b), &out, policytool.Options{Signer: s})
	}
	// specs and whole resources both count as catalog entries
	catalog := []any{
		map[string]any{"name": "dev.os", "entity_type": "device", "value_type": "string", "sources": []any{"edr"}, "pii": false},
		map[string]any{"kind": "CatalogEntry", "spec": map[string]any{"name": "hr.grade", "entity_type": "user", "value_type": "number"}},
	}
	for _, c := range []struct {
		rule    string
		catalog any
		want    string // "" = built
	}{
		{`input.entity_attributes.device["dev.os"] == "linux"`, catalog, ""},
		{`input.attributes["hr.grade"] > 2`, catalog, ""},
		{`input.attributes["hr.unknown"] == 1`, nil, ""}, // no catalog given: names are not checked
		{`input.attributes["hr.unknown"] == 1`, catalog, "not in the attribute catalog"},
		{`input.attributes["dev.os"] == "linux"`, catalog, "read input.entity_attributes.device"},
		{`input.attributes["hr.grade"] == "2"`, catalog, "used as string"},
		{`{ some k; input.attributes[k] == 1 }`, nil, "computed attribute keys"},
		{`input.attributes["hr.grade"] > 2`, []any{map[string]any{"value_type": "number"}}, "has no name"},
	} {
		err := build(c.rule, c.catalog)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.rule, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want) || !errors.Is(err, policytool.ErrUsage)):
			t.Errorf("%s: %v, want %q (usage error)", c.rule, err, c.want)
		}
	}
}
