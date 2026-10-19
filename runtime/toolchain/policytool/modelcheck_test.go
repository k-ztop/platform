// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for the policy tool model-check command using the default policy models.

package policytool_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/k-ztop/platform/runtime/toolchain/policytool"
	"go.yaml.in/yaml/v3"
)

func modelSpec(t *testing.T, name string) map[string]any {
	t.Helper()
	b, err := os.ReadFile("../../../policies/models/" + name + ".yaml") //nolint:gosec // test fixture
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	js, _ := json.Marshal(doc)
	var out map[string]any
	_ = json.Unmarshal(js, &out)
	return out
}

func check(t *testing.T, req map[string]any) []map[string]any {
	t.Helper()
	in, _ := json.Marshal(req)
	var out bytes.Buffer
	if err := policytool.Run(context.Background(), []string{"model-check"}, bytes.NewReader(in), &out, policytool.Options{}); err != nil {
		t.Fatal(err)
	}
	var res struct {
		Issues []map[string]any `json:"issues"`
	}
	_ = json.Unmarshal(out.Bytes(), &res)
	return res.Issues
}

func has(issues []map[string]any, code, path string) bool {
	for _, i := range issues {
		if i["code"] == code && strings.HasPrefix(i["path"].(string), path) {
			return true
		}
	}
	return false
}

// model-check (D127 meta-policy): the defaults pass; a copy may only tighten; non-relaxable
// items; a site override may only tighten.
func TestModelCheck(t *testing.T) {
	for _, n := range []string{"n2sf", "nist", "kzta"} {
		if is := check(t, map[string]any{"kind": "PolicyModel", "resource": modelSpec(t, n)}); len(is) != 0 {
			t.Errorf("%s: %v", n, is)
		}
	}
	base := modelSpec(t, "n2sf")
	cp := modelSpec(t, "n2sf")
	m := cp["spec"].(map[string]any)["matrix"].(map[string]any)
	m["user"].(map[string]any)["S"].(map[string]any)["min_loa"] = "loa1"
	m["admin"].(map[string]any)["O"].(map[string]any)["min_loa"] = "loa1"
	m["user"].(map[string]any)["C"].(map[string]any)["device"] = map[string]any{"trust": "managed"}
	m["external"].(map[string]any)["S"].(map[string]any)["min_loa"] = "loa1" // below external O (loa2)
	is := check(t, map[string]any{"kind": "PolicyModel", "resource": cp, "base": base})
	for _, want := range [][2]string{
		{"relaxed", "/spec/matrix/user/S/min_loa"},
		{"not_relaxable", "/spec/matrix/admin/O/min_loa"},
		{"not_relaxable", "/spec/matrix/user/C/device/trust"},
		{"hierarchy", "/spec/matrix/external/S"},
	} {
		if !has(is, want[0], want[1]) {
			t.Errorf("missing %s at %s: %v", want[0], want[1], is)
		}
	}
	site := map[string]any{"spec": map[string]any{"resources": map[string]any{}, "overrides": map[string]any{
		"user":   map[string]any{"S": map[string]any{"session": map[string]any{"max": 3600, "idle": 600}}, "C": map[string]any{"device": map[string]any{"trust": "registered"}}},
		"nobody": map[string]any{"O": map[string]any{}}}}}
	is = check(t, map[string]any{"kind": "Site", "resource": site, "model": base})
	if !has(is, "relaxed", "/spec/overrides/user/C/device/trust") || !has(is, "invalid", "/spec/overrides/nobody/O") || has(is, "relaxed", "/spec/overrides/user/S") {
		t.Errorf("site: %v", is)
	}
	in, _ := json.Marshal(map[string]any{"kind": "Pep", "resource": map[string]any{}})
	if err := policytool.Run(context.Background(), []string{"model-check"}, bytes.NewReader(in), &bytes.Buffer{}, policytool.Options{}); err == nil {
		t.Error("unknown kind accepted")
	}
}
