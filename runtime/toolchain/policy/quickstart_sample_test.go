// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-11-22
// Purpose: Keeps the public demo API quickstart (samples/api-quickstart) true: its policy added to
// the default allow set, under the default N2SF-type model, gives the documented decisions.

package policy

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestAPIQuickstartSample(t *testing.T) {
	dir := "../../../samples/api-quickstart"
	rego, err := os.ReadFile(filepath.Join(dir, "policy", "quickstart-rules.rego"))
	if err != nil {
		t.Fatal(err)
	}
	d := defaults(t)
	var base map[string]any
	_ = json.Unmarshal(d["Policy"]["ztop-base-actions"], &base)
	var model map[string]any
	_ = json.Unmarshal(d["PolicyModel"]["n2sf"], &model)
	c := map[string]any{
		"policy_sets": map[string]any{"ztop-base": map[string]any{
			"policies": []any{"ztop-base-actions", "quickstart-rules"}, "combining": "deny-overrides"}},
		"policies": map[string]any{
			"ztop-base-actions": map[string]any{"version": 1, "spec": base},
			"quickstart-rules": map[string]any{"version": 1, "spec": map[string]any{
				"engine": "opa", "language": "rego", "source": map[string]any{"inline": string(rego)}}},
		},
		"models": map[string]any{"n2sf": model},
		"sites":  map[string]any{"default": map[string]any{"default": true, "resources": map[string]any{}, "model_ref": map[string]any{"name": "n2sf"}}},
	}
	raw, _ := json.Marshal(c)
	b, err := Load(context.Background(), "quickstart:tenant@1", raw)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(dir, "expected.tsv")) //nolint:gosec // test fixture path
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		col := strings.Split(line, "\t")
		js, err := os.ReadFile(filepath.Join(dir, "requests", col[0]+".json")) //nolint:gosec // test fixture path
		if err != nil {
			t.Fatal(err)
		}
		var req map[string]any
		if err := json.Unmarshal(js, &req); err != nil {
			t.Fatalf("%s: %v", col[0], err)
		}
		// the PDP finds no risk or posture for these demo users: the lowest level needs none
		r := decideIn(t, b, Input{Request: req, Attributes: map[string]any{}})
		want := col[1] == "true"
		if r.Allow != want || !slices.Contains(r.ReasonCodes, col[2]) {
			t.Errorf("%s: allow %v %v (stages %+v), want %v %s", col[0], r.Allow, r.ReasonCodes, r.Stages, want, col[2])
		}
		n++
	}
	if n != 6 {
		t.Errorf("%d cases, want 6", n)
	}
}
