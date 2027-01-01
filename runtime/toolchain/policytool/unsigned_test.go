// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-12-25
// Purpose: Tests the unsigned build the management server signs through ztop-crypto.

package policytool_test

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/runtime/toolchain/policytool"
)

func TestBuildUnsigned(t *testing.T) {
	build := func(unsigned bool) (map[string]any, error) {
		in, _ := json.Marshal(map[string]any{"revision": "default:s@1", "engine": "opa", "unsigned": unsigned, "content": map[string]any{
			"policy_set": map[string]any{"policies": []any{"p"}},
			"policies": map[string]any{"p": map[string]any{"spec": map[string]any{"engine": "opa", "language": "rego",
				"source": map[string]any{"inline": "package p\nimport rego.v1\ndefault decision := {\"allow\": false}\n"}}}},
		}})
		var out bytes.Buffer
		if err := policytool.Run(context.Background(), []string{"build"}, bytes.NewReader(in), &out, policytool.Options{}); err != nil {
			return nil, err
		}
		var m map[string]any
		return m, json.Unmarshal(out.Bytes(), &m)
	}
	m, err := build(true)
	if err != nil {
		t.Fatal(err)
	}
	b := m["bundle"].(map[string]any)
	if s, ok := b["signatures"].([]any); !ok || len(s) != 0 {
		t.Errorf("signatures %v, want an empty list", b["signatures"])
	}
	if b["digest"] != policy.Digest(m["content"].(string)) {
		t.Errorf("digest %v does not match the content to sign", b["digest"])
	}
	if _, err := build(false); err == nil {
		t.Error("built without a key though a signature was asked for")
	}
}
