// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Canonical JSON test vectors shared with the management server.

package fixtures

import (
	_ "embed"
	"encoding/json"
)

//go:embed contract/canonical.json
var canonicalJSON []byte

// CanonicalVector is one canonical JSON vector (contract/canonical.json).
type CanonicalVector struct {
	Name      string
	Input     json.RawMessage // the document as JSON text (decimal literals kept)
	Canonical string
	Digest    string
}

// CanonicalVectors returns the vectors shared with the management server.
func CanonicalVectors() []CanonicalVector {
	var doc struct {
		Vectors []struct {
			Name      string          `json:"name"`
			Input     json.RawMessage `json:"input"`
			InputJSON string          `json:"input_json"`
			Canonical string          `json:"canonical"`
			Digest    string          `json:"digest"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(canonicalJSON, &doc); err != nil {
		panic(err)
	}
	out := make([]CanonicalVector, 0, len(doc.Vectors))
	for _, v := range doc.Vectors {
		in := v.Input
		if v.InputJSON != "" {
			in = json.RawMessage(v.InputJSON)
		}
		out = append(out, CanonicalVector{v.Name, in, v.Canonical, v.Digest})
	}
	return out
}
