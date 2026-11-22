// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for masking personal values in events.

package masking

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type fixed struct {
	k   Key
	err error
}

func (f fixed) Key(context.Context) (Key, error) { return f.k, f.err }

func TestEventMasking(t *testing.T) {
	k := Key{Kid: "k1", Raw: []byte("0123456789abcdef0123456789abcdef")}
	m := New(fixed{k: k}, nil, nil)
	doc := []byte(`{"id":"e1","type":"kr.ztop.authn.v1","data":{"actor":{"type":"user","id":"u-1"},
	  "username":"kim","context":{"client_ip":"192.0.2.7","emails":["a"],"email":"kim@example.test"},
	  "tags":{"username":["kim","lee"]},"name":"policy-a","latency_us":5,"done":"` + k.Mask("x") + `"}}`)
	out := m.Event(context.Background(), doc)
	var ev struct {
		ID   string         `json:"id"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(out, &ev); err != nil {
		t.Fatal(err)
	}
	d := ev.Data
	if d["username"] != k.Mask("kim") || d["context"].(map[string]any)["email"] != k.Mask("kim@example.test") ||
		d["context"].(map[string]any)["client_ip"] != k.Mask("192.0.2.7") {
		t.Errorf("personal values not masked: %s", out)
	}
	if u := d["tags"].(map[string]any)["username"].([]any); u[1] != k.Mask("lee") {
		t.Errorf("array items not masked: %v", u)
	}
	if d["actor"].(map[string]any)["id"] != "u-1" || d["name"] != "policy-a" || ev.ID != "e1" {
		t.Errorf("non-personal values changed: %s", out)
	}
	if d["done"] != k.Mask("x") {
		t.Error("a masked value was masked again")
	}
	if strings.Contains(string(out), "kim") {
		t.Errorf("clear value left: %s", out)
	}
	clean := []byte(`{"id":"e2","data":{"actor":{"id":"u-1"}}}`)
	if string(m.Event(context.Background(), clean)) != string(clean) {
		t.Error("a document without personal values was rewritten")
	}
}

// Without a key the values are redacted, never kept in clear.
func TestRedactWithoutKey(t *testing.T) {
	m := New(fixed{err: errors.New("crypto down")}, nil, nil)
	out := m.Event(context.Background(), []byte(`{"data":{"email":"kim@example.test"}}`))
	if !strings.Contains(string(out), `"email":"redacted"`) {
		t.Errorf("got %s", out)
	}
}
