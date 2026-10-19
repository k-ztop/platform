// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Tests for the fake external authentication product.

package kit

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"testing"
)

// relay calls the fake product as Keycloak's rest adapter does (RestExternalAuthProvider).
func relay(t *testing.T, f *FakeMFA, secret, method, path string, body any) (int, map[string]any) {
	t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequestWithContext(t.Context(), method, f.URL+path, rd)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func TestFakeMFA(t *testing.T) {
	f, err := StartFakeMFA("")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Secret = "s3"
	f.Default = MFAAnswer{Status: "approved", Amr: []string{"hwk"}, AfterPolls: 1}
	f.Answers["bob"] = MFAAnswer{Status: "denied"}

	start := func(user string) string {
		code, out := relay(t, f, "s3", http.MethodPost, "/v1/transactions",
			map[string]any{"user_id": "u-" + user, "username": user, "method": "push", "acr": "2", "client_id": "ztop-console"})
		if code != http.StatusCreated || out["id"] == "" || out["expires_in"] == nil {
			t.Fatalf("start %s: %d %v", user, code, out)
		}
		return out["id"].(string)
	}
	poll := func(id string) map[string]any {
		code, out := relay(t, f, "s3", http.MethodGet, "/v1/transactions/"+id, nil)
		if code != http.StatusOK {
			t.Fatalf("poll: %d", code)
		}
		return out
	}

	id := start("alice")
	if st := poll(id)["status"]; st != "pending" {
		t.Errorf("first poll %v, want pending", st)
	}
	out := poll(id)
	if out["status"] != "approved" || !slices.Equal(toStrings(out["amr"]), []string{"hwk"}) {
		t.Errorf("second poll %v, want approved [hwk]", out)
	}
	if st := poll(start("bob"))["status"]; st != "denied" {
		t.Errorf("bob %v, want denied", st)
	}
	if code, _ := relay(t, f, "wrong", http.MethodPost, "/v1/transactions", map[string]any{"user_id": "u", "username": "u", "method": "push"}); code != http.StatusUnauthorized {
		t.Errorf("wrong secret: %d, want 401", code)
	}
	if code, _ := relay(t, f, "s3", http.MethodGet, "/v1/transactions/nope", nil); code != http.StatusNotFound {
		t.Errorf("unknown transaction: %d, want 404", code)
	}
	f.ExpiresIn = 0
	if st := poll(start("carol"))["status"]; st != "expired" {
		t.Errorf("expired transaction %v", st)
	}
	if n := len(f.Requests()); n != 3 {
		t.Errorf("%d requests recorded, want 3", n)
	}
	if p := f.Problems(); len(p) != 1 {
		t.Errorf("problems %v, want only the wrong secret", p)
	}
}

func toStrings(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}
