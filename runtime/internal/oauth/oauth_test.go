// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for the OAuth2 client credentials token client.

package oauth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/k-ztop/platform/runtime/internal/oauth"
)

func TestClientCredentials(t *testing.T) {
	var calls atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		id, secret, ok := r.BasicAuth()
		if !ok || id != "ztop-pdp-default" || secret != "s3" || r.FormValue("grant_type") != "client_credentials" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"tok-1","expires_in":300}`))
	}))
	defer ts.Close()
	file := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(file, []byte("s3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cc := &oauth.ClientCredentials{TokenURL: ts.URL, ClientID: "ztop-pdp-default", SecretFile: file, HTTP: ts.Client()}
	for i := 0; i < 3; i++ {
		tok, err := cc.Token(context.Background())
		if err != nil || tok != "tok-1" {
			t.Fatalf("token %q %v", tok, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("%d token requests, want 1 (cached)", calls.Load())
	}
	// C4-12: after a 401/403 the caller forgets the token, the next Token asks again
	cc.Forget()
	if tok, err := cc.Token(context.Background()); err != nil || tok != "tok-1" || calls.Load() != 2 {
		t.Fatalf("after Forget: %q %v, %d requests (want 2)", tok, err, calls.Load())
	}
	bad := &oauth.ClientCredentials{TokenURL: ts.URL, ClientID: "other", SecretFile: file, HTTP: ts.Client()}
	if _, err := bad.Token(context.Background()); err == nil {
		t.Fatal("refused client got a token")
	}
}
