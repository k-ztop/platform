// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: OAuth2 client credentials token fetching and caching for runtime components.

// Package oauth gets OAuth2 access tokens for runtime components (client_credentials).
package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// ClientCredentials gets and caches an OAuth2 access token (RFC 6749 4.4) for a component's
// service client, e.g. the PDP's runtime ApiClient (Bundle:get, Pep:get, Pep:list) or the
// ztop-ldap verifier client. The secret is read from a file on every refresh (credential file,
// rotation without restart) and sent with HTTP Basic.
type ClientCredentials struct {
	TokenURL   string // IdP token endpoint
	ClientID   string
	SecretFile string
	Scope      string
	HTTP       *http.Client

	mu     sync.Mutex
	token  string
	expiry time.Time
}

// Forget drops the cached token: the next Token asks the IdP again. For a 401 or 403 from
// the server the token is for - on a first start a token taken before the management server
// registered the client lacks its tenant and would be refused until it expired (C4-12).
func (c *ClientCredentials) Forget() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.token = ""
}

// Token returns a valid access token, refreshing 30 s before expiry.
func (c *ClientCredentials) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expiry.Add(-30*time.Second)) {
		return c.token, nil
	}
	secret, err := os.ReadFile(c.SecretFile) //nolint:gosec // operator's configuration
	if err != nil {
		return "", fmt.Errorf("client secret: %w", err)
	}
	form := url.Values{"grant_type": {"client_credentials"}}
	if c.Scope != "" {
		form.Set("scope", c.Scope)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(strings.TrimSpace(string(secret))))
	res, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint answered %d", res.StatusCode)
	}
	var tr struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(b, &tr); err != nil || tr.AccessToken == "" {
		return "", errors.New("token endpoint answer has no access_token")
	}
	if tr.ExpiresIn <= 0 {
		tr.ExpiresIn = 60
	}
	c.token, c.expiry = tr.AccessToken, time.Now().Add(time.Duration(tr.ExpiresIn)*time.Second)
	return c.token, nil
}
