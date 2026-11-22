// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Common command-line flags for components that read management resources.

package mgmt

import (
	"flag"
	"net/http"
	"path/filepath"
	"time"

	"github.com/k-ztop/platform/runtime/internal/oauth"
)

// Flags are the common options of a component that reads management resources.
type Flags struct {
	URL        *string
	TokenURL   *string
	ClientID   *string
	SecretFile *string
	Interval   *time.Duration
	SecretsDir *string
}

// AddFlags registers -mgmt-url, -mgmt-token-url, -mgmt-client-id, -mgmt-client-secret-file,
// -mgmt-interval and -secrets-dir; env reads the component's ZTOP_<C>_<NAME> variables.
func AddFlags(fs *flag.FlagSet, env func(name, def string) string, kinds string) *Flags {
	every := 30 * time.Second
	if d, err := time.ParseDuration(env("MGMT_INTERVAL", "")); err == nil {
		every = d
	}
	return &Flags{
		URL:        fs.String("mgmt-url", env("MGMT_URL", ""), "management server base URL: "+kinds+" are read from it (runtime role) unless the file option is given (development)"),
		TokenURL:   fs.String("mgmt-token-url", env("MGMT_TOKEN_URL", ""), "IdP token endpoint for the runtime ApiClient of -mgmt-url"),
		ClientID:   fs.String("mgmt-client-id", env("MGMT_CLIENT_ID", ""), "runtime ApiClient for -mgmt-url"),
		SecretFile: fs.String("mgmt-client-secret-file", env("MGMT_CLIENT_SECRET_FILE", ""), "file holding its secret"),
		Interval:   fs.Duration("mgmt-interval", every, "how often the management resources are read again"),
		SecretsDir: fs.String("secrets-dir", env("SECRETS_DIR", ""), "directory of Secret files named by secret_ref (KR-33 (안)); default /etc/k-ztop/secrets/<tenant>/refs"),
	}
}

// Client returns the management client (nil without -mgmt-url). The management host has a
// public (tenant) certificate: system roots.
func (f *Flags) Client() *Client {
	if *f.URL == "" {
		return nil
	}
	hc := &http.Client{Timeout: 20 * time.Second}
	c := &Client{Base: *f.URL, HTTP: hc}
	if *f.ClientID != "" {
		cc := &oauth.ClientCredentials{TokenURL: *f.TokenURL, ClientID: *f.ClientID, SecretFile: *f.SecretFile, HTTP: hc}
		c.Token, c.Forget = cc.Token, cc.Forget
	}
	return c
}

// Secrets returns the Secret file directory of a tenant.
func (f *Flags) Secrets(tenant string) string {
	if *f.SecretsDir != "" {
		return *f.SecretsDir
	}
	return filepath.Join("/etc/k-ztop/secrets", tenant, "refs")
}
