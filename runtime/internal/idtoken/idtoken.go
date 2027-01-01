// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Verifies OIDC tokens from several issuers and maps claims to subject properties.

// Package idtoken verifies OIDC ID or access tokens from several issuers: the tenant's
// IdP and the IdentityProviders it trusts. A verified token gives subject properties: issuer,
// acr, amr, auth_time, sid and the claims named by the issuer's ClaimMapping rules. Only a
// verified token may supply them; unverified PEP properties stay under the attribute contract.
package idtoken

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/k-ztop/platform/runtime/internal/jose"
	"github.com/k-ztop/platform/runtime/internal/mgmt"
)

// Mapping is one ClaimMapping.spec rule: claim (dotted path) -> subject property.
type Mapping struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// Issuer is a trusted issuer (IdentityProvider.spec + its ClaimMapping rules).
type Issuer struct {
	Name      string    `json:"name"`
	Issuer    string    `json:"issuer"`
	JWKSURI   string    `json:"jwks_uri"`
	Audiences []string  `json:"audiences"` // accepted aud values; empty = not checked
	Mappings  []Mapping `json:"claim_mappings"`
	// AMRMap maps the issuer's amr values to K-ZTOP's (e.g. motp -> otp) before amr becomes a
	// subject property; unlisted values are kept.
	AMRMap map[string]string `json:"amr_map,omitempty"`
	// CAFile: PEM CA certificates for this issuer's JWKS over https (a private CA); empty = the
	// verifier's HTTP client as it is.
	CAFile string `json:"ca_file,omitempty"`
	// Discovery: the issuer's OIDC discovery URL (informational here; jwks_uri is used).
	Discovery string `json:"discovery,omitempty"`
}

// LoadIssuers reads a JSON array of Issuer (-idp-file).
func LoadIssuers(file string) ([]Issuer, error) {
	b, err := os.ReadFile(file) //nolint:gosec // operator's configuration
	if err != nil {
		return nil, err
	}
	var l []Issuer
	return l, json.Unmarshal(b, &l)
}

// Verifier checks tokens of its issuers.
type Verifier struct {
	HTTP *http.Client
	Skew time.Duration // default 60 s
	Now  func() time.Time

	mu      sync.Mutex
	issuers map[string]*issuer
}

type issuer struct {
	Issuer
	keys    jose.JWKS
	fetched time.Time
	http    *http.Client // with CAFile: a client trusting it; nil = Verifier.HTTP
}

// New builds a verifier.
func New(list []Issuer, hc *http.Client) (*Verifier, error) {
	v := &Verifier{HTTP: hc, issuers: map[string]*issuer{}}
	if v.HTTP == nil {
		v.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	if err := v.SetIssuers(list); err != nil {
		return nil, err
	}
	return v, nil
}

// SetIssuers replaces the trusted issuers (IdentityProvider list from the management API); the
// keys of an issuer whose jwks_uri did not change are kept. On an error nothing changes.
func (v *Verifier) SetIssuers(list []Issuer) error {
	m := map[string]*issuer{}
	for _, i := range list {
		if i.Issuer == "" || i.JWKSURI == "" {
			return fmt.Errorf("issuer %q needs issuer and jwks_uri", i.Name)
		}
		is := &issuer{Issuer: i}
		if i.CAFile != "" {
			hc, err := caClient(i.CAFile, v.HTTP)
			if err != nil {
				return fmt.Errorf("issuer %q ca_file: %w", i.Name, err)
			}
			is.http = hc
		}
		m[i.Issuer] = is
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for k, is := range m {
		if old := v.issuers[k]; old != nil && old.JWKSURI == is.JWKSURI && old.CAFile == is.CAFile {
			is.keys, is.fetched = old.keys, old.fetched
		}
	}
	v.issuers = m
	return nil
}

// FromManagement builds the issuers from IdentityProvider and ClaimMapping resources: OIDC
// providers with an issuer and trust.jwks_uri, with the rules of the ClaimMappings that name
// them. audiences applies to every issuer (the resources have none; empty = not checked).
// Providers that cannot verify tokens here (SAML, LDAP, no jwks_uri) are left out.
func FromManagement(idps, mappings []mgmt.Resource, audiences []string) ([]Issuer, []error) {
	type idpSpec struct {
		Name     string
		Protocol string `json:"protocol"`
		Issuer   string `json:"issuer"`
		Trust    struct {
			JWKSURI string `json:"jwks_uri"`
		} `json:"trust"`
	}
	type mapSpec struct {
		IdP   string    `json:"idp"`
		Rules []Mapping `json:"rules"`
	}
	ids, errs := mgmt.Specs(idps, func(s *idpSpec, n string) { s.Name = n })
	maps, e2 := mgmt.Specs(mappings, func(*mapSpec, string) {})
	errs = append(errs, e2...)
	rules := map[string][]Mapping{}
	for _, m := range maps {
		rules[m.IdP] = append(rules[m.IdP], m.Rules...)
	}
	var out []Issuer
	for _, i := range ids {
		if i.Protocol != "oidc" || i.Issuer == "" || i.Trust.JWKSURI == "" {
			continue
		}
		out = append(out, Issuer{Name: i.Name, Issuer: i.Issuer, JWKSURI: i.Trust.JWKSURI,
			Audiences: append([]string(nil), audiences...), Mappings: rules[i.Name]})
	}
	return out, errs
}

// Result of a verified token.
type Result struct {
	Issuer     string         // the issuer's name
	Subject    string         // sub
	Properties map[string]any // subject properties to use
}

// ErrInvalid marks a token that must not be used.
var ErrInvalid = errors.New("token not valid")

// Verify checks signature, issuer, audience and times, and maps the claims.
func (v *Verifier) Verify(ctx context.Context, token string) (*Result, error) {
	j, err := jose.ParseJWS(token)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	var c map[string]any
	if err := json.Unmarshal(j.Payload, &c); err != nil {
		return nil, fmt.Errorf("%w: claims", ErrInvalid)
	}
	iss, _ := c["iss"].(string)
	v.mu.Lock()
	is := v.issuers[iss]
	v.mu.Unlock()
	if is == nil {
		return nil, fmt.Errorf("%w: issuer %q is not trusted", ErrInvalid, iss)
	}
	if err := v.check(ctx, is, j); err != nil {
		return nil, err
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	skew := v.Skew
	if skew == 0 {
		skew = 60 * time.Second
	}
	n, sk := now.Unix(), int64(skew/time.Second)
	exp, okExp := num(c["exp"])
	switch {
	case !okExp || n > int64(exp)+sk:
		return nil, fmt.Errorf("%w: expired", ErrInvalid)
	case notBefore(c, n+sk):
		return nil, fmt.Errorf("%w: not yet valid", ErrInvalid)
	case len(is.Audiences) > 0 && !audience(c["aud"], is.Audiences):
		return nil, fmt.Errorf("%w: audience", ErrInvalid)
	}
	sub, _ := c["sub"].(string)
	if sub == "" {
		return nil, fmt.Errorf("%w: no sub", ErrInvalid)
	}
	props := map[string]any{"issuer": iss}
	for _, k := range []string{"acr", "amr", "auth_time", "sid"} {
		if x, ok := c[k]; ok {
			props[k] = x
		}
	}
	if a, ok := props["amr"]; ok && len(is.AMRMap) > 0 {
		props["amr"] = mapAMR(a, is.AMRMap)
	}
	for _, m := range is.Mappings {
		if x, ok := claim(c, m.From); ok && m.To != "" {
			props[m.To] = x
		}
	}
	return &Result{Issuer: is.Name, Subject: sub, Properties: props}, nil
}

// VerifySigned checks a JWT of a trusted issuer without the access/ID token rules: signature
// with the issuer's JWKS, audience (when the issuer lists some), exp when present, iat and nbf
// not in the future. It returns the issuer's name and the claims; the caller checks the rest
// (OIDC Back-Channel Logout logout_token: events, sid/sub, nonce, jti).
func (v *Verifier) VerifySigned(ctx context.Context, token string) (string, map[string]any, error) {
	j, err := jose.ParseJWS(token)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	var c map[string]any
	if err := json.Unmarshal(j.Payload, &c); err != nil {
		return "", nil, fmt.Errorf("%w: claims", ErrInvalid)
	}
	iss, _ := c["iss"].(string)
	v.mu.Lock()
	is := v.issuers[iss]
	v.mu.Unlock()
	if is == nil {
		return "", nil, fmt.Errorf("%w: issuer %q is not trusted", ErrInvalid, iss)
	}
	if err := v.check(ctx, is, j); err != nil {
		return "", nil, err
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	skew := v.Skew
	if skew == 0 {
		skew = 60 * time.Second
	}
	n, sk := now.Unix(), int64(skew/time.Second)
	if exp, ok := num(c["exp"]); ok && n > int64(exp)+sk {
		return "", nil, fmt.Errorf("%w: expired", ErrInvalid)
	}
	if notBefore(c, n+sk) {
		return "", nil, fmt.Errorf("%w: not yet valid", ErrInvalid)
	}
	if len(is.Audiences) > 0 && !audience(c["aud"], is.Audiences) {
		return "", nil, fmt.Errorf("%w: audience", ErrInvalid)
	}
	return is.Name, c, nil
}

// check verifies the signature with the issuer's JWKS, fetching it again once for an unknown kid.
func (v *Verifier) check(ctx context.Context, is *issuer, j *jose.JWS) error {
	keys, err := v.keys(ctx, is, false)
	if err != nil {
		return err
	}
	if err := j.Verify(keys); err == nil {
		return nil
	}
	if keys, err = v.keys(ctx, is, true); err != nil {
		return err
	}
	if err := j.Verify(keys); err != nil {
		return fmt.Errorf("%w: signature: %w", ErrInvalid, err)
	}
	return nil
}

func (v *Verifier) keys(ctx context.Context, is *issuer, refresh bool) (jose.JWKS, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if !is.fetched.IsZero() && (!refresh || time.Since(is.fetched) < 10*time.Second) && time.Since(is.fetched) < time.Hour {
		return is.keys, nil
	}
	//nolint:gosec // jwks_uri comes from the operator's IdentityProvider configuration
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, is.JWKSURI, nil)
	if err != nil {
		return jose.JWKS{}, err
	}
	hc := v.HTTP
	if is.http != nil {
		hc = is.http
	}
	res, err := hc.Do(req) //nolint:gosec // see above
	if err != nil {
		if !is.fetched.IsZero() {
			return is.keys, nil
		}
		return jose.JWKS{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return jose.JWKS{}, fmt.Errorf("JWKS %s: status %d", is.Name, res.StatusCode)
	}
	var set jose.JWKS
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&set); err != nil {
		return jose.JWKS{}, err
	}
	is.keys, is.fetched = set, time.Now()
	return set, nil
}

// Name returns the name of the trusted issuer with this iss ("" when it is not trusted).
func (v *Verifier) Name(iss string) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	if is := v.issuers[iss]; is != nil {
		return is.Name
	}
	return ""
}

// mapAMR maps amr values (an array, or one string) by m; values m does not name are kept, and a
// value that maps onto one already present is not repeated.
func mapAMR(a any, m map[string]string) any {
	var in []any
	switch x := a.(type) {
	case []any:
		in = x
	case string:
		in = []any{x}
	default:
		return a
	}
	out := make([]any, 0, len(in))
	seen := map[string]bool{}
	for _, v := range in {
		s, ok := v.(string)
		if !ok {
			out = append(out, v)
			continue
		}
		if to, ok := m[s]; ok && to != "" {
			s = to
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// caClient: a client like base (timeout) whose TLS trusts only the CA certificates in file.
func caClient(file string, base *http.Client) (*http.Client, error) {
	pem, err := os.ReadFile(file) //nolint:gosec // operator's configuration
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no PEM certificate", file)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	timeout := 10 * time.Second
	if base != nil && base.Timeout != 0 {
		timeout = base.Timeout
	}
	return &http.Client{Timeout: timeout, Transport: tr}, nil
}

func notBefore(c map[string]any, limit int64) bool {
	if nbf, ok := num(c["nbf"]); ok && int64(nbf) > limit {
		return true
	}
	iat, ok := num(c["iat"])
	return ok && int64(iat) > limit
}

func audience(aud any, want []string) bool {
	switch a := aud.(type) {
	case string:
		return slices.Contains(want, a)
	case []any:
		for _, x := range a {
			if s, ok := x.(string); ok && slices.Contains(want, s) {
				return true
			}
		}
	}
	return false
}

// claim reads a dotted claim path (e.g. realm_access.roles).
func claim(c map[string]any, path string) (any, bool) {
	var cur any = c
	for _, p := range strings.Split(path, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[p]; !ok {
			return nil, false
		}
	}
	return cur, true
}

func num(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}
