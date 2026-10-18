// Package idtoken verifies OIDC ID or access tokens from several issuers: the tenant's
// IdP and the IdentityProviders it trusts. A verified token gives subject properties: issuer,
// acr, amr, auth_time, sid and the claims named by the issuer's ClaimMapping rules. Only a
// verified token may supply them; unverified PEP properties stay under the attribute contract.
package idtoken

import (
	"context"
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
}

// New builds a verifier.
func New(list []Issuer, hc *http.Client) (*Verifier, error) {
	v := &Verifier{HTTP: hc, issuers: map[string]*issuer{}}
	if v.HTTP == nil {
		v.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	for _, i := range list {
		if i.Issuer == "" || i.JWKSURI == "" {
			return nil, fmt.Errorf("issuer %q needs issuer and jwks_uri", i.Name)
		}
		v.issuers[i.Issuer] = &issuer{Issuer: i}
	}
	return v, nil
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
	for _, m := range is.Mappings {
		if x, ok := claim(c, m.From); ok && m.To != "" {
			props[m.To] = x
		}
	}
	return &Result{Issuer: is.Name, Subject: sub, Properties: props}, nil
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
	res, err := v.HTTP.Do(req) //nolint:gosec // see above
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
