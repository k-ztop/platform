// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Decision token receiver-side verification profile for the Go PEP SDK.

// Package dtoken is the receiver side of decision tokens (D21, RT-02): the verification profile
// of basic design 3.1 / TTA-2 5.3.5. A PEP or protected resource may skip the F1 call only when
// every check passes; a valid signature alone is never enough. Any failure means "ask the PDP
// again", never "deny".
//
// Where the keys come from (instance keys in the tenant JWKS today, ztop-crypto certified keys
// after RP-02/Q4) is behind KeySource.
package dtoken

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/k-ztop/platform/runtime/pepsdk/jws"
)

// Type is the JOSE typ of a decision token.
const Type = "ztop-dt+jwt"

// Expect is what the receiver knows about the request in front of it. Every set field must
// match the token.
type Expect struct {
	Issuer     string // tenant PDP, https://<tenant>.<server>/pdp
	Audience   string // the protected resource (KR-5: resource.id)
	Subject    string
	SubjectIdP string // ztop_idp; "" = not checked
	Session    string // sid; "" = the request has no session
	ResType    string
	ResID      string
	Action     string
	CertThumb  string // x5t#S256 of the presenter's mTLS certificate (cnf, RFC 8705)
	PolicyRev  string // newest policy revision the receiver knows; "" = not checked
	RevGen     int64  // newest revocation generation the receiver holds
	Revoked    func(jti string) bool
	Handled    []string      // obligation types the receiver can carry out
	MaxAuthAge time.Duration // when the receiver asked for max_age (step-up): auth_time must be this recent
	Now        time.Time
	Skew       time.Duration // clock skew allowance (default 30 s)
}

// Claims are the claims the profile reads (data-model/decision_token_claims.v1).
type Claims struct {
	Iss        string   `json:"iss"`
	Sub        string   `json:"sub"`
	IdP        string   `json:"ztop_idp"`
	Sid        string   `json:"sid"`
	Aud        string   `json:"aud"`
	Res        Entity   `json:"ztop_res"`
	Act        string   `json:"ztop_act"`
	Acr        string   `json:"acr"`
	Amr        []string `json:"amr"`
	AuthTime   int64    `json:"auth_time"`
	DecisionID string   `json:"decision_id"`
	PolicyRev  string   `json:"policy_rev"`
	RevGen     int64    `json:"rev_gen"`
	Obl        []string `json:"obl"`
	// Obligations are the obligations with their params (ztop_obl, KR-24): use these, not an
	// unsigned header, to carry them out.
	Obligations []Obligation `json:"ztop_obl"`
	Iat         int64        `json:"iat"`
	Nbf         int64        `json:"nbf"`
	Exp         int64        `json:"exp"`
	Jti         string       `json:"jti"`
	Cnf         struct {
		X5t string `json:"x5t#S256"`
	} `json:"cnf"`
}

// Obligation is obligation.v1.
type Obligation struct {
	Type   string         `json:"type"`
	Params map[string]any `json:"params,omitempty"`
}

// Entity is {type, id}.
type Entity struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Rejected says why a token cannot be used. The receiver asks the PDP again.
type Rejected struct{ Reason string }

func (e *Rejected) Error() string { return "decision token not usable: " + e.Reason }

func reject(format string, a ...any) error { return &Rejected{Reason: fmt.Sprintf(format, a...)} }

// KeySource gives the verification keys of the tenant PDP.
type KeySource interface {
	// Keys returns a JWK set holding kid; refresh asks for a fresh copy (unknown kid).
	Keys(ctx context.Context, kid string, refresh bool) (jws.JWKS, error)
}

// Verify applies the full profile and returns the claims when the token may be used.
func Verify(ctx context.Context, token string, keys KeySource, want Expect) (*Claims, error) {
	j, err := jws.ParseJWS(token)
	if err != nil {
		return nil, reject("%v", err)
	}
	if typ, _ := j.Header["typ"].(string); typ != Type {
		return nil, reject("typ %q, want %s", typ, Type)
	}
	if j.Kid() == "" {
		return nil, reject("no kid")
	}
	set, err := keys.Keys(ctx, j.Kid(), false)
	if err != nil {
		return nil, err
	}
	if err := j.Verify(set); err != nil {
		// An unknown kid may be a key rotated in since the last fetch (instance restart).
		if set, err = keys.Keys(ctx, j.Kid(), true); err != nil {
			return nil, err
		}
		if err := j.Verify(set); err != nil {
			return nil, reject("signature: %v", err)
		}
	}
	var c Claims
	if err := json.Unmarshal(j.Payload, &c); err != nil {
		return nil, reject("claims: %v", err)
	}
	now := want.Now
	if now.IsZero() {
		now = time.Now()
	}
	skew := want.Skew
	if skew == 0 {
		skew = 30 * time.Second
	}
	n, sk := now.Unix(), int64(skew/time.Second)
	switch {
	case c.Iss != want.Issuer:
		return nil, reject("iss %q, want %q", c.Iss, want.Issuer)
	case c.Aud != want.Audience:
		return nil, reject("aud %q, want %q", c.Aud, want.Audience)
	case c.Sub != want.Subject || (want.SubjectIdP != "" && c.IdP != want.SubjectIdP):
		return nil, reject("subject does not match")
	case c.Sid != want.Session:
		return nil, reject("session does not match")
	case c.Res.Type != want.ResType || c.Res.ID != want.ResID:
		return nil, reject("resource does not match")
	case c.Act != want.Action:
		return nil, reject("action does not match")
	case c.Exp == 0 || n > c.Exp+sk:
		return nil, reject("expired")
	case n+sk < c.Nbf || n+sk < c.Iat:
		return nil, reject("not yet valid")
	case c.Cnf.X5t == "" || c.Cnf.X5t != want.CertThumb:
		return nil, reject("cnf does not match the presenter certificate")
	case want.PolicyRev != "" && olderRev(c.PolicyRev, want.PolicyRev):
		return nil, reject("issued under an older policy revision")
	case c.RevGen < want.RevGen:
		return nil, reject("issued before the newest revocation generation")
	case want.Revoked != nil && want.Revoked(c.Jti):
		return nil, reject("revoked")
	case want.MaxAuthAge > 0 && (c.AuthTime == 0 || n-c.AuthTime > int64(want.MaxAuthAge/time.Second)+sk):
		return nil, reject("authentication older than max_age")
	}
	for _, o := range c.Obl {
		if !slices.Contains(want.Handled, o) {
			return nil, reject("obligation %q cannot be carried out here", o)
		}
	}
	return &c, nil
}

// olderRev reports that revision a (<tenant>:<set>@<n>) is older than b or from another set.
func olderRev(a, b string) bool {
	as, an, ok1 := strings.Cut(a, "@")
	bs, bn, ok2 := strings.Cut(b, "@")
	if !ok1 || !ok2 || as != bs {
		return true
	}
	x, err1 := strconv.ParseInt(an, 10, 64)
	y, err2 := strconv.ParseInt(bn, 10, 64)
	return err1 != nil || err2 != nil || x < y
}

// JWKSSource reads the tenant JWKS (GET <issuer base>/.well-known/jwks.json, D66) and caches
// it; a refresh for an unknown kid is allowed at most once every MinRefresh.
type JWKSSource struct {
	URL        string
	HTTP       *http.Client
	MinRefresh time.Duration // default 10 s

	mu      sync.Mutex
	set     jws.JWKS
	fetched time.Time
}

// Keys implements KeySource.
func (s *JWKSSource) Keys(ctx context.Context, _ string, refresh bool) (jws.JWKS, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	min := s.MinRefresh
	if min == 0 {
		min = 10 * time.Second
	}
	if !s.fetched.IsZero() && (!refresh || time.Since(s.fetched) < min) {
		return s.set, nil
	}
	hc := s.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	//nolint:gosec // the JWKS URL is the operator's configuration
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return jws.JWKS{}, err
	}
	res, err := hc.Do(req) //nolint:gosec // see above
	if err != nil {
		if !s.fetched.IsZero() {
			return s.set, nil
		}
		return jws.JWKS{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return jws.JWKS{}, fmt.Errorf("JWKS status %d", res.StatusCode)
	}
	var set jws.JWKS
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&set); err != nil {
		return jws.JWKS{}, err
	}
	for _, k := range set.Keys {
		if k.K != "" || k.Kty == "oct" {
			return jws.JWKS{}, errors.New("JWKS holds a symmetric key")
		}
	}
	s.set, s.fetched = set, time.Now()
	return set, nil
}
