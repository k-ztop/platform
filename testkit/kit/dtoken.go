// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Decision token verification helper for the testkit that checks claims against the expected request.

package kit

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DecisionTokenExpect is what the receiver knows about the current request (verification
// profile, basic design 3.1 / TTA-2 5.3.5). Every field must match; a valid signature alone
// is never enough.
type DecisionTokenExpect struct {
	Issuer      string // tenant PDP, https://<tenant>.<server>/pdp
	Audience    string // the protected resource
	Subject     string
	SubjectIdP  string // ztop_idp
	Session     string // sid; empty = the request has no session
	ResType     string
	ResID       string
	Action      string
	CertThumb   string   // x5t#S256 of the presenter's mTLS certificate
	PolicyRev   string   // newest known revision of the policy set; "" = not checked
	RevGen      int64    // newest known revocation generation
	Handled     []string // obligation types the receiver can carry out
	Now         time.Time
	Skew        time.Duration
	RevokedJTIs map[string]bool
}

// DecisionTokenClaims are the claims the profile reads.
type DecisionTokenClaims struct {
	Iss        string   `json:"iss"`
	Sub        string   `json:"sub"`
	IdP        string   `json:"ztop_idp"`
	Sid        string   `json:"sid"`
	Aud        string   `json:"aud"`
	Res        EntityID `json:"ztop_res"`
	Act        string   `json:"ztop_act"`
	Acr        string   `json:"acr"`
	Amr        []string `json:"amr"`
	DecisionID string   `json:"decision_id"`
	PolicyRev  string   `json:"policy_rev"`
	RevGen     int64    `json:"rev_gen"`
	Obl        []string `json:"obl"`
	Iat        int64    `json:"iat"`
	Nbf        int64    `json:"nbf"`
	Exp        int64    `json:"exp"`
	Jti        string   `json:"jti"`
	Cnf        struct {
		X5t string `json:"x5t#S256"`
	} `json:"cnf"`
}

// EntityID is {type, id}.
type EntityID struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// VerifyDecisionToken is the reference implementation of the verification profile. It returns
// the claims when every check passes.
func VerifyDecisionToken(token string, keys JWKS, want DecisionTokenExpect) (*DecisionTokenClaims, error) {
	j, err := ParseJWS(token)
	if err != nil {
		return nil, err
	}
	if typ, _ := j.Header["typ"].(string); typ != "" && typ != "ztop-dt+jwt" && typ != "JWT" {
		return nil, fmt.Errorf("typ %q", typ)
	}
	if j.Kid() == "" {
		return nil, errors.New("no kid")
	}
	if err := j.Verify(keys); err != nil {
		return nil, err
	}
	var c DecisionTokenClaims
	if err := json.Unmarshal(j.Payload, &c); err != nil {
		return nil, fmt.Errorf("claims: %w", err)
	}
	now := want.Now
	if now.IsZero() {
		now = time.Now()
	}
	skew := int64(want.Skew / time.Second)
	n := now.Unix()
	switch {
	case c.Iss != want.Issuer:
		return nil, fmt.Errorf("iss %q, want %q", c.Iss, want.Issuer)
	case c.Aud != want.Audience:
		return nil, fmt.Errorf("aud %q, want %q", c.Aud, want.Audience)
	case c.Sub != want.Subject || (want.SubjectIdP != "" && c.IdP != want.SubjectIdP):
		return nil, errors.New("subject does not match")
	case c.Sid != want.Session:
		return nil, errors.New("session does not match")
	case c.Res.Type != want.ResType || c.Res.ID != want.ResID:
		return nil, errors.New("resource does not match")
	case c.Act != want.Action:
		return nil, errors.New("action does not match")
	case c.Exp == 0 || n > c.Exp+skew:
		return nil, errors.New("expired")
	case n+skew < c.Nbf || n+skew < c.Iat:
		return nil, errors.New("not yet valid")
	case c.Cnf.X5t == "" || c.Cnf.X5t != want.CertThumb:
		return nil, errors.New("cnf does not match the presenter certificate")
	case want.PolicyRev != "" && older(c.PolicyRev, want.PolicyRev):
		return nil, errors.New("older policy revision")
	case c.RevGen < want.RevGen:
		return nil, errors.New("older revocation generation")
	case want.RevokedJTIs[c.Jti]:
		return nil, errors.New("revoked jti")
	}
	for _, o := range c.Obl {
		if !contains(want.Handled, o) {
			return nil, fmt.Errorf("obligation %q cannot be carried out", o)
		}
	}
	return &c, nil
}

// older reports that revision a (<tenant>:<set>@<n>) is older than b or from another set.
func older(a, b string) bool {
	as, an, ok1 := strings.Cut(a, "@")
	bs, bn, ok2 := strings.Cut(b, "@")
	if !ok1 || !ok2 || as != bs {
		return true
	}
	x, err1 := strconv.ParseInt(an, 10, 64)
	y, err2 := strconv.ParseInt(bn, 10, 64)
	return err1 != nil || err2 != nil || x < y
}
