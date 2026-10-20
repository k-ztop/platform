// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Package doc and demo policy of the fake platform, a test-only stand-in for the K-ZTOP platform.

// Package fake is a stand-in K-ZTOP platform for testing the DS-9 caller and feed samples without
// a real install: it answers the PEP Agent windows (AuthZEN REST, OPA Data API, NGINX auth_request,
// gRPC AccessService) and the PIP intake (ingest, REST events, NDJSON bulk, syslog, Kafka) with the
// same request and answer shapes, and decides with the demo policy below.
//
// It is a test tool only: it does not verify tokens (it reads sub and acr from the ID token without
// checking the signature) and keeps everything in memory. Never put it in front of real resources.
//
// Demo policy (the same story as the demo portal):
//
//	O (public)      allow
//	S (sensitive)   allow with mask, unless step-up was forced for the user (then loa3 needed)
//	C (classified)  loa3 needed (step_up), then allow with watermark and a 30 minute session
//	blocked user    deny DENY_BLOCKED          (incident risky_ip, like playbook PB-1)
//	bad device      deny DENY_DEVICE on S and C (incident av_off, like RR-4)
//	login failures  5 within 60 s forces step-up for S (incident login_failure, like PB-2)
//
// A resource registry (SetResources, -resources-file) plays the resources registered on the
// management server: it gives the grade of a resource by id or properties.name, and the obligations
// of an allow on it (for example record and clipboard_block for a server behind the PAM sample).
//
// After every SIEM incident the fake also sends F5 "reevaluate" for the user to the registered PEP
// Agents (f5.go), so a real agent in front of it drops its cached allow at once.
package fake

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

// PolicyRevision is the revision the fake reports.
const PolicyRevision = "default:ps-sample@1"

// Request is an AuthZEN evaluation request.
type Request struct {
	Subject  Entity         `json:"subject"`
	Resource Entity         `json:"resource"`
	Action   Action         `json:"action"`
	Context  map[string]any `json:"context,omitempty"`
}

// Entity is an AuthZEN subject or resource.
type Entity struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

// Action is an AuthZEN action.
type Action struct {
	Name string `json:"name"`
}

// Obligation is obligation.v1.
type Obligation struct {
	Type   string         `json:"type"`
	Params map[string]any `json:"params,omitempty"`
}

// Context is the K-ZTOP decision context.
type Context struct {
	DecisionID     string       `json:"decision_id"`
	ReasonCodes    []string     `json:"reason_codes"`
	Obligations    []Obligation `json:"obligations,omitempty"`
	PolicyRevision string       `json:"policy_revision"`
	TTL            int          `json:"ttl"`
	Result         string       `json:"result"`
}

// Decision is an AuthZEN decision.
type Decision struct {
	Decision bool    `json:"decision"`
	Context  Context `json:"context"`
}

// StepUp returns the step_up obligation params, if any.
func (d Decision) StepUp() (acr string, maxAge int, ok bool) {
	for _, o := range d.Context.Obligations {
		if o.Type == "step_up" {
			a, _ := o.Params["acr_values"].(string)
			m, _ := o.Params["max_age"].(int)
			return a, m, true
		}
	}
	return "", 0, false
}

type user struct {
	blocked, badDevice, stepUp bool
	failures                   []time.Time
}

// Platform holds the fake state.
type Platform struct {
	mu     sync.Mutex
	users  map[string]*user
	events []Event // everything the PIP intake accepted, for tests
	seen   map[string]bool
	now    func() time.Time
	res    map[string]Resource
	// F5 is the fake F5 Connect provider (f5.go).
	F5 *F5
}

// Resource is one registered resource: id or name to match, its N2SF grade and, if set, the
// obligations an allow carries instead of the grade defaults.
type Resource struct {
	ID          string       `json:"id,omitempty"`
	Name        string       `json:"name,omitempty"`
	Grade       string       `json:"n2sf_grade"`
	Obligations []Obligation `json:"obligations,omitempty"`
}

// SetResources replaces the resource registry.
func (p *Platform) SetResources(rs []Resource) {
	m := map[string]Resource{}
	for _, r := range rs {
		if r.ID != "" {
			m["id:"+r.ID] = r
		}
		if r.Name != "" {
			m["name:"+r.Name] = r
		}
	}
	p.mu.Lock()
	p.res = m
	p.mu.Unlock()
}

func (p *Platform) resource(e Entity) (Resource, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r, ok := p.res["id:"+e.ID]; ok {
		return r, true
	}
	n, _ := e.Properties["name"].(string)
	r, ok := p.res["name:"+n]
	return r, ok && n != ""
}

// New makes an empty platform.
func New() *Platform {
	return &Platform{users: map[string]*user{}, seen: map[string]bool{}, now: time.Now, F5: newF5()}
}

func (p *Platform) user(id string) *user {
	u := p.users[id]
	if u == nil {
		u = &user{}
		p.users[id] = u
	}
	return u
}

// Reset forgets all incidents.
func (p *Platform) Reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.users = map[string]*user{}
	p.events = nil
	p.seen = map[string]bool{}
	p.F5.reset()
}

// Who reads the subject: the ID token (signature NOT checked - fake) or subject.id + properties.acr.
func Who(s Entity) (sub, acr string) {
	sub = s.ID
	acr, _ = s.Properties["acr"].(string)
	if tok, _ := s.Properties["id_token"].(string); tok != "" {
		if c, err := Claims(tok); err == nil {
			if v, _ := c["sub"].(string); v != "" {
				sub = v
			}
			if v, _ := c["acr"].(string); v != "" {
				acr = v
			}
		}
	}
	return sub, acr
}

// Claims decodes a JWT payload without checking anything.
func Claims(tok string) (map[string]any, error) {
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("not a JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return nil, err
	}
	var c map[string]any
	return c, json.Unmarshal(b, &c)
}

// Token makes an unsigned test token (alg none) for sub at acr. Only the fake accepts it.
func Token(sub, acr string) string {
	h := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	b, _ := json.Marshal(map[string]any{"sub": sub, "acr": acr, "iss": "https://fake.ztop.example/realms/sample", "iat": time.Now().Unix()})
	return h + "." + base64.RawURLEncoding.EncodeToString(b) + "."
}

// Grade of a resource: properties.n2sf_grade, else the last path part of the id (/pages/S → S).
func Grade(r Entity) string {
	if g, _ := r.Properties["n2sf_grade"].(string); g != "" {
		return g
	}
	id := strings.TrimRight(r.ID, "/")
	if i := strings.LastIndex(id, "/"); i >= 0 && len(id)-i == 2 {
		return strings.ToUpper(id[i+1:])
	}
	return "O"
}

func loa(acr string) int {
	if len(acr) == 4 && strings.HasPrefix(acr, "loa") {
		return int(acr[3] - '0')
	}
	return 0
}

// Decide applies the demo policy.
func (p *Platform) Decide(req Request) Decision {
	sub, acr := Who(req.Subject)
	g := Grade(req.Resource)
	reg, registered := p.resource(req.Resource)
	if registered {
		g = strings.ToUpper(reg.Grade)
	}
	obl := func(def []Obligation) []Obligation {
		if registered && reg.Obligations != nil {
			return reg.Obligations
		}
		return def
	}
	p.mu.Lock()
	u := *p.user(sub)
	p.mu.Unlock()
	deny := func(codes ...string) Decision { return decision(false, "deny", codes, nil, 0) }
	stepUp := func() Decision {
		return decision(false, "pending", []string{"STEP_UP_REQUIRED"}, []Obligation{{Type: "step_up", Params: map[string]any{"acr_values": "loa3", "max_age": 300}}}, 0)
	}
	switch {
	case sub == "":
		return deny("DENY_NO_SUBJECT")
	case u.blocked:
		return deny("DENY_BLOCKED")
	case g == "O":
		return decision(true, "permit", []string{"ALLOW_POLICY"}, obl(nil), 5)
	case u.badDevice:
		return deny("DENY_DEVICE")
	case g == "S" && u.stepUp && loa(acr) < 3, g == "C" && loa(acr) < 3:
		return stepUp()
	case g == "S":
		return decision(true, "permit_conditional", []string{"ALLOW_POLICY"}, obl([]Obligation{{Type: "mask", Params: map[string]any{"fields": []string{"resident_no", "phone"}}}}), 5)
	case g == "C":
		return decision(true, "permit_conditional", []string{"ALLOW_POLICY"}, obl([]Obligation{{Type: "watermark"}, {Type: "session_ttl", Params: map[string]any{"seconds": 1800}}}), 5)
	}
	return deny("DENY_NO_POLICY")
}

func decision(ok bool, result string, codes []string, obl []Obligation, ttl int) Decision {
	return Decision{Decision: ok, Context: Context{DecisionID: uuidv7(), ReasonCodes: codes, Obligations: obl, PolicyRevision: PolicyRevision, TTL: ttl, Result: result}}
}

func uuidv7() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	binary.BigEndian.PutUint64(b[:8], uint64(time.Now().UnixMilli())<<16|binary.BigEndian.Uint64(b[:8])&0xffff)
	b[6] = 0x70 | b[6]&0x0f
	b[8] = 0x80 | b[8]&0x3f
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
