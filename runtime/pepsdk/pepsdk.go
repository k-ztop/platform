// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Go PEP SDK client with PDP calls, decision cache and failsafe handling.

// Package pepsdk is the PEP SDK for Go (RT-29, 0.9 part): what an application or gateway needs
// to be a K-ZTOP PEP without running the PEP Agent.
//
//   - Client asks the tenant PDP (or a local PEP Agent, same endpoint, KR-6) over AuthZEN 1.0
//     F1 - one request or a batch - with the PEP certificate (mTLS).
//   - Decisions are cached for their ttl; deny and step-up come with ttl 0 and are never kept.
//   - When the PDP cannot answer, the PEP's failsafe applies (Pep.spec.failsafe, basic design
//     4.7) exactly as in the PEP Agent: deny, allow (never for C and S resources) or cache.
//   - Enforcer carries out obligations and refuses a permit with an obligation it cannot carry
//     out; package dtoken verifies decision tokens.
//
// The SDK depends on the standard library only; Java and TypeScript SDKs follow the same
// contract. It moves to k-ztop/sdk when that repository opens.
package pepsdk

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Failsafe modes (Pep.spec.failsafe).
const (
	FailDeny  = "deny"
	FailAllow = "allow"
	FailCache = "cache"
)

// Reason codes of decisions the SDK makes itself (same as the PEP Agent).
const (
	DenyUnavailable = "DENY_PDP_UNAVAILABLE"
	AllowFailsafe   = "ALLOW_FAILSAFE"
	DenyObligation  = "DENY_OBLIGATION_UNSUPPORTED" // KR-27: Enforcer could not carry out an obligation
)

// Entity is an AuthZEN subject or resource.
type Entity struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}

// Action is an AuthZEN action.
type Action struct {
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties,omitempty"`
}

// Request is one AuthZEN evaluation request. Context holds K-ZTOP keys such as session_id,
// pep_id and time.
type Request struct {
	Subject  Entity         `json:"subject"`
	Resource Entity         `json:"resource"`
	Action   Action         `json:"action"`
	Context  map[string]any `json:"context,omitempty"`
}

// Obligation is obligation.v1.
type Obligation struct {
	Type   string         `json:"type"`
	Params map[string]any `json:"params,omitempty"`
}

// DecisionContext is the K-ZTOP part of a decision (decision_context.v1).
type DecisionContext struct {
	DecisionID     string       `json:"decision_id,omitempty"`
	ReasonCodes    []string     `json:"reason_codes,omitempty"`
	Obligations    []Obligation `json:"obligations,omitempty"`
	PolicyRevision string       `json:"policy_revision,omitempty"`
	TTL            int          `json:"ttl"`
	DecisionToken  string       `json:"decision_token,omitempty"`
	// Result is the four-state outcome: permit, permit_conditional, pending, deny, error.
	Result string `json:"result,omitempty"`
	// ContextSnapshotID and ContextRevisions: the PCH(PIP) snapshot the decision read and the
	// context revision of each entity (RFC 0001 3.14; only when the PDP reads the policy context).
	ContextSnapshotID string            `json:"context_snapshot_id,omitempty"`
	ContextRevisions  []ContextRevision `json:"context_revisions,omitempty"`
	// Extra keeps the keys this SDK does not know (forward compatibility).
	Extra map[string]json.RawMessage `json:"-"`
}

// ContextRevision is one entity and the context revision a decision read.
type ContextRevision struct {
	EntityType string `json:"entity_type"`
	EntityID   string `json:"entity_id"`
	Revision   int64  `json:"revision"`
}

// Decision is an AuthZEN decision.
type Decision struct {
	Decision bool            `json:"decision"`
	Context  DecisionContext `json:"context"`
	// Source says where it came from: online (PDP), cache, offline (failsafe).
	Source string `json:"-"`
}

// Has reports whether the decision carries a reason code.
func (d Decision) Has(reason string) bool {
	for _, r := range d.Context.ReasonCodes {
		if r == reason {
			return true
		}
	}
	return false
}

// ClientError is a 4xx answer of the PDP: the request is wrong, failsafe does not apply.
type ClientError struct {
	Status int
	Body   string
}

func (e *ClientError) Error() string {
	return fmt.Sprintf("PDP refused the request (%d): %s", e.Status, e.Body)
}

// Config of a Client.
type Config struct {
	PDP      string       // tenant PDP base URL, or the local PEP Agent
	HTTP     *http.Client // with the PEP certificate (mTLS); nil = http.DefaultClient
	Failsafe string       // deny (default) | allow | cache
	// LocalPDP is the base URL of a PDP inside the application's network segment that decides on
	// signed bundles brought to it (ztop-pdp -no-central-link). While PDP cannot be reached,
	// requests that are not N2SF C or S are decided there (Source "offline", not cached); C and S
	// are denied. "" = failsafe only. An application behind a PEP Agent leaves it empty: the
	// agent does this (its -local-pdp-url and -segment).
	LocalPDP string
	Timeout  time.Duration // per call (default 1 s)
	// NoCache turns the decision cache off (every request goes to the PDP).
	NoCache bool
	// MaxEntries bounds the cache (default 10000).
	MaxEntries int
	// Events, when set, sends an enforcement event (F3) for every decision returned.
	Events *Events
}

// Client is a PEP's connection to its PDP. It is safe for concurrent use.
type Client struct {
	cfg     Config
	mu      sync.Mutex
	cache   map[string]entry
	lastRev string
	// gen counts invalidations per entity: a decision asked before an invalidation of its
	// entities is not cached and a permit is asked again (PCH-T22, late permit)
	gen   map[string]uint64
	epoch uint64
	// newest context revision per entity given to NoteContextRevision: a decision that read an
	// older one is not cached and a permit is asked again
	minRev map[string]int64
}

type entry struct {
	d       Decision
	expires time.Time
	keys    [3]string // subject type/id, device/id, session/id
	// guarded: the request did not say grade O (C, S or no grade). Dropped at once when the PDP
	// does not answer or says it is cut off from the centre (dropGuarded).
	guarded bool
}

// New builds a client.
func New(cfg Config) (*Client, error) {
	switch cfg.Failsafe {
	case FailDeny, FailAllow, FailCache:
	case "":
		cfg.Failsafe = FailDeny
	default:
		return nil, fmt.Errorf("failsafe %q: want deny, allow or cache", cfg.Failsafe)
	}
	if cfg.PDP == "" {
		return nil, errors.New("PDP URL is required")
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = time.Second
	}
	if cfg.HTTP == nil {
		cfg.HTTP = http.DefaultClient
	}
	if cfg.MaxEntries == 0 {
		cfg.MaxEntries = 10000
	}
	if cfg.Events != nil {
		if cfg.Events.URL == "" || cfg.Events.Tenant == "" || cfg.Events.PepID == "" {
			return nil, errors.New("events: URL, tenant and PEP id are required")
		}
		cfg.Events.start(cfg.HTTP)
	}
	return &Client{cfg: cfg, cache: map[string]entry{}}, nil
}

// Evaluate answers one request through the cache, the PDP and the failsafe. The error is
// non-nil only for a request the PDP refused (*ClientError) or that cannot be encoded; an
// unavailable PDP gives the failsafe decision (Source "offline"), never an error.
func (c *Client) Evaluate(ctx context.Context, req Request) (Decision, error) {
	d, err := c.evaluate(ctx, req)
	if err == nil && c.cfg.Events != nil {
		c.cfg.Events.enforced(req, d)
	}
	return d, err
}

func (c *Client) evaluate(ctx context.Context, req Request) (Decision, error) {
	key, err := cacheKey(req)
	if err != nil {
		return Decision{}, err
	}
	if d, ok := c.cached(key); ok {
		return d, nil
	}
	body, _ := json.Marshal(req)
	keys := entityKeys(req)
	for try := 0; ; try++ {
		snap := c.snapshot(keys)
		out, err := c.post(ctx, "/access/v1/evaluation", body)
		var ce *ClientError
		switch {
		case errors.As(err, &ce):
			return Decision{}, err
		case err == nil:
			d, perr := parseDecision(out)
			if perr == nil {
				d.Source = "online"
				if c.snapshot(keys) != snap || c.oldContext(d) {
					// an Invalidate came while the PDP was deciding, or the PDP read a context
					// older than a revision given to NoteContextRevision: do not cache, and ask a
					// permit once more - it may rest on the old context
					if d.Decision && try == 0 {
						continue
					}
					if d.Decision { // late again: not used (the PDP denies the same way, PCH-T22)
						return c.lateDeny(d), nil
					}
					return d, nil
				}
				c.remember(key, req, d)
				return d, nil
			}
		}
		return c.cutOff(ctx, req, body), nil
	}
}

// DenyGradeDisconnected: a PDP cut off from the centre, or the local PDP of a network segment,
// does not decide N2SF C and S resources.
const DenyGradeDisconnected = "DENY_GRADE_DISCONNECTED"

// cutOff is the decision while the PDP cannot be reached. A C or S request gets the failsafe
// decision, which never permits it. Any other is decided by Config.LocalPDP on the bundle it
// holds when there is one; its answer is not cached, so the PDP decides again once it is back.
// A local permit for a resource the local PDP itself should have refused does not happen: the
// grade was checked here first. Without a local PDP, or when it does not answer either: failsafe.
func (c *Client) cutOff(ctx context.Context, req Request, body []byte) Decision {
	c.dropGuarded()
	grade, _ := req.Resource.Properties["n2sf_grade"].(string)
	if c.cfg.LocalPDP == "" || grade == "C" || grade == "S" {
		return c.failsafe(req)
	}
	out, err := c.postTo(ctx, c.cfg.LocalPDP, "/access/v1/evaluation", body)
	if err != nil {
		return c.failsafe(req)
	}
	d, err := parseDecision(out)
	if err != nil {
		return c.failsafe(req)
	}
	d.Source = "offline"
	return d
}

type genSnap struct {
	epoch uint64
	g     [3]uint64
}

func (c *Client) snapshot(keys [3]string) genSnap {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := genSnap{epoch: c.epoch}
	for i, k := range keys {
		if k != "" {
			s.g[i] = c.gen[k]
		}
	}
	return s
}

// Evaluations answers a batch (AuthZEN 1.0 7, execute_all) in one PDP call. Requests found in
// the cache are not sent. When the PDP is unavailable each unanswered request gets the failsafe
// decision.
func (c *Client) Evaluations(ctx context.Context, reqs []Request) ([]Decision, error) {
	out, err := c.evaluations(ctx, reqs)
	if err == nil && c.cfg.Events != nil {
		for i, r := range reqs {
			if i < len(out) {
				c.cfg.Events.enforced(r, out[i])
			}
		}
	}
	return out, err
}

func (c *Client) evaluations(ctx context.Context, reqs []Request) ([]Decision, error) {
	out := make([]Decision, len(reqs))
	keys := make([]string, len(reqs))
	var ask []int
	for i, r := range reqs {
		k, err := cacheKey(r)
		if err != nil {
			return nil, fmt.Errorf("evaluations[%d]: %w", i, err)
		}
		keys[i] = k
		if d, ok := c.cached(k); ok {
			out[i] = d
			continue
		}
		ask = append(ask, i)
	}
	if len(ask) == 0 {
		return out, nil
	}
	items := make([]Request, len(ask))
	for j, i := range ask {
		items[j] = reqs[i]
	}
	body, _ := json.Marshal(map[string]any{"evaluations": items})
	snaps := make([]genSnap, len(ask))
	for j, i := range ask {
		snaps[j] = c.snapshot(entityKeys(reqs[i]))
	}
	raw, err := c.post(ctx, "/access/v1/evaluations", body)
	var ce *ClientError
	if errors.As(err, &ce) {
		if ce.Status != http.StatusNotFound && ce.Status != http.StatusMethodNotAllowed {
			return nil, err
		}
		// A PEP Agent has no batch endpoint: ask one by one.
		for _, i := range ask {
			d, err := c.evaluate(ctx, reqs[i])
			if err != nil {
				return nil, fmt.Errorf("evaluations[%d]: %w", i, err)
			}
			out[i] = d
		}
		return out, nil
	}
	var res struct {
		Evaluations []json.RawMessage `json:"evaluations"`
	}
	ok := err == nil && json.Unmarshal(raw, &res) == nil && len(res.Evaluations) == len(ask)
	for j, i := range ask {
		if ok {
			if d, perr := parseDecision(res.Evaluations[j]); perr == nil {
				d.Source = "online"
				if c.snapshot(entityKeys(reqs[i])) != snaps[j] || c.oldContext(d) {
					// late: a permit is asked again on its own, nothing is cached
					if d.Decision {
						if d2, err := c.evaluate(ctx, reqs[i]); err == nil {
							d = d2
						} else {
							d = c.lateDeny(d)
						}
					}
					out[i] = d
					continue
				}
				c.remember(keys[i], reqs[i], d)
				out[i] = d
				continue
			}
		}
		b, _ := json.Marshal(reqs[i])
		out[i] = c.cutOff(ctx, reqs[i], b)
	}
	return out, nil
}

// post sends one F1 call. A 5xx, a transport error or a timeout is "unavailable".
func (c *Client) post(ctx context.Context, path string, body []byte) ([]byte, error) {
	return c.postTo(ctx, c.cfg.PDP, path, body)
}

func (c *Client) postTo(ctx context.Context, base, path string, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.cfg.HTTP.Do(req) //nolint:gosec // the PDP URL is the operator's configuration
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	switch {
	case res.StatusCode >= 500:
		return nil, errors.New("PDP error " + res.Status)
	case res.StatusCode >= 400:
		return nil, &ClientError{Status: res.StatusCode, Body: strings.TrimSpace(string(out))}
	case res.StatusCode != http.StatusOK:
		return nil, errors.New("PDP answered " + res.Status)
	}
	return out, nil
}

func parseDecision(b []byte) (Decision, error) {
	var d Decision
	if err := json.Unmarshal(b, &d); err != nil {
		return Decision{}, err
	}
	var raw struct {
		Decision *bool                      `json:"decision"`
		Context  map[string]json.RawMessage `json:"context"`
	}
	if err := json.Unmarshal(b, &raw); err != nil || raw.Decision == nil {
		return Decision{}, errors.New("not an AuthZEN decision")
	}
	for _, k := range []string{"decision_id", "reason_codes", "obligations", "policy_revision", "ttl", "decision_token", "result", "context_snapshot_id", "context_revisions"} {
		delete(raw.Context, k)
	}
	if len(raw.Context) > 0 {
		d.Context.Extra = raw.Context
	}
	return d, nil
}

func (c *Client) cached(key string) (Decision, bool) {
	if c.cfg.NoCache {
		return Decision{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.cache[key]
	if !ok || time.Now().After(e.expires) {
		delete(c.cache, key)
		return Decision{}, false
	}
	d := e.d
	d.Source = "cache"
	return d, true
}

// dropGuarded removes the cached permits that are not known to be for grade O resources: the PDP
// is away or cut off from the centre, and N2SF C and S are not permitted then.
func (c *Client) dropGuarded() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.dropGuardedLocked()
}

func (c *Client) dropGuardedLocked() {
	for k, e := range c.cache {
		if e.guarded {
			delete(c.cache, k)
		}
	}
}

func (c *Client) remember(key string, req Request, d Decision) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d.Has(DenyGradeDisconnected) {
		c.dropGuardedLocked() // the PDP answers but is cut off from the centre
	}
	if d.Context.PolicyRevision != "" {
		c.lastRev = d.Context.PolicyRevision
	}
	if c.cfg.NoCache || d.Context.TTL <= 0 {
		return
	}
	if len(c.cache) >= c.cfg.MaxEntries {
		now := time.Now()
		for k, e := range c.cache {
			if now.After(e.expires) {
				delete(c.cache, k)
			}
		}
		if len(c.cache) >= c.cfg.MaxEntries {
			return // full of live entries: ask the PDP rather than grow
		}
	}
	ttl := time.Duration(d.Context.TTL) * time.Second
	if ttl > MaxCacheTTL {
		ttl = MaxCacheTTL
	}
	grade, _ := req.Resource.Properties["n2sf_grade"].(string)
	c.cache[key] = entry{d: d, expires: time.Now().Add(ttl), keys: entityKeys(req), guarded: grade != "O"}
}

// MaxCacheTTL bounds how long a permit is kept, whatever ttl the PDP gives (policy model v0.2:
// at most 300 s).
const MaxCacheTTL = 300 * time.Second

// lateDeny is the deny for a permit decided twice on a context that changed meanwhile.
func (c *Client) lateDeny(d Decision) Decision {
	return Decision{Decision: false, Source: d.Source, Context: DecisionContext{DecisionID: d.Context.DecisionID,
		ReasonCodes: []string{DenyContextChanged}, PolicyRevision: d.Context.PolicyRevision, Result: "deny"}}
}

// NoteContextRevision records the newest context revision of an entity, as an F5 reevaluate
// command names it (params.context_revision, RFC 0001 3.12). Call it before Invalidate: a
// decision whose ContextRevisions show an older revision of the entity is then not cached, and
// such a permit is asked once more. An older revision never lowers a newer one.
func (c *Client) NoteContextRevision(entityType, id string, rev int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.minRev == nil || len(c.minRev) > 100000 {
		c.minRev = map[string]int64{}
	}
	if k := entityType + "/" + id; rev > c.minRev[k] {
		c.minRev[k] = rev
	}
}

func (c *Client) oldContext(d Decision) bool {
	if len(d.Context.ContextRevisions) == 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, r := range d.Context.ContextRevisions {
		if r.Revision < c.minRev[r.EntityType+"/"+r.EntityID] {
			return true
		}
	}
	return false
}

// Invalidate drops cached decisions of an entity: entityType is "session", a subject type
// ("user", "service") or "device". Call it on an F5 reevaluate, revoke_session, block_subject
// or restrict, or on a CAEP signal. It returns how many were dropped.
func (c *Client) Invalidate(entityType, id string) int {
	k := entityType + "/" + id
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen == nil || len(c.gen) > 100000 {
		c.gen = map[string]uint64{}
		c.epoch++
	}
	c.gen[k]++
	n := 0
	for ck, e := range c.cache {
		if e.keys[0] == k || e.keys[1] == k || e.keys[2] == k {
			delete(c.cache, ck)
			n++
		}
	}
	return n
}

// Flush drops every cached decision (a new policy revision).
func (c *Client) Flush() {
	c.mu.Lock()
	c.cache = map[string]entry{}
	c.epoch++ // decisions being asked now are not cached either
	c.mu.Unlock()
}

// SetFailsafe changes the failsafe mode (F5 ConfigUpdate).
func (c *Client) SetFailsafe(mode string) error {
	switch mode {
	case FailDeny, FailAllow, FailCache:
	default:
		return fmt.Errorf("failsafe %q", mode)
	}
	c.mu.Lock()
	c.cfg.Failsafe = mode
	c.mu.Unlock()
	return nil
}

// failsafe builds the SDK's own decision while the PDP is unavailable. In cache mode the cache
// was already consulted, so reaching here means no valid entry.
// DenyContextChanged: the PDP permitted twice on a context that changed while it decided.
const DenyContextChanged = "POLICY_CONTEXT_INCOMPLETE"

func (c *Client) failsafe(req Request) Decision {
	c.mu.Lock()
	mode, rev := c.cfg.Failsafe, c.lastRev
	c.mu.Unlock()
	grade, _ := req.Resource.Properties["n2sf_grade"].(string)
	allow := mode == FailAllow && grade != "C" && grade != "S"
	reason := DenyUnavailable
	if allow {
		reason = AllowFailsafe
	}
	result := "deny"
	if allow {
		result = "permit"
	}
	return Decision{Decision: allow, Source: "offline", Context: DecisionContext{
		DecisionID: newUUIDv7(), ReasonCodes: []string{reason}, PolicyRevision: rev, Result: result}}
}

// entityKeys returns subject type/id, device/<id> and session/<id> of a request.
func entityKeys(r Request) [3]string {
	var k [3]string
	if r.Subject.Type != "" {
		k[0] = r.Subject.Type + "/" + r.Subject.ID
		if r.Subject.Type == "device" {
			k[1] = k[0]
		}
	}
	if d, _ := r.Subject.Properties["device_id"].(string); d != "" {
		k[1] = "device/" + d
	}
	if s, _ := r.Context["session_id"].(string); s != "" {
		k[2] = "session/" + s
	}
	return k
}

// cacheKey identifies a request: the whole request without context.time (as the PEP Agent).
func cacheKey(r Request) (string, error) {
	if len(r.Context) > 0 {
		cx := make(map[string]any, len(r.Context))
		for k, v := range r.Context {
			if k != "time" {
				cx[k] = v
			}
		}
		r.Context = cx
	}
	b, err := json.Marshal(r) // map keys are sorted
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

// newUUIDv7 makes a decision_id for the SDK's own decisions (RFC 9562).
func newUUIDv7() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixMilli())) //nolint:gosec // wall clock after 1970
	copy(b[:6], ts[2:])
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
