// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance test runner core: case definitions, targets, environment and result statuses.

// Package kit is the K-ZTOP conformance test runner (architecture v0.3 6 `testkit/`).
//
// A Case is one test with a stable ID T-<area>-<nn> (decision D76). Cases talk to the
// components only through their public APIs (F1~F5, M1~M9, the KISA adapter), so the same
// case runs against a live installation (cmd/ztop-testkit) and inside a component's own
// `go test` (Run with an Env built from httptest servers).
//
// Results are PASS, FAIL, SKIP (not configured for this run) and NOTIMPL (the target or the
// endpoint does not exist yet). NOTIMPL is separate from FAIL so the report of a runtime that is
// still a stub reads as the implementation order, not as a wall of errors.
package kit

import (
	"fmt"
	"net/http"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Status of one case.
type Status string

// Case results.
const (
	Pass    Status = "PASS"
	Fail    Status = "FAIL"
	Skip    Status = "SKIP"
	NotImpl Status = "NOTIMPL"
)

// Target names. A case talks to one main target; Env.Targets maps them to base URLs.
const (
	TargetPDP      = "pdp"      // F1 AuthZEN, JWKS (tenant host)
	TargetPIP      = "pip"      // F2 attributes, F4 SSF receiver (ztop-pip module, D63)
	TargetEvents   = "events"   // F3 publish
	TargetMgmt     = "mgmt"     // M1~M9 and F5 REST binding (management server, <tenant>-admin. host)
	TargetAdapter  = "adapter"  // KISA compatibility adapter (D59)
	TargetPEPAgent = "pepagent" // PEP Agent local decision endpoint (started by a hook)
	TargetSpec     = "spec"     // the spec checkout only, no server
	TargetTool     = "tool"     // Go policy tool (validate, simulate, build; MS-6), run by a hook
	TargetCrypto   = "crypto"   // ztop-crypto internal API (KR-12)
	TargetLDAP     = "ldap"     // ztop-ldap, URL ldap:// or ldaps://
	TargetTLS      = "tls"      // every configured HTTPS target (TLS key exchange), no URL of its own
)

// Case is one conformance test.
type Case struct {
	ID     string   // T-<area>-<nn>, D76
	Title  string   // Korean title shown in reports
	Target string   // main target, one of Target*
	Refs   []string // B-project test IDs (UT-xx, IT-xx), function rows (ZT-xxx), decisions (Dnn), spec sections
	// Fixture is true when the case expects the conformance fixture (fixtures/) to be loaded
	// in the target, e.g. a permit for a known subject. Without it the case is skipped.
	Fixture bool
	Run     func(t *T)
}

// Result of one case.
type Result struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Target   string   `json:"target"`
	Refs     []string `json:"refs,omitempty"`
	Status   Status   `json:"status"`
	Messages []string `json:"messages,omitempty"`
	Millis   int64    `json:"ms"`
}

// Hooks let a component's own tests start helpers the black-box runner cannot start.
type Hooks struct {
	// StartPEPAgent starts a PEP Agent and returns its local decision URL. Used by the
	// disconnect scenarios (T-DIS) and the F5 Connect client cases (T-F5).
	StartPEPAgent func(o AgentOptions) (agentURL string, stop func(), err error)
	// RegisterTransmitter registers an SSF transmitter (issuer + JWKS JSON) with the receiver
	// under test, as the Source resource (slot signal.ssf) would. Used by T-SSF.
	RegisterTransmitter func(issuer string, jwks []byte, audience string) error
	// PolicyTool runs the Go policy tool (MS-6) with args and stdin and returns stdout.
	// cmd/ztop-testkit sets it from -policytool <binary>. Used by T-CON.
	PolicyTool func(args []string, stdin []byte) ([]byte, error)
	// LDAPPassword returns a password the LDAP target's bind verifier accepts for a fixture user.
	LDAPPassword func(user string) string
}

// AgentOptions configure a PEP Agent under test.
type AgentOptions struct {
	PDP         string // tenant PDP base URL
	Failsafe    string // deny | allow | cache (Pep.spec.failsafe); F5 config may change it
	F5          string // F5 provider base URL ("" = no F5 Connect)
	EnrollToken string // one-time enrollment token for the first registration
}

// Env is what the cases run against.
type Env struct {
	Targets map[string]string // target name -> base URL (no trailing slash)
	HTTP    *http.Client
	Spec    *Spec // nil when no spec checkout was found; schema checks then only log
	Tenant  string
	// Fixture reports that the conformance fixture is loaded in the targets.
	Fixture bool
	// Headers added to every request of a target, e.g. an Authorization header for mgmt.
	// Values are never printed.
	Headers map[string]http.Header
	// CertThumb is the x5t#S256 of the client certificate HTTP presents (RFC 8705). Decision
	// tokens must be bound to it (cnf). Empty when the run has no client certificate.
	CertThumb string
	// PEPClients are HTTP clients with the client certificate of a given PEP ID, used for
	// requests whose context.pep_id names that PEP (mTLS runs). Without an entry the request
	// goes out with HTTP; a PDP that checks certificates then answers 403.
	PEPClients map[string]*http.Client
	// PepID is the PEP ID of the main client certificate (URI SAN urn:ztop:pep:<id>) on a live
	// installation: requests for the fixture's PEP (DefaultPEP) carry it as context.pep_id, since
	// a PDP that checks certificates refuses a pep_id that is not the caller's (KR-34).
	PepID string
	// ProviderManifests are provider.yaml files checked by T-PRV (Provider slot conformance).
	ProviderManifests []string
	Hooks             Hooks
}

// URL returns the base URL of a target, or "" when it is not configured.
func (e *Env) URL(target string) string {
	return strings.TrimRight(e.Targets[target], "/")
}

// T is passed to Case.Run.
type T struct {
	env    *Env
	c      *Case
	status Status
	msgs   []string
	mu     sync.Mutex
}

// Env returns the environment.
func (t *T) Env() *Env { return t.env }

// Logf records a message without changing the status.
func (t *T) Logf(format string, a ...any) { t.add(fmt.Sprintf(format, a...)) }

// Errorf marks the case failed and continues.
func (t *T) Errorf(format string, a ...any) {
	t.mu.Lock()
	t.status = Fail
	t.mu.Unlock()
	t.add("FAIL: " + fmt.Sprintf(format, a...))
}

// Fatalf marks the case failed and stops it.
func (t *T) Fatalf(format string, a ...any) {
	t.Errorf(format, a...)
	runtime.Goexit()
}

// Skipf stops the case as SKIP (not configured, not applicable).
func (t *T) Skipf(format string, a ...any) { t.stop(Skip, format, a...) }

// NotImplf stops the case as NOTIMPL (target or endpoint does not exist yet).
func (t *T) NotImplf(format string, a ...any) { t.stop(NotImpl, format, a...) }

func (t *T) stop(s Status, format string, a ...any) {
	t.mu.Lock()
	if t.status != Fail {
		t.status = s
	}
	t.mu.Unlock()
	t.add(string(s) + ": " + fmt.Sprintf(format, a...))
	runtime.Goexit()
}

// Check is Errorf when cond is false.
func (t *T) Check(cond bool, format string, a ...any) bool {
	if !cond {
		t.Errorf(format, a...)
	}
	return cond
}

func (t *T) add(m string) {
	t.mu.Lock()
	t.msgs = append(t.msgs, m)
	t.mu.Unlock()
}

// Filter selects cases by ID prefix, target or reference.
type Filter struct {
	IDs     []string // ID prefixes, e.g. "T-AZN" or "T-AZN-03"
	Targets []string
	Refs    []string // e.g. "UT-02"
}

func (f Filter) match(c Case) bool {
	if len(f.IDs) > 0 && !anyPrefix(c.ID, f.IDs) {
		return false
	}
	if len(f.Targets) > 0 && !contains(f.Targets, c.Target) {
		return false
	}
	if len(f.Refs) > 0 {
		ok := false
		for _, r := range c.Refs {
			if contains(f.Refs, r) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// Run runs the cases in ID order and returns one result per case.
func Run(env *Env, cases []Case, f Filter) []Result {
	if env.HTTP == nil {
		env.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	sorted := append([]Case(nil), cases...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	var out []Result
	for i := range sorted {
		c := sorted[i]
		if !f.match(c) {
			continue
		}
		out = append(out, runOne(env, &c))
	}
	return out
}

func runOne(env *Env, c *Case) Result {
	t := &T{env: env, c: c, status: Pass}
	start := time.Now()
	switch {
	case c.Fixture && !env.Fixture:
		t.status = Skip
		t.msgs = []string{"SKIP: needs the conformance fixture loaded in the target (-fixture)"}
	case c.Target == TargetPEPAgent && env.Hooks.StartPEPAgent == nil:
		t.status = Skip
		t.msgs = []string{"SKIP: no PEP Agent (-pepagent <binary> or the StartPEPAgent hook)"}
	case c.Target == TargetTool && env.Hooks.PolicyTool == nil:
		t.status = Skip
		t.msgs = []string{"SKIP: no policy tool (-policytool <binary> or the PolicyTool hook)"}
	case c.Target != TargetSpec && c.Target != TargetPEPAgent && c.Target != TargetTool && c.Target != TargetTLS && env.URL(c.Target) == "":
		t.status = Skip
		t.msgs = []string{"SKIP: target " + c.Target + " is not configured"}
	default:
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer func() {
				if r := recover(); r != nil {
					t.status = Fail
					t.add(fmt.Sprintf("FAIL: panic: %v", r))
				}
			}()
			c.Run(t)
		}()
		<-done
	}
	return Result{ID: c.ID, Title: c.Title, Target: c.Target, Refs: c.Refs, Status: t.status,
		Messages: t.msgs, Millis: time.Since(start).Milliseconds()}
}

// Validate checks the case list: unique IDs in the T-<AREA>-<nn> form, a title, a target.
func Validate(cases []Case) []string {
	var problems []string
	seen := map[string]bool{}
	for _, c := range cases {
		if !validID(c.ID) {
			problems = append(problems, c.ID+": ID must look like T-<AREA>-<nn> (D76)")
		}
		if seen[c.ID] {
			problems = append(problems, c.ID+": duplicate ID")
		}
		seen[c.ID] = true
		if c.Title == "" || c.Target == "" || c.Run == nil {
			problems = append(problems, c.ID+": title, target and Run are required")
		}
	}
	return problems
}

func validID(id string) bool {
	parts := strings.Split(id, "-")
	if len(parts) != 3 || parts[0] != "T" || len(parts[2]) != 2 {
		return false
	}
	for _, r := range parts[1] {
		if r < 'A' || r > 'Z' {
			return false
		}
	}
	for _, r := range parts[2] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return len(parts[1]) >= 2
}

func anyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
