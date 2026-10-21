// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Policy engine interface for allow policies, with built-in OPA and external AuthZEN or provider engines.

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	modelv1 "github.com/k-ztop/spec/gen/go/model/v1"
	"github.com/open-policy-agent/opa/v1/rego"
)

// Policy engine SPI (RT-21, spec slot engine.policy, ztop.spi.engine.v1.PolicyEngineService):
// the allow policies (work permissions, formula step 3) are evaluated by an engine. OPA (rego)
// is built in; a policy with engine "external" is evaluated by an engine the PDP plugs in -
// an external AuthZEN PDP or an engine provider over the SPI - named by its inline
// configuration. Cedar and XACML have no engine in 0.9 and are refused when the policy is
// checked (publish) and when a bundle is loaded.

// EngineDecision is one policy's answer to a request.
type EngineDecision struct {
	Applicable  bool             // false: the policy says nothing about the request
	Allow       bool             // applicable: permit or deny
	ReasonCodes []string         // reason codes of the decision
	Obligations []map[string]any // obligations of a permit
	TTL         int              // seconds a permit may be cached (0: the default)
}

// Engine evaluates one policy. An error is Indeterminate: the decision is EVAL_POLICY_ERROR.
type Engine interface {
	Evaluate(ctx context.Context, input map[string]any) (EngineDecision, error)
}

// ExternalConfig is Policy.spec.source.inline of an engine "external" policy (KR-32, draft).
type ExternalConfig struct {
	Type       string `json:"type"`                  // authzen | provider
	URL        string `json:"url,omitempty"`         // authzen: the PDP base URL (POST <url>/access/v1/evaluation)
	Provider   string `json:"provider,omitempty"`    // provider: Provider name (slot engine.policy)
	Endpoint   string `json:"endpoint,omitempty"`    // provider: host:port
	ServerName string `json:"server_name,omitempty"` // provider: name in its certificate
	TimeoutMS  int    `json:"timeout_ms,omitempty"`  // default 1000
}

// EngineFactory builds the engine of an external policy (the PDP supplies them: AuthZEN
// adapter, SPI provider client).
type EngineFactory func(name string, cfg ExternalConfig) (Engine, error)

// LoadOptions are the engines a bundle may use besides the built-in OPA, and how strictly the
// policies' required_context is checked.
type LoadOptions struct {
	External map[string]EngineFactory // by ExternalConfig.Type
	// StrictContext refuses computed attribute keys no metadata declaration covers (the bundle
	// build, before publishing); without it they are Warnings (the PDP loading a published bundle).
	StrictContext bool
	// Catalog, when set, holds every attribute a policy reads to the attribute catalog by name
	// (CatalogEntry.spec): registered, readable from that entity, used as its value type.
	Catalog map[string]CatalogEntry
}

// ParseExternal reads and checks the inline configuration of an external policy.
func ParseExternal(spec modelv1.PolicySpec) (ExternalConfig, error) {
	var c ExternalConfig
	if spec.Source.Inline == nil {
		return c, errors.New("an external policy needs its configuration inline")
	}
	d := json.NewDecoder(strings.NewReader(*spec.Source.Inline))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, fmt.Errorf("external policy configuration: %w", err)
	}
	switch c.Type {
	case "authzen":
		if !strings.HasPrefix(c.URL, "https://") && !strings.HasPrefix(c.URL, "http://127.0.0.1") {
			return c, errors.New("authzen needs an https url")
		}
	case "provider":
		if c.Provider == "" || c.Endpoint == "" {
			return c, errors.New("provider needs provider and endpoint")
		}
	default:
		return c, fmt.Errorf("external type %q: authzen or provider", c.Type)
	}
	return c, nil
}

// regoEngine is the built-in OPA (KR-1 decision contract).
type regoEngine struct{ c compiledRego }

type compiledRego struct{ q rego.PreparedEvalQuery }

// Evaluate implements Engine.
func (e regoEngine) Evaluate(ctx context.Context, input map[string]any) (EngineDecision, error) {
	rs, err := e.c.q.Eval(ctx, rego.EvalInput(input))
	if err != nil {
		return EngineDecision{}, err
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return EngineDecision{}, nil
	}
	r, err := parseDecision(rs[0].Expressions[0].Value)
	if err != nil {
		return EngineDecision{}, err
	}
	return EngineDecision{Applicable: true, Allow: r.allow, ReasonCodes: r.reasons, Obligations: r.obligations, TTL: r.ttl}, nil
}

// AuthZENEngine asks an external AuthZEN 1.0 PDP (the request goes as it is, without the
// K-ZTOP attributes and model fields): decision true is a permit, false a deny with its
// reason codes; it always applies.
type AuthZENEngine struct {
	URL     string
	HTTP    *http.Client
	Timeout time.Duration
}

// Evaluate implements Engine.
func (e *AuthZENEngine) Evaluate(ctx context.Context, input map[string]any) (EngineDecision, error) {
	req := map[string]any{}
	for _, k := range []string{"subject", "resource", "action", "context"} {
		if v, ok := input[k]; ok {
			req[k] = v
		}
	}
	b, _ := json.Marshal(req)
	t := e.Timeout
	if t == 0 {
		t = time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(e.URL, "/")+"/access/v1/evaluation", bytes.NewReader(b))
	if err != nil {
		return EngineDecision{}, err
	}
	hr.Header.Set("Content-Type", "application/json")
	hc := e.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	res, err := hc.Do(hr) //nolint:gosec // the external PDP is the policy author's configuration, checked at publish
	if err != nil {
		return EngineDecision{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return EngineDecision{}, fmt.Errorf("external PDP status %d", res.StatusCode)
	}
	var d struct {
		Decision *bool `json:"decision"`
		Context  struct {
			ReasonCodes []string         `json:"reason_codes"`
			Obligations []map[string]any `json:"obligations"`
			TTL         int              `json:"ttl"`
		} `json:"context"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&d); err != nil || d.Decision == nil {
		return EngineDecision{}, errors.New("external PDP answer is not an AuthZEN decision")
	}
	return EngineDecision{Applicable: true, Allow: *d.Decision, ReasonCodes: d.Context.ReasonCodes,
		Obligations: d.Context.Obligations, TTL: d.Context.TTL}, nil
}

// AuthZENFactory builds AuthZENEngine for external type authzen.
func AuthZENFactory(hc *http.Client) EngineFactory {
	return func(_ string, c ExternalConfig) (Engine, error) {
		return &AuthZENEngine{URL: c.URL, HTTP: hc, Timeout: time.Duration(c.TimeoutMS) * time.Millisecond}, nil
	}
}
