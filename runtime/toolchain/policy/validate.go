// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Validation of Policy resources with issue paths for the management server.

package policy

import (
	"errors"
	"fmt"
	"strings"

	modelv1 "github.com/k-ztop/spec/gen/go/model/v1"

	"github.com/open-policy-agent/opa/v1/ast"
)

// Issue is a ValidationIssue (api/mgmt/schemas) with a JSON Pointer path.
type Issue struct {
	Path     string `json:"path"`
	Code     string `json:"code"`
	Message  string `json:"message"`
	Severity string `json:"severity"` // error | warning
}

// ValidatePolicy checks one Policy.spec. base is the JSON Pointer of the resource, e.g.
// "/resources/0"; issue paths are below base + "/spec".
func ValidatePolicy(spec modelv1.PolicySpec, base string) []Issue {
	src := base + "/spec/source/inline"
	switch {
	case spec.Engine == modelv1.PolicyEngineExternal:
		// External engines (RT-21): the inline configuration names an AuthZEN PDP or an engine
		// provider; the policy itself lives there.
		if _, err := ParseExternal(spec); err != nil {
			return []Issue{{src, "external_config", err.Error(), "error"}}
		}
		return nil
	case spec.Engine != modelv1.PolicyEngineOpa || spec.Language != "rego":
		return []Issue{{base + "/spec/engine", "engine_unavailable",
			fmt.Sprintf("engine %s/%s is not available in 0.9: use opa/rego, or external (an AuthZEN PDP or an engine provider)", spec.Engine, spec.Language), "error"}}
	}
	if spec.Source.Inline == nil {
		return nil // Git sources are fetched and checked when the bundle is built
	}
	text := *spec.Source.Inline
	if text == "" {
		return []Issue{{src, "empty_policy", "policy text is empty", "error"}}
	}
	if !hasPackage(text) {
		return []Issue{{src, "rego_package", "rego policy needs a package declaration", "error"}}
	}
	mod, err := ast.ParseModuleWithOpts("policy.rego", text, ast.ParserOptions{RegoVersion: ast.RegoV1})
	if err != nil {
		return regoIssues(src, "rego_parse", err)
	}
	if mod == nil || mod.Package == nil {
		return []Issue{{src, "rego_package", "rego policy needs a package declaration", "error"}}
	}
	c := ast.NewCompiler().WithStrict(false)
	c.Compile(map[string]*ast.Module{"policy.rego": mod})
	if c.Failed() {
		return regoIssues(src, "rego_compile", c.Errors)
	}
	var out []Issue
	found := false
	for _, r := range mod.Rules {
		if r.Head.Name.String() == "decision" || (len(r.Head.Reference) > 0 && r.Head.Reference[0].Value.String() == "decision") {
			found = true
		}
	}
	if !found {
		out = append(out, Issue{src, "no_decision_rule", "the policy defines no `decision` rule (KR-1); it would never apply", "error"})
	}
	// required_context (design 01 7): computed attribute keys need a declaration; the bundle
	// build refuses them and checks the names against the attribute catalog.
	pc, err := regoContext("policy", text)
	switch {
	case err != nil:
		out = append(out, Issue{src, "required_context", err.Error(), "error"})
	case len(pc.dynamic) > 0:
		out = append(out, Issue{src, "required_context_dynamic", "computed attribute keys (read attributes by literal name, or declare METADATA custom.required_context): " +
			strings.Join(pc.dynamic, "; "), "error"})
	}
	return out
}

func regoIssues(path, code string, err error) []Issue {
	var errs ast.Errors
	if errors.As(err, &errs) && len(errs) > 0 {
		out := make([]Issue, 0, len(errs))
		for _, e := range errs {
			msg := e.Message
			if e.Location != nil {
				msg = fmt.Sprintf("line %d: %s", e.Location.Row, e.Message)
			}
			out = append(out, Issue{path, code, msg, "error"})
		}
		return out
	}
	return []Issue{{path, code, err.Error(), "error"}}
}

func hasPackage(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "package" {
			return true
		}
	}
	return false
}
