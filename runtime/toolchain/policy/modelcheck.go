// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Meta-policy checks of policy models and sites for the management server.

package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Meta-policy check of policy models and sites for the management server (M5, D127; the
// policy tool's model-check command). Issue codes:
//
//	invalid        the model or site itself is wrong (axes, cells, references)
//	hierarchy      a higher level asks less than a lower one
//	relaxed        a copy, import, new edition or site override asks less than its base
//	not_relaxable  an item that no model may relax, even by exception (policy model v0.2 6.2):
//	               a level for N2SF grade C needs a compliant device (and may not fall back to
//	               restricted access on it, KR-35), administrators need MFA (loa2+),
//	               the two highest levels never take failsafe allow, a cell may not drop the
//	               base's clearance minimum. "No policy = deny" and "an obligation that cannot
//	               be carried out = deny" are rules of the decision engine, not model values.

// CheckModelResource checks a PolicyModel (against base, the model it was copied or imported
// from, when given) or a Site (against model, the PolicyModel it names). resource, base and
// model may be whole resources ({spec: …}) or their specs.
func CheckModelResource(kind string, resource, base, model json.RawMessage) ([]Issue, error) {
	switch kind {
	case "PolicyModel":
		var m Model
		if err := decodeSpec(resource, &m); err != nil {
			return []Issue{{Path: "/spec", Code: "invalid", Message: err.Error(), Severity: "error"}}, nil //nolint:nilerr // a bad resource is an issue, not a tool failure
		}
		issues := modelIssues(&m)
		if len(bytes.TrimSpace(base)) > 0 && string(bytes.TrimSpace(base)) != "null" {
			var b Model
			if err := decodeSpec(base, &b); err != nil {
				return nil, fmt.Errorf("base: %w", err)
			}
			for _, r := range RelaxedModel(&b, &m) {
				code := "relaxed"
				if strings.HasSuffix(r, ".min_clearance") {
					code = "not_relaxable"
				}
				issues = append(issues, Issue{Path: specPath(r), Code: code, Severity: "error",
					Message: "asks less than the base model at " + r + " (only stricter values; relaxing needs an exception)"})
			}
		}
		return sortIssues(issues), nil
	case "Site":
		var s Site
		if err := decodeSpec(resource, &s); err != nil {
			return []Issue{{Path: "/spec", Code: "invalid", Message: err.Error(), Severity: "error"}}, nil //nolint:nilerr // a bad resource is an issue, not a tool failure
		}
		if len(s.Overrides) == 0 {
			return []Issue{}, nil
		}
		var m Model
		if err := decodeSpec(model, &m); err != nil {
			return nil, fmt.Errorf("model: %w", err)
		}
		var issues []Issue
		for class, row := range s.Overrides {
			for level, over := range row {
				cell, ok := m.Matrix[class][level]
				if !ok {
					issues = append(issues, Issue{Path: fmt.Sprintf("/spec/overrides/%s/%s", class, level), Code: "invalid", Severity: "error",
						Message: fmt.Sprintf("%s.%s is not a cell of the model", class, level)})
					continue
				}
				for _, k := range m.Relaxed(cell, Overlay(cell, over)) {
					code := "relaxed"
					if k == "min_clearance" {
						code = "not_relaxable"
					}
					issues = append(issues, Issue{Path: fmt.Sprintf("/spec/overrides/%s/%s/%s", class, level, strings.ReplaceAll(k, ".", "/")),
						Code: code, Severity: "error", Message: "a site may only make the model stricter: " + k + " is relaxed (use an exception)"})
				}
			}
		}
		return sortIssues(issues), nil
	}
	return nil, fmt.Errorf("kind %q: PolicyModel or Site", kind)
}

// modelIssues turns Model.Check problems into issues and adds the non-relaxable items.
func modelIssues(m *Model) []Issue {
	issues := []Issue{}
	for _, p := range m.Check() {
		code := "invalid"
		if strings.Contains(p, "asks less than") {
			code = "hierarchy"
		}
		if strings.Contains(p, "failsafe allow") {
			code = "not_relaxable"
		}
		path := "/spec"
		if strings.HasPrefix(p, "matrix.") {
			head, _, _ := strings.Cut(p, ":")
			head, _, _ = strings.Cut(head, " ")
			path = specPath(head)
		}
		issues = append(issues, Issue{Path: path, Code: code, Message: p, Severity: "error"})
	}
	if len(m.Levels) == 0 {
		return issues
	}
	for _, c := range m.SubjectClasses {
		if c.Kind != "human" {
			continue
		}
		for _, l := range m.Levels {
			if !slices.Contains(l.N2SFGrades, "C") {
				continue
			}
			cell, ok := m.Matrix[c.Name][l.Name]
			if ok && !isTrue(cell.Deny) && (cell.Device == nil || deviceRank[cell.Device.Trust] < deviceRank["compliant"]) {
				issues = append(issues, Issue{Path: specPath("matrix." + c.Name + "." + l.Name + ".device.trust"), Code: "not_relaxable", Severity: "error",
					Message: "a level for N2SF grade C needs a compliant device (policy model v0.2 6.2)"})
			}
			if ok && cell.Restricted != nil && slices.Contains(cell.Restricted.When, "device") {
				issues = append(issues, Issue{Path: specPath("matrix." + c.Name + "." + l.Name + ".restricted.when"), Code: "not_relaxable", Severity: "error",
					Message: "a level for N2SF grade C may not fall back to restricted access on a device that is not compliant"})
			}
		}
		if c.Name == "admin" {
			for _, l := range m.Levels {
				cell, ok := m.Matrix[c.Name][l.Name]
				if ok && !isTrue(cell.Deny) && acrRank[cell.MinLoa] < acrRank["loa2"] {
					issues = append(issues, Issue{Path: specPath("matrix.admin." + l.Name + ".min_loa"), Code: "not_relaxable", Severity: "error",
						Message: "administrators need MFA: min_loa loa2 or higher (policy model v0.2 6.2)"})
				}
			}
		}
	}
	return issues
}

// specPath turns "matrix.user.C.device.trust" into "/spec/matrix/user/C/device/trust".
func specPath(dotted string) string {
	return "/spec/" + strings.ReplaceAll(dotted, ".", "/")
}

func decodeSpec(raw json.RawMessage, v any) error {
	var w struct {
		Spec json.RawMessage `json:"spec"`
	}
	if json.Unmarshal(raw, &w) == nil && len(w.Spec) > 0 {
		raw = w.Spec
	}
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return fmt.Errorf("missing")
	}
	return json.Unmarshal(raw, v)
}

func sortIssues(l []Issue) []Issue {
	sort.SliceStable(l, func(i, j int) bool {
		if l[i].Path != l[j].Path {
			return l[i].Path < l[j].Path
		}
		return l[i].Code < l[j].Code
	})
	if l == nil {
		return []Issue{}
	}
	return l
}
