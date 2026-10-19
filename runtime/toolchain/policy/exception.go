// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Loads and applies trust exceptions that skip selected decision steps.

package policy

import (
	"fmt"
	"sort"
	"strings"
	"time"

	modelv1 "github.com/k-ztop/spec/gen/go/model/v1"
)

// Trust exception steps (TrustException.spec.conditions.skip_steps, RP-11). The N2SF grade,
// the assurance minimum and the policy rules are never skipped.
const (
	StepRiskThreshold     = string(modelv1.TrustAlgorithmStepRiskThreshold) // risk deny, risk unavailable and the risk step-up band
	StepDevicePosture     = string(modelv1.TrustAlgorithmStepDevicePosture) // device conditions (fixed stage with P-6; rego reads input.trust_exception)
	TrustExceptionApplied = "TRUST_EXCEPTION"
)

// exception is one TrustException.spec of the bundle (KR-16, draft): the management server puts
// only Published exceptions in the bundle and rebuilds it when one is published or retired.
type exception struct {
	name string
	modelv1.TrustExceptionSpec
}

// loadExceptions checks the bundle's exceptions; a malformed one fails the bundle so that a
// broad exception is never applied by accident.
func loadExceptions(m map[string]modelv1.TrustExceptionSpec) ([]exception, error) {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []exception
	for _, n := range names {
		e := m[n]
		if !concrete(e.Subject) {
			return nil, fmt.Errorf("trust exception %s: subject needs a type and a concrete id", n)
		}
		if len(e.Resources) == 0 {
			return nil, fmt.Errorf("trust exception %s: no resources", n)
		}
		for _, r := range e.Resources {
			if !concrete(r) {
				return nil, fmt.Errorf("trust exception %s: resource %q/%q is not a concrete resource ID", n, r.Type, r.ID)
			}
		}
		if e.ValidFrom.IsZero() || !e.ValidUntil.After(e.ValidFrom) {
			return nil, fmt.Errorf("trust exception %s: valid_until must be after valid_from", n)
		}
		if len(e.Conditions.SkipSteps) == 0 {
			return nil, fmt.Errorf("trust exception %s: conditions.skip_steps is empty", n)
		}
		for _, s := range e.Conditions.SkipSteps {
			if string(s) != StepRiskThreshold && string(s) != StepDevicePosture {
				return nil, fmt.Errorf("trust exception %s: step %q cannot be skipped", n, s)
			}
		}
		out = append(out, exception{name: n, TrustExceptionSpec: e})
	}
	return out, nil
}

func concrete(r modelv1.EntityRef) bool {
	return r.Type != "" && r.ID != "" && !strings.ContainsAny(r.ID, "*?")
}

// exceptionsFor returns the names, the union of skipped steps and the earliest valid_until of
// the exceptions that cover the request at now.
func (b *Bundle) exceptionsFor(req map[string]any, now time.Time) ([]string, map[string]bool, time.Time) {
	var until time.Time
	if len(b.exceptions) == 0 {
		return nil, nil, until
	}
	st, sid := str(path(req, "subject", "type")), str(path(req, "subject", "id"))
	rt, rid := str(path(req, "resource", "type")), str(path(req, "resource", "id"))
	var names []string
	skip := map[string]bool{}
	for _, e := range b.exceptions {
		if e.Subject.Type != st || e.Subject.ID != sid || now.Before(e.ValidFrom) || !now.Before(e.ValidUntil) {
			continue
		}
		for _, r := range e.Resources {
			if r.Type == rt && r.ID == rid {
				names = append(names, e.name)
				if until.IsZero() || e.ValidUntil.Before(until) {
					until = e.ValidUntil
				}
				for _, s := range e.Conditions.SkipSteps {
					skip[string(s)] = true
				}
				break
			}
		}
	}
	return names, skip, until
}
