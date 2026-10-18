package policy

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Trust exception steps (TrustException.spec.conditions.skip_steps, RP-11). The N2SF grade,
// the assurance minimum and the policy rules are never skipped.
const (
	StepRiskThreshold     = "risk_threshold" // risk deny, risk unavailable and the risk step-up band
	StepDevicePosture     = "device_posture" // device conditions (fixed stage with P-6; rego reads input.trust_exception)
	TrustExceptionApplied = "TRUST_EXCEPTION"
)

// TrustException is TrustException.spec as the bundle carries it (draft): the management
// server puts only Published exceptions in the bundle and rebuilds it when one is published or
// retired.
type TrustException struct {
	Subject    EntityRef   `json:"subject"`
	Resources  []EntityRef `json:"resources"`
	ValidFrom  time.Time   `json:"valid_from"`
	ValidUntil time.Time   `json:"valid_until"`
	Conditions struct {
		SkipSteps []string `json:"skip_steps"`
	} `json:"conditions"`
}

// EntityRef is entity_ref.v1 (type and id).
type EntityRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type exception struct {
	name string
	TrustException
}

// loadExceptions checks the bundle's exceptions; a malformed one fails the bundle so that a
// broad exception is never applied by accident.
func loadExceptions(m map[string]TrustException) ([]exception, error) {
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
			if s != StepRiskThreshold && s != StepDevicePosture {
				return nil, fmt.Errorf("trust exception %s: step %q cannot be skipped", n, s)
			}
		}
		out = append(out, exception{name: n, TrustException: e})
	}
	return out, nil
}

func concrete(r EntityRef) bool {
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
					skip[s] = true
				}
				break
			}
		}
	}
	return names, skip, until
}
