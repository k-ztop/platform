// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Obligation enforcer that turns a decision into allow or deny at the PEP.

package pepsdk

import (
	"context"
	"fmt"
)

// ObligationHandler carries out one obligation for a permitted request (watermark, log,
// restrict, …). An error means it could not be carried out: the request is then denied.
type ObligationHandler func(ctx context.Context, o Obligation) error

// Enforcer turns a decision into allow or deny at the PEP: a permit is used only when every
// obligation it carries has a handler here and the handler succeeds (a PEP
// that cannot carry out an obligation must not let the request through). Advice-like types
// listed in Ignore are skipped.
type Enforcer struct {
	Handlers map[string]ObligationHandler
	Ignore   []string // obligation types this PEP may skip (e.g. "notify" handled elsewhere)
}

// Handled lists the obligation types this enforcer can carry out (for dtoken.Expect.Handled).
func (e *Enforcer) Handled() []string {
	out := make([]string, 0, len(e.Handlers)+len(e.Ignore))
	for t := range e.Handlers {
		out = append(out, t)
	}
	return append(out, e.Ignore...)
}

// Enforce carries out the obligations of a permit and reports whether the request may go
// through. For a deny it returns false and does nothing; the reason codes and a step_up
// obligation stay on the decision for the caller to show or act on. The error says why a
// permit was not used.
func (e *Enforcer) Enforce(ctx context.Context, d Decision) (bool, error) {
	if !d.Decision {
		return false, nil
	}
	for _, o := range d.Context.Obligations {
		if contains(e.Ignore, o.Type) {
			continue
		}
		h := e.Handlers[o.Type]
		if h == nil {
			return false, fmt.Errorf("%s: obligation %q cannot be carried out here", DenyObligation, o.Type)
		}
		if err := h(ctx, o); err != nil {
			return false, fmt.Errorf("%s: obligation %q: %w", DenyObligation, o.Type, err)
		}
	}
	return true, nil
}

// StepUp returns the step_up obligation of a deny (acr_values, max_age), if any: the PEP sends
// the user to sign in again with these and asks again.
func StepUp(d Decision) (Obligation, bool) {
	for _, o := range d.Context.Obligations {
		if o.Type == "step_up" {
			return o, true
		}
	}
	return Obligation{}, false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
