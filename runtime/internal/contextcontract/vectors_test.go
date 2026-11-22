// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Test frame of the observation validator: loads the shared vectors and checks their shape; runs them once the validator exists (M2).

package contextcontract

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Problem codes and errors[].code values the contract draft allows (3.12). A vector that names
// anything else is a mistake in the vector, caught here before any validator exists.
var (
	knownProblems = map[string]bool{"invalid_request": true, "unauthenticated": true, "forbidden": true, "tenant_mismatch": true,
		"not_found": true, "version_conflict": true, "cursor_expired": true, "payload_too_large": true, "validation_failed": true,
		"rate_limited": true, "unavailable": true}
	knownFieldCodes = map[string]bool{"invalid_json": true, "invalid_envelope": true, "source_not_authorized": true,
		"idempotency_conflict": true, "revision_conflict": true, "unknown_attribute": true, "value_schema_invalid": true,
		"expired_observation": true, "ambiguous_alias": true, "unsupported_extension": true, "authority_required": true,
		"entity_type_not_allowed": true, "store_unavailable": true, "catalog_not_ready": true}
)

type obsVectors struct {
	Context map[string]any `json:"context"`
	Base    map[string]any `json:"base"`
	Cases   []obsCase      `json:"cases"`
}

type obsCase struct {
	Name  string         `json:"name"`
	Patch map[string]any `json:"patch"`
	Want  struct {
		Status  int      `json:"status"`
		Problem string   `json:"problem"`
		Errors  []string `json:"errors"`
	} `json:"want"`
}

// mergePatch applies an RFC 7396 JSON merge patch.
func mergePatch(target, patch map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range target {
		out[k] = v
	}
	for k, v := range patch {
		if v == nil {
			delete(out, k)
			continue
		}
		if pm, ok := v.(map[string]any); ok {
			if tm, ok := out[k].(map[string]any); ok {
				out[k] = mergePatch(tm, pm)
				continue
			}
			out[k] = mergePatch(map[string]any{}, pm)
			continue
		}
		out[k] = v
	}
	return out
}

var placeholder = regexp.MustCompile(`\{\{(now(?:[+-]\d+[smh])?|repeat:[^:}]+:\d+)\}\}`)

// render replaces {{now±Ns}} with RFC 3339 times from now and {{repeat:x:N}} with x repeated N times.
func render(v any, now time.Time) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			out[k] = render(e, now)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = render(e, now)
		}
		return out
	case string:
		return placeholder.ReplaceAllStringFunc(x, func(m string) string {
			inner := m[2 : len(m)-2]
			if r, ok := strings.CutPrefix(inner, "repeat:"); ok {
				s, n, _ := strings.Cut(r, ":")
				c, _ := strconv.Atoi(n)
				return strings.Repeat(s, c)
			}
			t := now
			if len(inner) > 3 {
				d, err := time.ParseDuration(inner[3:])
				if err == nil {
					t = now.Add(d)
				}
			}
			return t.UTC().Format(time.RFC3339)
		})
	}
	return v
}

// Observations returns every case as the JSON body a producer would send, rendered at now.
func loadObservations(t *testing.T, now time.Time) (obsVectors, map[string][]byte) {
	t.Helper()
	b, err := os.ReadFile("testdata/observation-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v obsVectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	bodies := map[string][]byte{}
	for _, c := range v.Cases {
		body, err := json.Marshal(render(mergePatch(v.Base, c.Patch), now))
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		bodies[c.Name] = body
	}
	return v, bodies
}

// TestObservationVectorsShape checks the vectors themselves: unique names, expectations that use
// only the draft's codes, and bodies that render to valid JSON with a stable digest.
func TestObservationVectorsShape(t *testing.T) {
	now := time.Date(2026, 10, 20, 3, 0, 0, 0, time.UTC)
	v, bodies := loadObservations(t, now)
	if len(v.Cases) < 20 {
		t.Fatalf("only %d cases", len(v.Cases))
	}
	seen := map[string]bool{}
	ok := 0
	for _, c := range v.Cases {
		if seen[c.Name] {
			t.Errorf("repeated case name %q", c.Name)
		}
		seen[c.Name] = true
		switch {
		case c.Want.Status == 202:
			ok++
			if c.Want.Problem != "" || len(c.Want.Errors) > 0 {
				t.Errorf("%s: 202 with a problem", c.Name)
			}
		case !knownProblems[c.Want.Problem]:
			t.Errorf("%s: problem %q not in the draft", c.Name, c.Want.Problem)
		}
		for _, e := range c.Want.Errors {
			if !knownFieldCodes[e] {
				t.Errorf("%s: errors[].code %q not in the draft", c.Name, e)
			}
		}
		if _, err := Digest(bodies[c.Name]); err != nil {
			t.Errorf("%s: body is not canonicalizable: %v", c.Name, err)
		}
	}
	if ok == 0 {
		t.Error("no accepted case")
	}
	// The renderer itself.
	got := render("{{now+120s}} {{now-10m}} {{repeat:ab:3}}", now)
	if got != "2026-10-20T03:02:00Z 2026-10-20T02:50:00Z ababab" {
		t.Errorf("render: %v", got)
	}
	if b := bodies["missing event_id"]; strings.Contains(string(b), `"event_id"`) {
		t.Errorf("merge patch null did not remove event_id: %s", b)
	}
}

// Validator is what M2 must provide: the one check used by the PCH path and the PDP direct path.
// It answers an HTTP status, a problem code and errors[].code values for one observation body.
type validatorFunc func(body []byte, now time.Time) (status int, problem string, codes []string)

// validator is set by the M2 implementation (validate.go). Until then the vectors are only
// shape-checked above.
var validator validatorFunc

func TestObservationVectors(t *testing.T) {
	if validator == nil {
		t.Skip("observation validator comes with M2, after the M1 schemas (contract draft 3.4)")
	}
	now := time.Now().UTC().Truncate(time.Second)
	v, bodies := loadObservations(t, now)
	for _, c := range v.Cases {
		st, pr, codes := validator(bodies[c.Name], now)
		if st != c.Want.Status || pr != c.Want.Problem || fmt.Sprint(sorted(codes)) != fmt.Sprint(sorted(c.Want.Errors)) {
			t.Errorf("%s: got %d %s %v, want %d %s %v", c.Name, st, pr, codes, c.Want.Status, c.Want.Problem, c.Want.Errors)
		}
	}
}

func sorted(s []string) []string {
	out := append([]string(nil), s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
