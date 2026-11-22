// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-30
// Purpose: Which decision events are summed per window and their key (cloudevents.Aggregator).

package server

import "strings"

// Repeated permits (TTA-4 5.5.1 draft, EV-1 안, cloudevents.Aggregator): with Publisher.Aggregate set, a permit of grade O
// without obligations or trust exceptions is written in full the first time its key (subject,
// resource, action, result, reason codes, model cell, policy revision, PEP, session) is seen in a
// window; the same decisions after it in the window are only counted, and when the window ends one
// more event of the same kind carries the count (data.aggregate {count, first_time, last_time,
// window_s}). Denials, step-up, conditional permits, trust exceptions and C·S grade decisions are
// always written one by one. The summed decisions have no decision id or token jti of their own:
// the window's event carries the first decision's id (its data is that decision's, with the count),
// so the evidence lookup by decision id finds the first one.
// Measured 2 KB per decision in the events table (dev04 2026-10-30): at 1,000 decisions a second
// that is 180 GB a day, for the one-year floor of access records.

// aggregable: a plain permit of grade O.
func aggregable(data map[string]any) bool {
	if data["outcome"] != "allow" || data["result"] != "permit" {
		return false
	}
	if g, _ := data["n2sf_grade"].(string); g != "" && g != "O" {
		return false
	}
	if o, _ := data["obligations"].([]any); len(o) > 0 {
		return false
	}
	_, exc := data["trust_exceptions"]
	return !exc
}

func aggKey(data map[string]any, ext map[string]string) string {
	part := func(v any) string {
		switch x := v.(type) {
		case map[string]any:
			return str(x["type"]) + ":" + str(x["id"])
		case []string:
			return strings.Join(x, ",")
		case nil:
			return ""
		default:
			return str(x)
		}
	}
	cell := ""
	if m, ok := data["matrix_cell"].(map[string]any); ok {
		cell = part(m["level"]) + "/" + strings.Join(toStrings(m["subject_classes"]), ",")
	}
	return strings.Join([]string{part(data["actor"]), part(data["target"]), part(data["action"]), part(data["result"]),
		part(data["reason_codes"]), part(data["site"]), cell, ext["policyrev"], ext["pepid"], ext["sessionid"]}, "|")
}

func toStrings(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			out = append(out, str(e))
		}
		return out
	}
	return nil
}
