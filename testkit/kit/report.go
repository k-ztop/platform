// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Result summary and report output for the testkit.

package kit

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// Summary counts results by status.
type Summary map[Status]int

// Summarize counts the results.
func Summarize(rs []Result) Summary {
	s := Summary{}
	for _, r := range rs {
		s[r.Status]++
	}
	return s
}

// OK reports that nothing failed. NOTIMPL and SKIP are not failures unless strict.
func (s Summary) OK(strict bool) bool {
	if s[Fail] > 0 {
		return false
	}
	return !strict || s[NotImpl] == 0
}

func (s Summary) String() string {
	return fmt.Sprintf("PASS %d · FAIL %d · NOTIMPL %d · SKIP %d", s[Pass], s[Fail], s[NotImpl], s[Skip])
}

// WriteJSON writes the results as JSON.
func WriteJSON(w io.Writer, rs []Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Summary Summary  `json:"summary"`
		Results []Result `json:"results"`
	}{Summarize(rs), rs})
}

// WriteText writes one line per case and the summary.
func WriteText(w io.Writer, rs []Result, verbose bool) {
	for _, r := range rs {
		fmt.Fprintf(w, "%-8s %-10s %-9s %s\n", r.Status, r.ID, r.Target, r.Title)
		if verbose || r.Status == Fail {
			for _, m := range r.Messages {
				fmt.Fprintf(w, "           %s\n", m)
			}
		}
	}
	fmt.Fprintln(w, Summarize(rs))
}

// TargetOrder is the order in which the runtime is built (basic design 2.3, the testkit
// dependency order): the decision path first, then what feeds it, then what consumes it.
var TargetOrder = []string{TargetSpec, TargetPDP, TargetPIP, TargetEvents, TargetCrypto, TargetLDAP, TargetTool, TargetAdapter, TargetPEPAgent, TargetMgmt, TargetTLS}

// WriteMarkdown writes a report with a "what to build next" list: the FAIL and NOTIMPL cases
// grouped by target in TargetOrder.
func WriteMarkdown(w io.Writer, rs []Result, title string) {
	fmt.Fprintf(w, "# %s\n\n", title)
	fmt.Fprintf(w, "%s\n\n", Summarize(rs))
	fmt.Fprintln(w, "## 구현 순서 (FAIL·NOTIMPL, 대상별)")
	fmt.Fprintln(w)
	n := 0
	for _, tg := range TargetOrder {
		var lines []string
		for _, r := range rs {
			if r.Target == tg && (r.Status == Fail || r.Status == NotImpl) {
				lines = append(lines, fmt.Sprintf("   - %s %s `%s` (%s)", r.Status, r.ID, r.Title, strings.Join(r.Refs, ", ")))
			}
		}
		if len(lines) == 0 {
			continue
		}
		n++
		fmt.Fprintf(w, "%d. **%s** - %d건\n%s\n", n, tg, len(lines), strings.Join(lines, "\n"))
	}
	if n == 0 {
		fmt.Fprintln(w, "없음")
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "## 전체 결과")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "| ID | 상태 | 대상 | 시험 | 근거 |")
	fmt.Fprintln(w, "|---|---|---|---|---|")
	for _, r := range rs {
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n", r.ID, r.Status, r.Target, r.Title, strings.Join(r.Refs, ", "))
	}
}

// WriteCatalog writes the case list (no results) as a Markdown table.
func WriteCatalog(w io.Writer, cases []Case) {
	fmt.Fprintln(w, "| ID | 대상 | 시험 | 근거 | 고정 정책 필요 |")
	fmt.Fprintln(w, "|---|---|---|---|---|")
	for _, c := range Sorted(cases) {
		fx := ""
		if c.Fixture {
			fx = "예"
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n", c.ID, c.Target, c.Title, strings.Join(c.Refs, ", "), fx)
	}
}

// Sorted returns the cases in ID order.
func Sorted(cases []Case) []Case {
	out := append([]Case(nil), cases...)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].ID < out[j-1].ID; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}
