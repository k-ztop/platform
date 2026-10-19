// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Tests for the PEP ID override in the testkit environment.

package kit

import "testing"

func TestWithPepID(t *testing.T) {
	e := &Env{PepID: "builtin-default"}
	in := []byte(`{"context":{"pep_id":"pep-testkit","session_id":"s"}}`)
	if got := string(e.withPepID(TargetPDP, in)); got != `{"context":{"pep_id":"builtin-default","session_id":"s"}}` {
		t.Fatalf("pdp: %s", got)
	}
	if got := string(e.withPepID(TargetPIP, in)); got != string(in) {
		t.Fatalf("other target changed: %s", got)
	}
	if got := string((&Env{}).withPepID(TargetPDP, in)); got != string(in) {
		t.Fatalf("no pep id changed: %s", got)
	}
}
