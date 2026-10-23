// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-22
// Purpose: Tests for the MAC address spelling.

package macaddr

import "testing"

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"AA-BB-CC-DD-EE-0F":  "aa:bb:cc:dd:ee:0f",
		"aa:bb:cc:dd:ee:0f":  "aa:bb:cc:dd:ee:0f",
		"aabb.ccdd.ee0f":     "aa:bb:cc:dd:ee:0f",
		"AABBCCDDEE0F":       "aa:bb:cc:dd:ee:0f",
		" aa:bb:cc:dd:ee:0f": "aa:bb:cc:dd:ee:0f",
		"aa:bb:cc:dd:ee":     "",
		"aa:bb:cc:dd:ee:0g":  "",
		"10.0.0.1":           "",
		"":                   "",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
