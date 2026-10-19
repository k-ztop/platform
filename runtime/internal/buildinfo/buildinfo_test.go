// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-17
// Purpose: Tests for the build info version string.

package buildinfo

import (
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	got := String("ztop-test")
	if !strings.HasPrefix(got, "ztop-test 0.0.0-dev+0 (unknown, go") {
		t.Fatalf("unexpected: %q", got)
	}
}
