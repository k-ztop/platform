// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-17
// Purpose: Tests for the shell entry point version, healthcheck and bad flag handling.

package shell

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if code := Main("ztop-test", []string{"-version"}, &out); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.HasPrefix(out.String(), "ztop-test ") {
		t.Fatalf("unexpected output %q", out.String())
	}
}

func TestHealthcheck(t *testing.T) {
	if code := Main("ztop-test", []string{"-healthcheck"}, &bytes.Buffer{}); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

func TestBadFlag(t *testing.T) {
	if code := Main("ztop-test", []string{"-nope"}, &bytes.Buffer{}); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}
