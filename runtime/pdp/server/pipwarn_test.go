// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-11-02
// Purpose: The PIP-unavailable warning is written once per ContextWarnEvery with the count.

package server

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// PF-3: the first failure is told at once, the next ones only after ContextWarnEvery with how
// many there were, so an overload does not write one line per decision.
func TestContextWarnEvery(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	var w warnEvery
	err := errors.New("context deadline exceeded")
	for range 50 {
		w.note(log, err)
	}
	if n := strings.Count(buf.String(), "F2 attributes unavailable"); n != 1 || !strings.Contains(buf.String(), "unavailable_since_last_warning=1") {
		t.Fatalf("%d warnings: %s", n, buf.String())
	}
	buf.Reset()
	w.last = time.Now().Add(-ContextWarnEvery)
	w.note(log, err)
	if !strings.Contains(buf.String(), "unavailable_since_last_warning=50") {
		t.Fatalf("summary: %s", buf.String())
	}
}
