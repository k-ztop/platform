// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-11-02
// Purpose: A publisher that drops events says so once per DroppedEvery, and shows its queue.

package cloudevents

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// PF-3: drops are told once per DroppedEvery with the count since the last warning, never more
// often, and nothing is told when nothing was dropped.
func TestReportDropped(t *testing.T) {
	var buf bytes.Buffer
	p := &Publisher{Log: slog.New(slog.NewTextHandler(&buf, nil)), Source: "/ztop/default/pdp/pdp-0", queue: make(chan map[string]any, 4)}
	now := time.Now()
	p.reportDropped(now)
	p.dropped.Add(7)
	p.reportDropped(now.Add(DroppedEvery / 2))
	if buf.Len() != 0 {
		t.Fatalf("warned before DroppedEvery: %s", buf.String())
	}
	p.reportDropped(now.Add(DroppedEvery))
	if !strings.Contains(buf.String(), "dropped_since_last_warning=7") || !strings.Contains(buf.String(), "dropped_total=7") {
		t.Fatalf("warning: %s", buf.String())
	}
	buf.Reset()
	p.reportDropped(now.Add(3 * DroppedEvery))
	if buf.Len() != 0 {
		t.Fatalf("warned with nothing dropped: %s", buf.String())
	}
	p.dropped.Add(2)
	p.reportDropped(now.Add(4 * DroppedEvery))
	if !strings.Contains(buf.String(), "dropped_since_last_warning=2") || !strings.Contains(buf.String(), "dropped_total=9") {
		t.Fatalf("second warning: %s", buf.String())
	}
	p.queue <- map[string]any{}
	if p.Queued() != 1 {
		t.Fatalf("Queued = %d", p.Queued())
	}
}
