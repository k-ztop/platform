// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for the Prometheus metrics exposition output.

package metrics

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExposition(t *testing.T) {
	r := New()
	c := r.Counter("ztop_decisions_total", "Decisions by outcome.")
	c.Inc("outcome", "allow")
	c.Inc("outcome", "allow")
	c.Inc("outcome", "deny")
	r.Gauge("ztop_spool_pending", "Waiting messages.", func() float64 { return 3 })
	h := r.Histogram("ztop_decision_seconds", "Decision latency.", []float64{0.01, 0.1})
	h.Observe(5*time.Millisecond, "mode", "online")
	h.Observe(50*time.Millisecond, "mode", "online")
	w := httptest.NewRecorder()
	scrape := httptest.NewRequestWithContext(context.Background(), "GET", "/metrics", nil)
	scrape.RemoteAddr = "127.0.0.1:4000"
	r.Handler().ServeHTTP(w, scrape)
	out := w.Body.String()
	for _, want := range []string{
		"# TYPE ztop_decisions_total counter",
		`ztop_decisions_total{outcome="allow"} 2`,
		`ztop_decisions_total{outcome="deny"} 1`,
		"ztop_spool_pending 3",
		`ztop_decision_seconds_bucket{mode="online",le="0.01"} 1`,
		`ztop_decision_seconds_bucket{mode="online",le="0.1"} 2`,
		`ztop_decision_seconds_bucket{mode="online",le="+Inf"} 2`,
		`ztop_decision_seconds_count{mode="online"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	var nilc *Counter
	nilc.Inc("x", "y") // a component without metrics must not care
}
