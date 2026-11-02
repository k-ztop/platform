// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: Tests of ztop-pch-bench: request shapes, open load at the asked rate, error counting.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/k-ztop/platform/testkit/kit"
)

func TestObservationShape(t *testing.T) {
	c := config{Mode: "ingest", Tenant: "default", Source: "siem-virtual", Attribute: "risk.score", Size: 1024, RunID: "r1",
		EntityType: "user", EntityIDs: []string{"u-bench-0", "u-bench-1"}}
	a, b := observation(c, 0, time.Now()), observation(c, 1, time.Now())
	if len(a) < 1024 || len(a) > 1100 {
		t.Fatalf("size %d", len(a))
	}
	var oa, ob map[string]any
	_ = json.Unmarshal(a, &oa)
	_ = json.Unmarshal(b, &ob)
	if oa["event_id"] == ob["event_id"] || oa["entity"].(map[string]any)["id"] == ob["entity"].(map[string]any)["id"] {
		t.Fatalf("ids: %v %v", oa["event_id"], ob["event_id"])
	}
	// The body is a valid observation.v1 when the spec checkout is next to the platform tree.
	if spec := kit.FindSpec(""); spec != nil {
		if err := spec.Validate("data-model/observation.v1.schema.json", a); err != nil {
			t.Fatalf("observation.v1: %v", err)
		}
	} else {
		t.Log("no spec checkout: schema not checked")
	}
}

func TestLoadOpenRate(t *testing.T) {
	var mu sync.Mutex
	var queries []map[string]any
	n := 0
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		n++
		k := n
		if k == 1 {
			var q map[string]any
			_ = json.Unmarshal(b, &q)
			queries = append(queries, q)
		}
		mu.Unlock()
		if k%10 == 0 {
			w.WriteHeader(http.StatusServiceUnavailable) // every 10th fails
			return
		}
		time.Sleep(2 * time.Millisecond)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer ts.Close()
	c := config{Mode: "query", URL: ts.URL, Tenant: "default", Rate: 200, Duration: time.Second, Warmup: 200 * time.Millisecond,
		EntityType: "user", EntityIDs: []string{"u-0", "u-1", "u-2"}, Attributes: []string{"risk.score", "device.posture"}, MaxInflight: 100}
	start := time.Now()
	r := load(context.Background(), c, ts.Client().Do, request(c))
	el := time.Since(start)
	if el < 1100*time.Millisecond || el > 3*time.Second {
		t.Fatalf("run took %s", el)
	}
	if r.Sent != 200 || r.OK+r.Errors["status_503"] != 200 || r.Errors["status_503"] < 15 || r.Errors["status_503"] > 25 {
		t.Fatalf("counts: %+v", r)
	}
	if r.Achieved < 120 || r.Achieved > 260 || r.Service.P50 < 2 || r.Latency.P95 < r.Service.P50 {
		t.Fatalf("rate and latency: %+v", r)
	}
	q := queries[0]
	if q["tenant_id"] != "default" || len(q["entities"].([]any)) != 3 || len(q["attributes"].([]any)) != 2 || q["consistency"] != "snapshot" {
		t.Fatalf("query: %v", q)
	}
}

func TestDecideCountsOutcomes(t *testing.T) {
	var mu sync.Mutex
	sessions := map[string]bool{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q map[string]any
		_ = json.NewDecoder(r.Body).Decode(&q)
		sid, _ := q["context"].(map[string]any)["session_id"].(string)
		mu.Lock()
		sessions[sid] = true
		k := len(sessions)
		mu.Unlock()
		if r.URL.Path != "/access/v1/evaluation" || q["subject"].(map[string]any)["id"] != "u-1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if k%2 == 0 {
			_, _ = w.Write([]byte(`{"decision":false,"context":{"reason_codes":["DENY_DEVICE","X"]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"decision":true,"context":{"reason_codes":[],"context_snapshot_id":"s-1"}}`))
	}))
	defer ts.Close()
	c := config{Mode: "decide", URL: ts.URL, Rate: 200, Duration: 500 * time.Millisecond, MaxInflight: 100, Sessions: 50,
		Request: map[string]any{"subject": map[string]any{"type": "user", "id": "u-1"}, "context": map[string]any{"pep_id": "p"}}}
	r := load(context.Background(), c, ts.Client().Do, request(c))
	if r.OK != 100 || r.Outcomes["permit"] == 0 || r.Outcomes["deny:DENY_DEVICE"] == 0 || r.Outcomes["permit"]+r.Outcomes["deny:DENY_DEVICE"] != 100 ||
		r.NoContext != r.Outcomes["deny:DENY_DEVICE"] {
		t.Fatalf("result: %+v", r)
	}
	if len(sessions) != 50 {
		t.Fatalf("sessions: %d", len(sessions))
	}
}

func TestEventsBatch(t *testing.T) {
	c := config{Mode: "events", Tenant: "default", RunID: "r1", Batch: 3, PepID: "builtin-default", evSeq: &atomic.Int64{}, evBase: newUUID()[:24]}
	var a, b []map[string]any
	_ = json.Unmarshal(enforcementBatch(c, 0, time.Now()), &a)
	_ = json.Unmarshal(enforcementBatch(c, 1, time.Now()), &b)
	if len(a) != 3 || a[0]["id"] == a[1]["id"] || a[2]["sequence"].(string) >= b[0]["sequence"].(string) || a[0]["source"] != "/ztop/default/pep-agent/bench-r1" {
		t.Fatalf("events: %v %v", a, b)
	}
	if spec := kit.FindSpec(""); spec != nil {
		raw, _ := json.Marshal(a[0]["data"])
		if err := spec.Validate("events/enforcement.v1.schema.json", raw); err != nil {
			t.Fatalf("enforcement.v1: %v", err)
		}
		env, _ := json.Marshal(a[0])
		if err := spec.Validate("events/envelope.v1.schema.json", env); err != nil {
			t.Fatalf("envelope.v1: %v", err)
		}
	} else {
		t.Log("no spec checkout: schema not checked")
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var evs []any
		_ = json.NewDecoder(r.Body).Decode(&evs)
		if r.URL.Path != "/events/v1" || r.Header.Get("Content-Type") != "application/cloudevents-batch+json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"accepted":2,"rejected":[{"id":"x"}]}`))
	}))
	defer ts.Close()
	c.URL, c.Rate, c.Duration, c.MaxInflight = ts.URL, 100, 500*time.Millisecond, 100
	r := load(context.Background(), c, ts.Client().Do, request(c))
	if r.OK != 50 || r.Events != 100 || r.EventsRefused != 50 || r.EventsPerSecond < 100 {
		t.Fatalf("result: %+v", r)
	}
}

func TestReportSaysMeasuredOnly(t *testing.T) {
	var out bytes.Buffer
	c := config{Mode: "query", Rate: 1000, Duration: time.Second, PerRequest: 10, Attributes: []string{"risk.score"}}
	_ = report(&out, c, result{Errors: map[string]int{}}, false)
	if !strings.Contains(out.String(), "목표 판정 아님") || strings.Contains(out.String(), "PASS") {
		t.Fatalf("%s", out.String())
	}
}
