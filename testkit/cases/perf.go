// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Basic performance conformance cases that measure round-trip latency and throughput.

package cases

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/k-ztop/platform/testkit/kit"
)

// Basic performance suite (RT-30, D40, EX-02): reference values measured on the client side
// (network included) of a running target. The limits are generous ceilings that catch a broken
// or badly misconfigured installation, not the product targets; the measured values are logged
// for the report.

// perfStats summarises round-trip times.
type perfStats struct {
	n, failed          int
	p50, p95, p99, max time.Duration
	elapsed            time.Duration
	perSecond          float64
	firstFailure       string
}

func (s perfStats) String() string {
	return fmt.Sprintf("%d회(실패 %d) p50 %s, p95 %s, p99 %s, 최대 %s, 초당 %.0f건", s.n, s.failed,
		s.p50.Round(time.Microsecond*10), s.p95.Round(time.Microsecond*10), s.p99.Round(time.Microsecond*10),
		s.max.Round(time.Microsecond*10), s.perSecond)
}

// perfRun sends n requests from workers goroutines; okStatus is the expected status. Bodies are
// built before the clock starts.
func perfRun(t *kit.T, target string, n, workers int, okStatus int, req func(i int) kit.Req) perfStats {
	reqs := make([]kit.Req, n)
	for i := range reqs {
		r := req(i)
		if r.Body != nil {
			if _, raw := r.Body.([]byte); !raw {
				b, err := json.Marshal(r.Body)
				if err != nil {
					t.Fatalf("encode request: %v", err)
				}
				r.Body = b
			}
		}
		r.Raw = true
		reqs[i] = r
	}
	lat := make([]time.Duration, n)
	var failed atomic.Int64
	var firstMu sync.Mutex
	first := ""
	var next atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				t0 := time.Now()
				r := t.Do(target, reqs[i])
				lat[i] = time.Since(t0)
				if r.Status != okStatus {
					failed.Add(1)
					firstMu.Lock()
					if first == "" {
						first = fmt.Sprintf("status %d: %.200s", r.Status, r.Body)
					}
					firstMu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	el := time.Since(start)
	slices.Sort(lat)
	q := func(p float64) time.Duration { return lat[min(n-1, int(float64(n)*p))] }
	return perfStats{n: n, failed: int(failed.Load()), p50: q(0.50), p95: q(0.95), p99: q(0.99), max: lat[n-1],
		elapsed: el, perSecond: float64(n) / el.Seconds(), firstFailure: first}
}

func checkPerf(t *kit.T, what string, s perfStats, p95 time.Duration) {
	t.Logf("%s: %s", what, s)
	t.Check(s.failed == 0, "%s: %d requests failed (first: %s)", what, s.failed, s.firstFailure)
	t.Check(s.p95 < p95, "%s: p95 %s is over %s", what, s.p95, p95)
}

func perfCases() []kit.Case {
	pdp, pip, ev := kit.TargetPDP, kit.TargetPIP, kit.TargetEvents
	return []kit.Case{
		{ID: "T-PERF-02", Title: "판단 동시 처리 (8개 동시, 400회: p50·p95·p99·초당 처리량)", Target: pdp,
			Refs: []string{"D40", "EX-02", "RT-30"}, Run: func(t *kit.T) {
				s := perfRun(t, pdp, 400, 8, http.StatusOK, func(i int) kit.Req {
					r := minimalRequest()
					r["context"].(map[string]any)["session_id"] = fmt.Sprintf("s-perf-%d", i%50)
					return kit.Req{Method: http.MethodPost, Path: "/access/v1/evaluation", Body: r}
				})
				checkPerf(t, "F1 단건 동시 8", s, 200*time.Millisecond)
			}},
		{ID: "T-PERF-03", Title: "다건 판단 처리시간 (10건 묶음 100회 순차)", Target: pdp,
			Refs: []string{"D40", "EX-02", "AuthZEN 7", "RT-30"}, Run: func(t *kit.T) {
				base := minimalRequest()
				evs := []any{}
				for k := 0; k < 10; k++ {
					evs = append(evs, map[string]any{"resource": map[string]any{"type": "web_page", "id": fmt.Sprintf("/perf/%d", k)}})
				}
				body := map[string]any{"subject": base["subject"], "action": base["action"], "context": base["context"], "evaluations": evs}
				s := perfRun(t, pdp, 100, 1, http.StatusOK, func(int) kit.Req {
					return kit.Req{Method: http.MethodPost, Path: "/access/v1/evaluations", Body: body}
				})
				checkPerf(t, "F1 다건 10건", s, 300*time.Millisecond)
			}},
		{ID: "T-PERF-04", Title: "속성 조회 처리시간 (F2, 4개 동시 400회)", Target: pip,
			Refs: []string{"D40", "EX-02", "ZT-PIP-01", "RT-30"}, Run: func(t *kit.T) {
				s := perfRun(t, pip, 400, 4, http.StatusOK, func(i int) kit.Req {
					return kit.Req{Method: http.MethodPost, Path: "/pip/v1/attributes", Body: map[string]any{
						"entities": []any{map[string]any{"type": "user", "id": fmt.Sprintf("u-perf-%d", i%20)}},
						"names":    []any{"risk.score", "device.posture"}}}
				})
				checkPerf(t, "F2 조회 동시 4", s, 100*time.Millisecond)
			}},
		{ID: "T-PERF-05", Title: "이벤트 접수 처리량 (F3, 50건 묶음 40회, 2개 동시)", Target: ev,
			Refs: []string{"D40", "EX-02", "ZT-EVT-01", "RT-30"}, Run: func(t *kit.T) {
				s := perfRun(t, ev, 40, 2, http.StatusOK, func(int) kit.Req {
					batch := make([]any, 50)
					for k := range batch {
						batch[k] = decisionEvent()
					}
					return kit.Req{Method: http.MethodPost, Path: "/events/v1", Body: batch, ContentType: "application/cloudevents-batch+json"}
				})
				checkPerf(t, "F3 묶음 50건", s, time.Second)
				t.Logf("이벤트 초당 %.0f건", s.perSecond*50)
			}},
	}
}
