// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: Baseline measurement of the PCH policy context API: ContextQuery, durable ingest and PDP decision latency at a fixed rate.

// Command ztop-pch-bench measures the PCH (ztop-pip /context/v1) at a fixed request rate, the
// conditions of the PCH acceptance tests 5 (ContextQuery, single durable ingest):
//
//	query   POST /context/v1/query with -entities entities x -attributes attributes per request
//	        (a K-ZTOP component certificate, like the PDP's)
//	ingest  POST /context/v1/observations, one observation of about -size bytes per request, each
//	        committed to the database before the answer (a sender certificate of -source)
//	seed    one observation per entity, to warm the store before query
//	decide  POST /access/v1/evaluation to the PDP with the F1 request of -request (a PEP
//	        certificate): the decision latency with whatever attribute source the PDP reads
//	        (F2 or the PCH policy context query), counted by outcome and first reason code
//
// The load is open: request i is due at start + i/rate whether or not earlier answers came back,
// so a slow server shows as latency instead of a lower rate (no coordinated omission). Latency is
// counted from the due time; the time from sending is reported too. The tool prints measured
// values with their conditions only: it does not judge them against a target.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	if len(os.Args) < 2 || !slices.Contains([]string{"query", "ingest", "seed", "decide"}, os.Args[1]) {
		fmt.Fprintln(os.Stderr, "usage: ztop-pch-bench query|ingest|seed|decide [flags] (-h for flags)")
		os.Exit(2)
	}
	if err := run(context.Background(), os.Args[1], os.Args[2:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// config is one run.
type config struct {
	Mode        string        `json:"mode"`
	URL         string        `json:"url"`
	Tenant      string        `json:"tenant"`
	Rate        float64       `json:"rate_per_second"`
	Duration    time.Duration `json:"-"`
	Warmup      time.Duration `json:"-"`
	DurationS   float64       `json:"duration_seconds"`
	WarmupS     float64       `json:"warmup_seconds"`
	EntityType  string        `json:"entity_type"`
	EntityIDs   []string      `json:"-"`
	Entities    int           `json:"entities"`
	PerRequest  int           `json:"entities_per_request,omitempty"`
	Attributes  []string      `json:"attributes,omitempty"`
	Source      string        `json:"source,omitempty"`
	Attribute   string        `json:"attribute,omitempty"`
	Size        int           `json:"observation_bytes,omitempty"`
	MaxInflight int           `json:"max_inflight"`
	Conns       int           `json:"connections"`
	RunID       string        `json:"run_id"`
	Epoch       int64         `json:"source_epoch,omitempty"`
	// Request is the F1 request of decide; each one gets context.session_id bench-s-<i % 50>.
	Request map[string]any `json:"request,omitempty"`
}

func run(ctx context.Context, mode string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	url := fs.String("url", "https://127.0.0.1:8182", "PCH base URL (ztop-pip); decide: the PDP, e.g. https://127.0.0.1:8181")
	tenant := fs.String("tenant", "default", "tenant id")
	cert := fs.String("cert", "", "client certificate (PEM): a K-ZTOP component for query, a sender of -source for ingest and seed")
	key := fs.String("key", "", "its key (PEM)")
	ca := fs.String("ca", "", "CA of the PCH server certificate (PEM)")
	rate := fs.Float64("rate", 1000, "requests per second (open load)")
	dur := fs.Duration("duration", 30*time.Second, "measured time")
	warm := fs.Duration("warmup", 5*time.Second, "load before the measured time, not counted")
	etype := fs.String("entity-type", "user", "entity type")
	prefix := fs.String("entity-prefix", "u-bench-", "entity ids are <prefix><n>")
	count := fs.Int("entity-count", 10, "number of entities (query: all of them in each request)")
	ids := fs.String("entity-ids", "", "comma-separated entity ids instead of -entity-prefix and -entity-count")
	attrs := fs.String("attributes", "risk.score", "query: comma-separated attribute names asked for each entity")
	source := fs.String("source", "", "ingest, seed: Source id the certificate may send as")
	attr := fs.String("attribute", "risk.score", "ingest, seed: attribute written (a risk.v1 value)")
	size := fs.Int("size", 1024, "ingest: observation size in bytes (padded with evidence references)")
	inflight := fs.Int("max-inflight", 4096, "most requests waiting for an answer; due requests beyond it count as errors")
	conns := fs.Int("connections", 64, "most connections to the PCH")
	reqFile := fs.String("request", "", "decide: file holding the F1 request (JSON)")
	jsonOut := fs.Bool("json", false, "print the result as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c := config{Mode: mode, URL: strings.TrimRight(*url, "/"), Tenant: *tenant, Rate: *rate, Duration: *dur, Warmup: *warm,
		EntityType: *etype, Entities: *count, Source: *source, Attribute: *attr, Size: *size, MaxInflight: *inflight, Conns: *conns,
		RunID: fmt.Sprintf("%x", time.Now().UnixNano()), Epoch: time.Now().Unix()}
	for i := 0; i < *count && *ids == ""; i++ {
		c.EntityIDs = append(c.EntityIDs, fmt.Sprintf("%s%d", *prefix, i))
	}
	for _, id := range strings.Split(*ids, ",") {
		if id = strings.TrimSpace(id); id != "" {
			c.EntityIDs = append(c.EntityIDs, id)
		}
	}
	c.Entities = len(c.EntityIDs)
	switch mode {
	case "query":
		c.PerRequest = *count
		for _, a := range strings.Split(*attrs, ",") {
			if a = strings.TrimSpace(a); a != "" {
				c.Attributes = append(c.Attributes, a)
			}
		}
		c.Size, c.Source, c.Attribute = 0, "", ""
	case "ingest", "seed":
		if c.Source == "" {
			return errors.New("-source is required")
		}
		if mode == "seed" {
			c.Rate, c.Warmup, c.Duration, c.Size = 50, 0, 0, 0
		}
	case "decide":
		b, err := os.ReadFile(*reqFile) //nolint:gosec // operator's file
		if err == nil {
			err = json.Unmarshal(b, &c.Request)
		}
		if err != nil {
			return fmt.Errorf("-request: %w", err)
		}
		c.EntityType, c.EntityIDs, c.Entities, c.Size, c.Source, c.Attribute = "", nil, 1, 0, "", ""
	}
	if c.Rate <= 0 || c.Entities <= 0 {
		return errors.New("-rate and -entity-count must be positive")
	}
	hc, err := client(*cert, *key, *ca, c.Conns)
	if err != nil {
		return err
	}
	if mode == "seed" {
		return seed(ctx, hc, c, out)
	}
	c.DurationS, c.WarmupS = c.Duration.Seconds(), c.Warmup.Seconds()
	res := load(ctx, c, hc.Do, request(c))
	return report(out, c, res, *jsonOut)
}

func client(cert, key, ca string, conns int) (*http.Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca != "" {
		pem, err := os.ReadFile(ca) //nolint:gosec // operator's file
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("no certificate in -ca")
		}
		tc.RootCAs = pool
	}
	if cert != "" {
		kp, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return nil, err
		}
		tc.Certificates = []tls.Certificate{kp}
	}
	tr := &http.Transport{TLSClientConfig: tc, MaxConnsPerHost: conns, MaxIdleConnsPerHost: conns, IdleConnTimeout: time.Minute, ForceAttemptHTTP2: true}
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}, nil
}

// request returns the builder of request i of a run.
func request(c config) func(i int, now time.Time) (*http.Request, error) {
	switch c.Mode {
	case "query":
		ents := make([]any, 0, len(c.EntityIDs))
		for _, id := range c.EntityIDs {
			ents = append(ents, map[string]any{"type": c.EntityType, "id": id})
		}
		attrs := make([]any, 0, len(c.Attributes))
		for _, a := range c.Attributes {
			attrs = append(attrs, map[string]any{"name": a})
		}
		body, _ := json.Marshal(map[string]any{"schema_version": "1.0", "tenant_id": c.Tenant, "entities": ents, "attributes": attrs, "consistency": "snapshot"})
		return func(int, time.Time) (*http.Request, error) {
			return newPost(c.URL+"/context/v1/query", body)
		}
	case "decide":
		// the bodies differ only by the session id: built once
		bodies := make([][]byte, 50)
		for k := range bodies {
			r := maps.Clone(c.Request)
			cx := map[string]any{}
			if old, ok := c.Request["context"].(map[string]any); ok {
				cx = maps.Clone(old)
			}
			cx["session_id"] = fmt.Sprintf("bench-s-%d", k)
			r["context"] = cx
			bodies[k], _ = json.Marshal(r)
		}
		return func(i int, _ time.Time) (*http.Request, error) {
			return newPost(c.URL+"/access/v1/evaluation", bodies[i%len(bodies)])
		}
	default:
		return func(i int, now time.Time) (*http.Request, error) {
			body := observation(c, i, now)
			return newPost(c.URL+"/context/v1/observations", body)
		}
	}
}

func newPost(url string, body []byte) (*http.Request, error) {
	r, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body)) //nolint:noctx // the client timeout bounds it
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/json")
	return r, nil
}

// observation is a risk.v1 observation of entity i % n, padded to about c.Size bytes with
// evidence references; its event_id is unique in the run and its sequence grows, so each one
// commits a new value. Scores stay low and expire in 5
// minutes: the bench entities are not real users.
func observation(c config, i int, now time.Time) []byte {
	now = now.UTC().Truncate(time.Second)
	m := map[string]any{
		"schema_version": "1.0", "event_id": fmt.Sprintf("bench-%s-%d", c.RunID, i), "tenant_id": c.Tenant, "source_id": c.Source,
		"entity": map[string]any{"type": c.EntityType, "id": c.EntityIDs[i%len(c.EntityIDs)]}, "attribute": c.Attribute,
		"value":       map[string]any{"score": i % 30, "source": c.Source, "ttl": 300, "model_version": "bench-1"},
		"observed_at": now.Format(time.RFC3339), "expires_at": now.Add(5 * time.Minute).Format(time.RFC3339),
		"quality":    map[string]any{"status": "complete", "confidence": 0.9},
		"provenance": map[string]any{"producer": "ztop-pch-bench", "schema_ref": "kr.ztop.attribute.risk_score.1", "mapping_version": "1", "model_version": "bench-1", "evidence_refs": []string{"bench-evidence-0"}},
		// each observation newer than the one before: every one commits a new value (not superseded)
		"source_epoch": c.Epoch, "sequence": i + 1,
	}
	b, _ := json.Marshal(m)
	refs := []string{"bench-evidence-0"}
	for n := 1; len(b) < c.Size; n++ {
		refs = append(refs, fmt.Sprintf("bench-evidence-%d-%s", n, strings.Repeat("x", 24)))
		m["provenance"].(map[string]any)["evidence_refs"] = refs
		b, _ = json.Marshal(m)
	}
	return b
}

// result of the measured part of a run.
type result struct {
	Sent      int            `json:"sent"`
	States    map[string]int `json:"receipt_states,omitempty"`
	Outcomes  map[string]int `json:"outcomes,omitempty"` // decide: permit, or deny:<first reason code>
	NoContext int            `json:"no_context"`         // decide: answers without context_snapshot_id
	OK        int            `json:"ok"`
	Errors    map[string]int `json:"errors"`
	FirstErr  string         `json:"first_error,omitempty"`
	Achieved  float64        `json:"achieved_per_second"`
	Latency   quantiles      `json:"latency_from_due_ms"`
	Service   quantiles      `json:"latency_from_send_ms"`
	BodyBytes int            `json:"request_bytes"`
}

type quantiles struct {
	P50, P95, P99, Max, Mean float64
}

func (q quantiles) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]float64{"p50": q.P50, "p95": q.P95, "p99": q.P99, "max": q.Max, "mean": q.Mean})
}

// load runs the warm-up and the measured time at c.Rate; do is the HTTP call (a client's Do).
func load(ctx context.Context, c config, do func(*http.Request) (*http.Response, error), build func(int, time.Time) (*http.Request, error)) result {
	total := int((c.Warmup + c.Duration).Seconds() * c.Rate)
	first := int(c.Warmup.Seconds() * c.Rate)
	type sample struct {
		due, sent, done time.Time
		status          int
		err             string
		bytes           int
		state           string // receipt state (ingest), outcome (decide)
		noContext       bool   // decide: no context_snapshot_id (F2, or the policy context query failed)
	}
	samples := make([]sample, total)
	var inflight atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < total; i++ {
		due := start.Add(time.Duration(float64(i) / c.Rate * float64(time.Second)))
		if d := time.Until(due); d > 0 {
			select {
			case <-ctx.Done():
				total = i
			case <-time.After(d):
			}
		}
		if ctx.Err() != nil {
			total = i
			break
		}
		if inflight.Load() >= int64(c.MaxInflight) {
			samples[i] = sample{due: due, sent: time.Now(), done: time.Now(), err: "client_overloaded"}
			continue
		}
		inflight.Add(1)
		wg.Add(1)
		go func(i int, due time.Time) {
			defer wg.Done()
			defer inflight.Add(-1)
			s := sample{due: due, sent: time.Now()}
			req, err := build(i, s.sent)
			if err == nil {
				s.bytes = int(req.ContentLength)
				var res *http.Response
				res, err = do(req)
				if err == nil {
					var rc struct {
						State    string `json:"state"`
						Decision bool   `json:"decision"`
						Context  struct {
							ReasonCodes []string `json:"reason_codes"`
							Snapshot    string   `json:"context_snapshot_id"`
						} `json:"context"`
					}
					b, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
					_ = res.Body.Close()
					s.status = res.StatusCode
					if c.Mode != "query" && json.Unmarshal(b, &rc) == nil {
						s.state = rc.State
						if c.Mode == "decide" {
							s.state = outcome(rc.Decision, rc.Context.ReasonCodes)
							s.noContext = rc.Context.Snapshot == ""
						}
					}
				}
			}
			if err != nil {
				s.err = "transport: " + err.Error()
			}
			s.done = time.Now()
			samples[i] = s
		}(i, due)
	}
	wg.Wait()
	want := http.StatusOK
	if c.Mode == "ingest" {
		want = http.StatusAccepted
	}
	r := result{Errors: map[string]int{}}
	var lat, svc []float64
	var lastDone time.Time
	firstDue := start.Add(c.Warmup)
	for i := first; i < total; i++ {
		s := samples[i]
		r.Sent++
		if s.bytes > r.BodyBytes {
			r.BodyBytes = s.bytes
		}
		switch {
		case s.err != "":
			key := s.err
			if strings.HasPrefix(key, "transport") {
				key = "transport"
			}
			r.Errors[key]++
			if r.FirstErr == "" {
				r.FirstErr = s.err
			}
			continue
		case s.status != want:
			r.Errors[fmt.Sprintf("status_%d", s.status)]++
			if r.FirstErr == "" {
				r.FirstErr = fmt.Sprintf("status %d", s.status)
			}
			continue
		}
		r.OK++
		switch {
		case c.Mode == "decide":
			if r.Outcomes == nil {
				r.Outcomes = map[string]int{}
			}
			r.Outcomes[s.state]++
			if s.noContext {
				r.NoContext++
			}
		case s.state != "":
			if r.States == nil {
				r.States = map[string]int{}
			}
			r.States[s.state]++
		}
		lat = append(lat, ms(s.done.Sub(s.due)))
		svc = append(svc, ms(s.done.Sub(s.sent)))
		if s.done.After(lastDone) {
			lastDone = s.done
		}
	}
	if el := lastDone.Sub(firstDue).Seconds(); el > 0 {
		r.Achieved = float64(r.OK) / el
	}
	r.Latency, r.Service = quantilesOf(lat), quantilesOf(svc)
	return r
}

// outcome names a decision: permit, or deny:<first reason code>.
func outcome(allow bool, reasons []string) string {
	switch {
	case allow:
		return "permit"
	case len(reasons) > 0:
		return "deny:" + reasons[0]
	}
	return "deny"
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func quantilesOf(v []float64) quantiles {
	if len(v) == 0 {
		return quantiles{}
	}
	slices.Sort(v)
	q := func(p float64) float64 { return v[min(len(v)-1, int(float64(len(v))*p))] }
	sum := 0.0
	for _, x := range v {
		sum += x
	}
	return quantiles{P50: q(0.50), P95: q(0.95), P99: q(0.99), Max: v[len(v)-1], Mean: sum / float64(len(v))}
}

// seed commits one observation per entity (the warm store of the query conditions).
func seed(ctx context.Context, hc *http.Client, c config, out io.Writer) error {
	build := request(c)
	ok := 0
	for i := range c.EntityIDs {
		req, err := build(i, time.Now())
		if err != nil {
			return err
		}
		res, err := hc.Do(req.WithContext(ctx))
		if err != nil {
			return err
		}
		b, _ := io.ReadAll(io.LimitReader(res.Body, 512))
		_ = res.Body.Close()
		if res.StatusCode != http.StatusAccepted {
			return fmt.Errorf("%s: status %d: %s", c.EntityIDs[i], res.StatusCode, b)
		}
		ok++
	}
	fmt.Fprintf(out, "seed: %d개 대상에 %s 관측 커밋 (5분 뒤 만료)\n", ok, c.Attribute)
	return nil
}

func report(out io.Writer, c config, r result, asJSON bool) error {
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"conditions": c, "result": r, "measured_at": time.Now().UTC().Format(time.RFC3339)})
	}
	fmt.Fprintf(out, "측정값 (목표 판정 아님)\n")
	switch c.Mode {
	case "decide":
		fmt.Fprintf(out, "  조건: F1 판단(PDP), 요청 %d바이트, 초당 %.0f건, 측정 %s(예열 %s), 연결 최대 %d\n", r.BodyBytes, c.Rate, c.Duration, c.Warmup, c.Conns)
	case "query":
		fmt.Fprintf(out, "  조건: ContextQuery, 요청마다 %d대상 x %d속성 %v, 초당 %.0f건, 측정 %s(예열 %s), 연결 최대 %d\n",
			c.PerRequest, len(c.Attributes), c.Attributes, c.Rate, c.Duration, c.Warmup, c.Conns)
	default:
		fmt.Fprintf(out, "  조건: 단건 durable ingest, Source %s, 관측 %d바이트, 대상 %d개 순환, 초당 %.0f건, 측정 %s(예열 %s), 연결 최대 %d\n",
			c.Source, r.BodyBytes, c.Entities, c.Rate, c.Duration, c.Warmup, c.Conns)
	}
	fmt.Fprintf(out, "  보냄 %d, 성공 %d, 실패 %v (첫 실패: %s), 달성 초당 %.0f건\n", r.Sent, r.OK, r.Errors, r.FirstErr, r.Achieved)
	if len(r.States) > 0 {
		fmt.Fprintf(out, "  receipt 상태: %v\n", r.States)
	}
	if len(r.Outcomes) > 0 {
		fmt.Fprintf(out, "  판단: %v, 문맥 없이 판단(context_snapshot_id 없음: F2 모드이거나 PCH 조회 실패) %d\n", r.Outcomes, r.NoContext)
	}
	fmt.Fprintf(out, "  지연(예정 시각부터) ms: p50 %.2f, p95 %.2f, p99 %.2f, 최대 %.2f, 평균 %.2f\n", r.Latency.P50, r.Latency.P95, r.Latency.P99, r.Latency.Max, r.Latency.Mean)
	fmt.Fprintf(out, "  응답 시간(보낸 때부터) ms: p50 %.2f, p95 %.2f, p99 %.2f, 최대 %.2f\n", r.Service.P50, r.Service.P95, r.Service.P99, r.Service.Max)
	return nil
}
