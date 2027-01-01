// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Prometheus text format metrics registry for runtime components.

// Package metrics is the optional /metrics profile of the runtime: counters, gauges
// and histograms in the Prometheus text exposition format (0.0.4), without a client library.
// Off by default; a component turns it on with -metrics. Labels never carry personal data or
// identifiers - only small fixed sets (outcome, mode, stream).
package metrics

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Registry holds the metrics of one process.
type Registry struct {
	// NoClientCert: the component's TLS listener has no client CA, so the collector cannot show a
	// certificate (LocalOnly). Set it before Handler; the default asks for one over TLS.
	NoClientCert bool

	mu      sync.Mutex
	order   []string
	metrics map[string]metric
}

type metric interface {
	write(w io.Writer, name string)
}

// New returns an empty registry.
func New() *Registry { return &Registry{metrics: map[string]metric{}} }

func (r *Registry) add(name string, m metric) metric {
	r.mu.Lock()
	defer r.mu.Unlock()
	if old, ok := r.metrics[name]; ok {
		return old
	}
	r.metrics[name] = m
	r.order = append(r.order, name)
	return m
}

// labels is a sorted label set rendered as {a="x",b="y"}.
func labels(kv []string) string {
	if len(kv) == 0 {
		return ""
	}
	type p struct{ k, v string }
	ps := make([]p, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		ps = append(ps, p{kv[i], kv[i+1]})
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].k < ps[j].k })
	var b strings.Builder
	b.WriteByte('{')
	for i, x := range ps {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(x.k + `="` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(x.v) + `"`)
	}
	b.WriteByte('}')
	return b.String()
}

// Counter counts up, per label set.
type Counter struct {
	help string
	mu   sync.Mutex
	vals map[string]float64
}

// Counter registers (or returns) a counter.
func (r *Registry) Counter(name, help string) *Counter {
	return r.add(name, &Counter{help: help, vals: map[string]float64{}}).(*Counter)
}

// Inc adds one for the label pairs (k1, v1, k2, v2, …).
func (c *Counter) Inc(kv ...string) { c.Add(1, kv...) }

// Add adds n.
func (c *Counter) Add(n float64, kv ...string) {
	if c == nil {
		return
	}
	k := labels(kv)
	c.mu.Lock()
	c.vals[k] += n
	c.mu.Unlock()
}

func (c *Counter) write(w io.Writer, name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n", name, c.help, name)
	for _, k := range sortedKeys(c.vals) {
		fmt.Fprintf(w, "%s%s %s\n", name, k, num(c.vals[k]))
	}
}

// Gauge reads its value when scraped.
type Gauge struct {
	help string
	fn   func() float64
}

// Gauge registers a gauge computed by fn at scrape time.
func (r *Registry) Gauge(name, help string, fn func() float64) {
	r.add(name, &Gauge{help: help, fn: fn})
}

func (g *Gauge) write(w io.Writer, name string) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n%s %s\n", name, g.help, name, name, num(g.fn()))
}

// Histogram observes durations in seconds, per label set.
type Histogram struct {
	help    string
	buckets []float64
	mu      sync.Mutex
	series  map[string]*hseries
}

type hseries struct {
	counts []uint64
	sum    float64
	n      uint64
}

// DefaultBuckets fit decision latencies (seconds).
var DefaultBuckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1}

// Histogram registers a histogram; nil buckets = DefaultBuckets.
func (r *Registry) Histogram(name, help string, buckets []float64) *Histogram {
	if buckets == nil {
		buckets = DefaultBuckets
	}
	return r.add(name, &Histogram{help: help, buckets: buckets, series: map[string]*hseries{}}).(*Histogram)
}

// Observe records one duration.
func (h *Histogram) Observe(d time.Duration, kv ...string) {
	if h == nil {
		return
	}
	v := d.Seconds()
	k := labels(kv)
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.series[k]
	if s == nil {
		s = &hseries{counts: make([]uint64, len(h.buckets))}
		h.series[k] = s
	}
	for i, b := range h.buckets {
		if v <= b {
			s.counts[i]++
		}
	}
	s.sum += v
	s.n++
}

func (h *Histogram) write(w io.Writer, name string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s histogram\n", name, h.help, name)
	keys := make([]string, 0, len(h.series))
	for k := range h.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s := h.series[k]
		inner := strings.TrimSuffix(strings.TrimPrefix(k, "{"), "}")
		sep := ""
		if inner != "" {
			sep = ","
		}
		for i, b := range h.buckets {
			fmt.Fprintf(w, "%s_bucket{%s%sle=\"%s\"} %d\n", name, inner, sep, num(b), s.counts[i])
		}
		fmt.Fprintf(w, "%s_bucket{%s%sle=\"+Inf\"} %d\n", name, inner, sep, s.n)
		fmt.Fprintf(w, "%s_sum%s %s\n%s_count%s %d\n", name, k, num(s.sum), name, k, s.n)
	}
}

// Handler serves GET /metrics, to this server's own collector only (LocalOnly).
func (r *Registry) Handler() http.Handler {
	return LocalOnly(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		r.mu.Lock()
		names := append([]string(nil), r.order...)
		ms := make([]metric, len(names))
		for i, n := range names {
			ms[i] = r.metrics[n]
		}
		r.mu.Unlock()
		for i, n := range names {
			ms[i].write(w, n)
		}
	}), r.NoClientCert)
}

func sortedKeys(m map[string]float64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func num(f float64) string {
	if math.IsInf(f, 1) {
		return "+Inf"
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}
