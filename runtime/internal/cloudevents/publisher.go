// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Builds CloudEvents and publishes them in batches to ztop-events.

// Package cloudevents builds K-ZTOP CloudEvents (basic design 5.1) and publishes them to
// ztop-events over F3 (POST /events/v1, application/cloudevents-batch+json) in batches.
//
// Every publisher has its own source /ztop/<tenant>/<component>/<instance> and a sequence
// counter that starts at 1 for each instance start (CloudEvents Sequence extension, 20-digit
// zero padded decimal string, D60·D62). A full queue drops events and counts them instead of
// blocking a decision.
package cloudevents

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// IDBase is the prefix of dataschema URLs (D113).
const IDBase = "https://github.com/k-ztop/spec/blob/main/events/"

// Publisher sends events in the background.
type Publisher struct {
	URL      string // ztop-events base URL; "" = keep events in memory only (tests)
	HTTP     *http.Client
	Tenant   string
	Source   string
	Log      *slog.Logger
	seq      atomic.Uint64
	dropped  atomic.Uint64
	refused  atomic.Uint64 // events ztop-events took but refused (its rejected list)
	refLog   time.Time     // last warning about refused events (one every 30 s)
	refSince uint64
	queue    chan map[string]any
	done     chan struct{}
	once     sync.Once
	mu       sync.Mutex
	captured []map[string]any // when URL == ""

	spool *spool // undelivered batches (EnableSpool), nil = drop after the retries

	senders atomic.Int32 // batches sent at the same time (SetSenders); 0 or 1 = one after another

	dropRep   time.Time // last look at dropped (reportDropped, loop only)
	dropSince uint64    // dropped at that look
}

// SetSenders lets up to n batches be sent at the same time (PF-3: the PDP's decision events
// waited for one F3 round trip after another and were dropped under load before the decisions
// were). Batches may then be stored out of order; each event keeps its sequence. Call it before
// the first Publish.
func (p *Publisher) SetSenders(n int) {
	p.senders.Store(int32(min(max(n, 1), 64))) //nolint:gosec // G115: bounded to 1..64
}

// New starts a publisher for one component instance.
func New(url, tenant, component, instance string, client *http.Client, log *slog.Logger) *Publisher {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	if log == nil {
		log = slog.Default()
	}
	p := &Publisher{URL: strings.TrimRight(url, "/"), HTTP: client, Tenant: tenant,
		Source: "/ztop/" + tenant + "/" + component + "/" + instance, Log: log,
		queue: make(chan map[string]any, 4096), done: make(chan struct{})}
	go p.loop()
	return p
}

// Event builds an envelope for kr.ztop.<stream>.v1. ext holds extension attributes
// (requestid, sessionid, decisionid, policyrev, pepid, subject); empty values are left out.
func (p *Publisher) Event(stream string, data map[string]any, ext map[string]string) map[string]any {
	e := map[string]any{
		"specversion": "1.0", "id": NewUUIDv7(), "source": p.Source,
		"type": "kr.ztop." + stream + ".v1", "time": time.Now().UTC().Format(time.RFC3339Nano),
		"datacontenttype": "application/json", "dataschema": IDBase + stream + ".v1.schema.json",
		"tenantid": p.Tenant, "sequence": fmt.Sprintf("%020d", p.seq.Add(1)), "data": data,
	}
	for k, v := range ext {
		if v != "" {
			e[k] = v
		}
	}
	return e
}

// Publish queues an event. It never blocks.
func (p *Publisher) Publish(e map[string]any) {
	select {
	case p.queue <- e:
	default:
		if p.dropped.Add(1)%1000 == 1 {
			p.Log.Warn("event queue full, events dropped", "dropped", p.dropped.Load())
		}
	}
}

// DroppedEvery is how often a publisher that dropped events says how many (PF-3: the warning at
// the first drop of every thousand can be lost to the journal's rate limit under load).
var DroppedEvery = time.Minute

// reportDropped warns once per DroppedEvery with the events dropped since the last warning.
func (p *Publisher) reportDropped(now time.Time) {
	if p.dropRep.IsZero() {
		p.dropRep = now
	}
	if now.Sub(p.dropRep) < DroppedEvery {
		return
	}
	d := p.dropped.Load()
	if n := d - p.dropSince; n > 0 {
		p.Log.Warn("events dropped (queue full or F3 publish failed)", "dropped_since_last_warning", n, "dropped_total", d, "source", p.Source)
	}
	p.dropRep, p.dropSince = now, d
}

// Queued returns the number of events waiting to be sent.
func (p *Publisher) Queued() int { return len(p.queue) }

// Dropped returns the number of dropped events.
func (p *Publisher) Dropped() uint64 { return p.dropped.Load() }

// Refused returns the number of events ztop-events refused (they do not match the spec:
// envelope rules, data schema, source binding). They are not sent again.
func (p *Publisher) Refused() uint64 { return p.refused.Load() }

// Captured returns the events kept in memory when URL is empty.
func (p *Publisher) Captured() []map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]map[string]any(nil), p.captured...)
}

// Close flushes what is queued (bounded by ctx) and stops.
func (p *Publisher) Close(ctx context.Context) {
	p.once.Do(func() { close(p.queue) })
	select {
	case <-p.done:
	case <-ctx.Done():
	}
}

func (p *Publisher) loop() {
	defer close(p.done)
	const max = 200
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	var batch []map[string]any
	var inflight sync.WaitGroup
	var slots chan struct{}
	flush := func() {
		if len(batch) == 0 {
			return
		}
		b := batch
		batch = nil
		n := int(p.senders.Load())
		if n <= 1 {
			p.send(b)
			return
		}
		if slots == nil {
			slots = make(chan struct{}, n)
		}
		slots <- struct{}{} // all busy: wait here, the queue takes the rest (and drops when full)
		inflight.Go(func() {
			defer func() { <-slots }()
			p.send(b)
		})
	}
	for {
		select {
		case e, ok := <-p.queue:
			if !ok {
				flush()
				inflight.Wait()
				return
			}
			batch = append(batch, e)
			if len(batch) >= max {
				flush()
			}
		case <-tick.C:
			flush()
			p.reportDropped(time.Now())
		}
	}
}

func (p *Publisher) send(batch []map[string]any) {
	if p.URL == "" {
		p.mu.Lock()
		p.captured = append(p.captured, batch...)
		p.mu.Unlock()
		return
	}
	body, err := json.Marshal(batch)
	if err != nil {
		p.Log.Error("encode events", "err", err)
		return
	}
	for attempt := 0; attempt < 3; attempt++ {
		if p.post(body) {
			return
		}
		time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
	}
	if p.spool != nil {
		if err := p.spool.put(body, len(batch)); err == nil {
			return
		}
	}
	p.dropped.Add(uint64(len(batch)))
	p.Log.Warn("F3 publish failed, batch dropped", "events", len(batch))
}

// post sends one encoded batch; true when ztop-events took it.
func (p *Publisher) post(body []byte) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, p.URL+"/events/v1", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/cloudevents-batch+json")
	res, err := p.HTTP.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return false
	}
	// publish_events_response: a refused event comes back in rejected with its problem; it would
	// be refused again, so it is not retried - but it is counted and told (it used to vanish)
	var out struct {
		Rejected []struct {
			ID      string `json:"id"`
			Problem struct {
				Status int    `json:"status"`
				Detail string `json:"detail"`
			} `json:"problem"`
		} `json:"rejected"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&out) == nil && len(out.Rejected) > 0 {
		n := uint64(len(out.Rejected)) //nolint:gosec // G115: a slice length is never negative
		p.noteRefused(body, n, out.Rejected[0].ID, out.Rejected[0].Problem.Status, out.Rejected[0].Problem.Detail)
	}
	return true
}

// noteRefused counts refused events and warns at most every 30 s with the first one's type.
func (p *Publisher) noteRefused(body []byte, n uint64, id string, status int, detail string) {
	p.refused.Add(n)
	p.mu.Lock()
	p.refSince += n
	if time.Since(p.refLog) < 30*time.Second {
		p.mu.Unlock()
		return
	}
	since := p.refSince
	p.refLog, p.refSince = time.Now(), 0
	p.mu.Unlock()
	typ := ""
	var batch []struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}
	if json.Unmarshal(body, &batch) == nil {
		for _, e := range batch {
			if e.ID == id {
				typ = e.Type
			}
		}
	}
	if len(detail) > 300 {
		detail = detail[:300] + "…"
	}
	p.Log.Warn("F3 events refused by ztop-events (not sent again)", "refused_since_last_warning", since, "first_id", id, "first_type", typ, "status", status, "detail", detail)
}

// NewUUIDv7 returns a new UUIDv7 (D35).
func NewUUIDv7() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	ms := uint64(time.Now().UnixMilli())
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], ms)
	copy(b[:6], t[2:])
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
