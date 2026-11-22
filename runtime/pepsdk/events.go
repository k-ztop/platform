// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-22
// Purpose: Sends enforcement events (F3) for the decisions an application PEP used, in the background.

package pepsdk

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Events sends kr.ztop.enforcement.v1 (F3, RT-17) for every decision the application got from
// Evaluate or Evaluations - the same event the PEP Agent publishes for the decisions it passes
// on: mode online (the PDP answered), cache (the SDK cache) or offline (failsafe). Batches go
// to ztop-events (POST <URL>/events/v1, application/cloudevents-batch+json) with the PEP
// certificate in the background; a full queue or three failed tries drop events (counted in
// Dropped), the application is never slowed down. (안)
type Events struct {
	URL     string       // the tenant's ztop-events base URL, e.g. https://127.0.0.1:8183
	Tenant  string       // tenant id (tenantid, data.tenant_id)
	PepID   string       // the registered PEP id (pepid)
	PepType string       // pep.v1 PepType, e.g. app (default)
	HTTP    *http.Client // with the PEP certificate (mTLS); nil = the Client's HTTP
	// SkipOnline leaves out decisions the PDP answered: set it when Config.PDP is the local PEP
	// Agent, which publishes those itself (cache and failsafe decisions of the SDK still go).
	SkipOnline bool

	once    sync.Once
	queue   chan map[string]any
	flushes chan chan struct{}
	seq     atomic.Uint64
	dropped atomic.Uint64
}

// Dropped counts the events that were not delivered.
func (e *Events) Dropped() uint64 { return e.dropped.Load() }

func (e *Events) start(client *http.Client) {
	e.once.Do(func() {
		if e.HTTP == nil {
			e.HTTP = client
		}
		if e.PepType == "" {
			e.PepType = "app"
		}
		e.queue = make(chan map[string]any, 4096)
		e.flushes = make(chan chan struct{})
		go e.loop()
	})
}

// enforced queues the event of one decision; it never blocks.
func (e *Events) enforced(req Request, d Decision) {
	if d.Source == "online" && e.SkipOnline {
		return
	}
	outcome, severity := "allow", "info"
	if !d.Decision {
		outcome, severity = "deny", "low"
	}
	reasons := append([]string{}, d.Context.ReasonCodes...)
	applied := []string{}
	if d.Decision {
		for _, o := range d.Context.Obligations {
			applied = append(applied, o.Type)
		}
	}
	mode := d.Source
	if mode == "" {
		mode = "online"
	}
	data := map[string]any{
		"tenant_id": e.Tenant, "actor": map[string]any{"type": req.Subject.Type, "id": req.Subject.ID},
		"target": map[string]any{"type": req.Resource.Type, "id": req.Resource.ID}, "action": req.Action.Name,
		"outcome": outcome, "reason_codes": reasons, "severity": severity, "pep_type": e.PepType,
		"obligations_applied": applied, "result": "enforced", "mode": mode,
	}
	if g, _ := req.Resource.Properties["n2sf_grade"].(string); g == "O" || g == "S" || g == "C" {
		data["n2sf_grade"] = g
	}
	ev := map[string]any{
		"specversion": "1.0", "id": uuid7(), "source": "/ztop/" + e.Tenant + "/pep-sdk/" + e.PepID,
		"type": "kr.ztop.enforcement.v1", "time": time.Now().UTC().Format(time.RFC3339Nano), "datacontenttype": "application/json",
		"dataschema": "https://github.com/k-ztop/spec/blob/main/events/enforcement.v1.schema.json",
		"tenantid":   e.Tenant, "sequence": fmt.Sprintf("%020d", e.seq.Add(1)), "data": data, "pepid": e.PepID, "subject": req.Resource.ID,
	}
	if d.Context.DecisionID != "" {
		ev["decisionid"] = d.Context.DecisionID
	}
	if s, _ := req.Context["session_id"].(string); s != "" {
		ev["sessionid"] = s
	}
	select {
	case e.queue <- ev:
	default:
		e.dropped.Add(1)
	}
}

// Flush sends what is queued now and waits for it (or ctx), e.g. before the application exits.
func (e *Events) Flush(ctx context.Context) {
	if e.flushes == nil {
		return
	}
	done := make(chan struct{})
	select {
	case e.flushes <- done:
	case <-ctx.Done():
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// loop sends what is queued every second or every 100 events.
func (e *Events) loop() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var batch []map[string]any
	flush := func() {
		if len(batch) > 0 {
			e.send(batch)
			batch = nil
		}
	}
	for {
		select {
		case ev := <-e.queue:
			batch = append(batch, ev)
			if len(batch) >= 100 {
				flush()
			}
		case <-tick.C:
			flush()
		case done := <-e.flushes:
			for more := true; more; {
				select {
				case ev := <-e.queue:
					batch = append(batch, ev)
				default:
					more = false
				}
			}
			flush()
			close(done)
		}
	}
}

func (e *Events) send(batch []map[string]any) {
	body, err := json.Marshal(batch)
	if err != nil {
		e.dropped.Add(uint64(len(batch)))
		return
	}
	for try := 0; try < 3; try++ {
		if e.post(body) {
			return
		}
		time.Sleep(time.Duration(try+1) * 200 * time.Millisecond)
	}
	e.dropped.Add(uint64(len(batch)))
}

func (e *Events) post(body []byte) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(e.URL, "/")+"/events/v1", bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/cloudevents-batch+json")
	res, err := e.HTTP.Do(req) //nolint:gosec // the events URL is the application's configuration
	if err != nil {
		return false
	}
	_ = res.Body.Close()
	return res.StatusCode == http.StatusOK
}

// uuid7 is a UUIDv7 (D35): 48-bit milliseconds, version and variant, random rest.
func uuid7() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	var ms [8]byte
	binary.BigEndian.PutUint64(ms[:], uint64(time.Now().UnixMilli())) //nolint:gosec // UnixMilli is positive
	copy(b[0:6], ms[2:8])
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
