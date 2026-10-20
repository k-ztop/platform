// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: In-memory policy context store with the same commit rules as the SQL store, for tests.

package contextstore

import (
	"bytes"
	"context"
	"sort"
	"sync"
	"time"

	"github.com/k-ztop/platform/runtime/internal/contextcontract"
)

// Memory is a Store in memory with exactly the rules of SQL. It is for tests and samples:
// the PCH answers /context/v1 only with a durable store.
type Memory struct {
	mu       sync.Mutex
	dedupe   map[string]memDedupe // source \x00 event_id
	receipts map[string]Receipt   // receipt_id
	current  map[string]memValue  // type \x00 id \x00 name \x00 source
	revision map[string]int64     // type \x00 id
	outbox   []Change
	// Fail makes the next commit fail before anything is written (tests of D145).
	Fail error
}

type memDedupe struct {
	digest  string
	receipt Receipt
}

type memValue struct {
	Value
	epoch, seq *int64
}

// NewMemory makes an empty store.
func NewMemory() *Memory {
	return &Memory{dedupe: map[string]memDedupe{}, receipts: map[string]Receipt{}, current: map[string]memValue{}, revision: map[string]int64{}}
}

// Commit implements Store.
func (m *Memory) Commit(_ context.Context, c Commit) (Receipt, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Fail != nil {
		err := m.Fail
		m.Fail = nil
		return Receipt{}, false, err
	}
	o := c.Obs
	key := o.SourceID + "\x00" + o.EventID
	if d, ok := m.dedupe[key]; ok {
		if d.digest != o.Digest {
			return Receipt{}, false, ErrIdempotencyConflict
		}
		return d.receipt, true, nil
	}
	ek := c.EntityType + "\x00" + c.EntityID
	vk := ek + "\x00" + o.Attribute + "\x00" + o.SourceID
	now := time.Now().UTC()
	r := Receipt{SchemaVersion: "1.0", ReceiptID: newID(), EventID: o.EventID, TenantID: o.TenantID, SourceID: o.SourceID,
		CommittedAt: now, Propagation: PropagationPending}
	state, reason := Committed, ""
	if old, ok := m.current[vk]; ok {
		wins, equal := newer(old.epoch, old.seq, old.ObservedAt, o.SourceEpoch, o.Sequence, o.ObservedAt)
		switch {
		case equal && !sameJSON(old.Value.Value, o.Value):
			state, reason = Superseded, "VALUE_CONFLICT"
		case wins || equal:
			state, reason = Superseded, "STALE"
		}
	}
	rev := m.revision[ek]
	if state == Committed {
		rev++
		m.revision[ek] = rev
		m.current[vk] = memValue{Value: Value{EntityType: c.EntityType, EntityID: c.EntityID, Name: o.Attribute, Source: o.SourceID,
			Value: append([]byte(nil), o.Value...), ObservedAt: o.ObservedAt, EffectiveExpiresAt: o.EffectiveExpiresAt,
			Quality: o.Quality, EvidenceRefs: o.Provenance.EvidenceRefs, Revision: rev}, epoch: o.SourceEpoch, seq: o.Sequence}
		id := newID()
		m.outbox = append(m.outbox, Change{Cursor: id, Event: changeEvent(c, id, rev, now)})
	} else {
		r.Propagation = PropagationDelivered // nothing to deliver
	}
	r.State, r.ReasonCode, r.ContextRevision = state, reason, rev
	m.dedupe[key] = memDedupe{digest: o.Digest, receipt: r}
	m.receipts[r.ReceiptID] = r
	return r, false, nil
}

// Receipt implements Store.
func (m *Memory) Receipt(_ context.Context, id string) (Receipt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.receipts[id]
	if !ok {
		return Receipt{}, ErrNotFound
	}
	return r, nil
}

// Values implements Store.
func (m *Memory) Values(_ context.Context, typ, id string, names []string) ([]Value, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	var out []Value
	for _, v := range m.current {
		if v.EntityType == typ && v.EntityID == id && (len(want) == 0 || want[v.Name]) {
			out = append(out, v.Value)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].Source < out[j].Name+out[j].Source })
	return out, m.revision[typ+"\x00"+id], nil
}

// Changes implements Store.
func (m *Memory) Changes(_ context.Context, after string, limit int) ([]Change, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	start := 0
	if after != "" {
		for i, ch := range m.outbox {
			if ch.Cursor == after {
				start = i + 1
			}
		}
	}
	var out []Change
	for _, ch := range m.outbox[start:] {
		out = append(out, ch)
		if limit > 0 && len(out) == limit {
			break
		}
	}
	return out, nil
}

// sameJSON compares two values by their RFC 8785 form (member order and spacing do not count).
func sameJSON(a, b []byte) bool {
	ca, err1 := contextcontract.Canonicalize(a)
	cb, err2 := contextcontract.Canonicalize(b)
	return err1 == nil && err2 == nil && bytes.Equal(ca, cb)
}
