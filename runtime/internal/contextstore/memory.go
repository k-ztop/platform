// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-20
// Purpose: In-memory policy context store with the same commit rules as the SQL store, for tests.

package contextstore

import (
	"bytes"
	"context"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/k-ztop/platform/runtime/internal/contextcontract"
)

// Memory is a Store in memory with exactly the rules of SQL. It is for tests and samples:
// the PCH answers /context/v1 only with a durable store (D145).
type Memory struct {
	mu       sync.Mutex
	dedupe   map[string]memDedupe // source \x00 event_id
	receipts map[string]Receipt   // receipt_id
	current  map[string]memValue  // type \x00 id \x00 name \x00 source
	revision map[string]int64     // type \x00 id
	tombs    map[string]memTomb   // as current: what was retracted or purged (PCH-T12)
	outbox   []Change
	// consumers: cursor and last contact per change consumer
	consumers map[string]memConsumer
	// Fail makes the next commit fail before anything is written (tests of D145).
	Fail error
}

type memConsumer struct {
	cursor string
	seen   time.Time
}

type memDedupe struct {
	digest  string
	receipt Receipt
}

type memValue struct {
	Value
	epoch, seq *int64
}

type memTomb struct {
	at         time.Time
	epoch, seq *int64
	cause      string
}

// NewMemory makes an empty store.
func NewMemory() *Memory {
	return &Memory{dedupe: map[string]memDedupe{}, receipts: map[string]Receipt{}, current: map[string]memValue{}, revision: map[string]int64{},
		tombs: map[string]memTomb{}, consumers: map[string]memConsumer{}}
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
		return m.withPropagation(d.receipt), true, nil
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
	} else if t, ok := m.tombs[vk]; ok && retracted(t.at, t.epoch, t.seq, o.SourceEpoch, o.Sequence, o.ObservedAt) {
		state, reason = Superseded, tombstoneReason(t.cause)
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
		r.changeID = id
	}
	r.State, r.ReasonCode, r.ContextRevision = state, reason, rev
	m.dedupe[key] = memDedupe{digest: o.Digest, receipt: r}
	m.receipts[r.ReceiptID] = r
	return m.withPropagation(r), false, nil
}

// Retract implements Store.
func (m *Memory) Retract(_ context.Context, r Retraction) ([]string, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	at := r.At
	if at.IsZero() {
		at = time.Now().UTC()
	}
	ek := r.EntityType + "\x00" + r.EntityID
	var names []string
	for k, v := range m.current {
		if v.EntityType == r.EntityType && v.EntityID == r.EntityID && v.Source == r.Source && (len(r.Names) == 0 || slices.Contains(r.Names, v.Name)) {
			m.tomb(k, memTomb{at: maxTime(at, v.ObservedAt), epoch: v.epoch, seq: v.seq, cause: CauseRetraction})
			delete(m.current, k)
			names = append(names, v.Name)
		}
	}
	for _, n := range r.Names {
		if !slices.Contains(names, n) {
			m.tomb(ek+"\x00"+n+"\x00"+r.Source, memTomb{at: at, cause: CauseRetraction})
			names = append(names, n)
		}
	}
	rev := m.revision[ek]
	if len(names) == 0 {
		return nil, rev, nil
	}
	sort.Strings(names)
	rev++
	m.revision[ek] = rev
	id := newID()
	m.outbox = append(m.outbox, Change{Cursor: id, Event: retractEvent(r, names, id, rev, time.Now().UTC())})
	return names, rev, nil
}

// Expire removes the values whose effective expiry is before cutoff, leaving their tombstones
// (what the purge of expired values does on the SQL store).
func (m *Memory) Expire(cutoff time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, v := range m.current {
		if !v.EffectiveExpiresAt.IsZero() && v.EffectiveExpiresAt.Before(cutoff) {
			m.tomb(k, memTomb{at: v.ObservedAt, epoch: v.epoch, seq: v.seq, cause: CauseExpiry})
			delete(m.current, k)
			n++
		}
	}
	return n
}

// tomb keeps the later of two tombstones of one value (caller holds mu).
func (m *Memory) tomb(k string, t memTomb) {
	if old, ok := m.tombs[k]; ok && old.at.After(t.at) {
		t.at = old.at
	}
	m.tombs[k] = t
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// withPropagation sets the receipt's propagation from the consumers' positions (caller holds mu).
func (m *Memory) withPropagation(r Receipt) Receipt {
	r.Propagation = PropagationDelivered
	if r.changeID == "" {
		return r
	}
	at := m.position(r.changeID)
	for _, c := range m.consumers {
		if time.Since(c.seen) <= ConsumerIdle && m.position(c.cursor) < at {
			r.Propagation = PropagationPending
		}
	}
	return r
}

// position is the index of a change in the stream (-1: none or unknown).
func (m *Memory) position(id string) int {
	for i, ch := range m.outbox {
		if ch.Cursor == id {
			return i
		}
	}
	return -1
}

// Advance implements Store.
func (m *Memory) Advance(_ context.Context, consumer, cursor string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.consumers[consumer]
	if m.position(cursor) > m.position(c.cursor) {
		c.cursor = cursor
	}
	c.seen = time.Now()
	m.consumers[consumer] = c
	return nil
}

// Receipt implements Store.
func (m *Memory) Receipt(_ context.Context, id string) (Receipt, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.receipts[id]
	if !ok {
		return Receipt{}, ErrNotFound
	}
	return m.withPropagation(r), nil
}

// Values implements Store.
func (m *Memory) Values(_ context.Context, typ, id string, names []string) ([]Value, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	vals, rev := m.values(typ, id, names)
	return vals, rev, nil
}

// Snapshot implements Store: every entity under one hold of the lock.
func (m *Memory) Snapshot(_ context.Context, entities []EntityKey, names []string) ([]EntityValues, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]EntityValues, 0, len(entities))
	for _, e := range entities {
		vals, rev := m.values(e.Type, e.ID, names)
		out = append(out, EntityValues{Values: vals, Revision: rev})
	}
	return out, nil
}

// values reads one entity (caller holds mu).
func (m *Memory) values(typ, id string, names []string) ([]Value, int64) {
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
	return out, m.revision[typ+"\x00"+id]
}

// Changes implements Store.
func (m *Memory) Changes(_ context.Context, after string, limit int) ([]Change, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	start := 0
	if after != "" {
		start = -1
		for i, ch := range m.outbox {
			if ch.Cursor == after {
				start = i + 1
			}
		}
		if start < 0 {
			return nil, ErrCursorExpired // it used to start again from the oldest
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
