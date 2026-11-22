// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Contract tests every context store must pass (memory always, PostgreSQL with ZTOP_CONTEXT_TEST_DSN).

package contextstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/internal/contextcontract"
	"github.com/k-ztop/platform/runtime/internal/db"
)

var base = time.Date(2026, 10, 20, 3, 0, 0, 0, time.UTC)

func env() contextcontract.Env {
	return contextcontract.Env{
		Now:           func() time.Time { return base.Add(10 * time.Second) },
		Tenant:        "default",
		SourceAllowed: func(string) bool { return true },
		Catalog: func(name string) (contextcontract.Attribute, bool) {
			return contextcontract.Attribute{Name: name, ValueSchema: "risk.v1", ValueType: "object", Dynamic: true, MaxTTL: time.Hour}, name == "risk.score"
		},
		DefaultAuthority: map[string]string{"user": "https://auth.example.org/realms/ztop"},
	}
}

// obs builds and validates an observation; mut changes the JSON map first.
func obs(t *testing.T, id string, score int, at time.Time, mut func(map[string]any)) *contextcontract.Valid {
	t.Helper()
	m := map[string]any{
		"schema_version": "1.0", "event_id": id, "tenant_id": "default", "source_id": "siem-virtual",
		"entity": map[string]any{"type": "user", "id": "u-1024"}, "attribute": "risk.score",
		"value":       map[string]any{"score": score, "source": "siem-virtual", "ttl": 300, "model_version": "m1"},
		"observed_at": at.Format(time.RFC3339), "expires_at": at.Add(5 * time.Minute).Format(time.RFC3339),
		"quality": map[string]any{"status": "complete", "confidence": 0.9},
		"provenance": map[string]any{"producer": "virtual-siem", "schema_ref": "kr.ztop.attribute.risk_score.1", "mapping_version": "1",
			"model_version": "m1", "evidence_refs": []string{"incident-" + id}},
	}
	if mut != nil {
		mut(m)
	}
	b, _ := json.Marshal(m)
	v, p := contextcontract.ValidateObservation(b, env())
	if p != nil {
		t.Fatalf("%s: %v", id, p)
	}
	return v
}

func commit(v *contextcontract.Valid) Commit {
	return Commit{Obs: v, EntityType: "user", EntityID: "u-1024", EventSource: "/ztop/default/pip/test"}
}

func runContract(t *testing.T, newStore func(t *testing.T) Store) {
	ctx := context.Background()

	t.Run("commit, change event, values", func(t *testing.T) {
		s := newStore(t)
		r, replayed, err := s.Commit(ctx, commit(obs(t, "e1", 50, base, nil)))
		if err != nil || replayed || r.State != Committed || r.ContextRevision != 1 || r.Propagation != PropagationDelivered {
			t.Fatalf("first commit: %+v %v %v", r, replayed, err)
		}
		vals, rev, err := s.Values(ctx, "user", "u-1024", []string{"risk.score"})
		if err != nil || rev != 1 || len(vals) != 1 || vals[0].Quality.Status != "complete" || vals[0].Revision != 1 || len(vals[0].EvidenceRefs) != 1 {
			t.Fatalf("values: %+v %d %v", vals, rev, err)
		}
		chs, err := s.Changes(ctx, "", 0)
		if err != nil || len(chs) != 1 {
			t.Fatalf("changes: %d %v", len(chs), err)
		}
		var ev map[string]any
		_ = json.Unmarshal(chs[0].Event, &ev)
		data, _ := ev["data"].(map[string]any)
		if ev["type"] != "kr.ztop.context.v1" || data["context_revision"] != float64(1) || data["origin_event_id"] != "e1" {
			t.Fatalf("event %s", chs[0].Event)
		}
		got, err := s.Receipt(ctx, r.ReceiptID)
		if err != nil || got.ReceiptID != r.ReceiptID {
			t.Fatalf("receipt lookup: %+v %v", got, err)
		}
	})

	t.Run("T02 same body in another member order is a replay", func(t *testing.T) {
		s := newStore(t)
		first, _, _ := s.Commit(ctx, commit(obs(t, "e1", 50, base, nil)))
		again := obs(t, "e1", 50, base, func(m map[string]any) { m["quality"] = map[string]any{"confidence": 0.9, "status": "complete"} })
		r, replayed, err := s.Commit(ctx, commit(again))
		if err != nil || !replayed || r.ReceiptID != first.ReceiptID {
			t.Fatalf("replay: %+v %v %v", r, replayed, err)
		}
		if chs, _ := s.Changes(ctx, "", 0); len(chs) != 1 {
			t.Fatalf("replay made %d change events", len(chs))
		}
	})

	t.Run("T03 same id, other score: conflict, first value kept", func(t *testing.T) {
		s := newStore(t)
		if _, _, err := s.Commit(ctx, commit(obs(t, "e1", 50, base, nil))); err != nil {
			t.Fatal(err)
		}
		_, _, err := s.Commit(ctx, commit(obs(t, "e1", 90, base, nil)))
		if !errors.Is(err, ErrIdempotencyConflict) {
			t.Fatalf("want conflict, got %v", err)
		}
		vals, _, err := s.Values(ctx, "user", "u-1024", nil)
		if err != nil || len(vals) != 1 || !jsonHas(vals[0].Value, `"score":50`) {
			t.Fatalf("value changed: %+v %v", vals, err)
		}
	})

	t.Run("T07 older observation is superseded", func(t *testing.T) {
		s := newStore(t)
		_, _, _ = s.Commit(ctx, commit(obs(t, "e2", 90, base, nil)))
		r, _, err := s.Commit(ctx, commit(obs(t, "e1", 50, base.Add(-time.Minute), nil)))
		if err != nil || r.State != Superseded || r.ReasonCode != "STALE" || r.ContextRevision != 1 {
			t.Fatalf("older: %+v %v", r, err)
		}
		vals, _, err := s.Values(ctx, "user", "u-1024", nil)
		if err != nil || len(vals) != 1 || !jsonHas(vals[0].Value, `"score":90`) {
			t.Fatalf("older overwrote newer: %+v %v", vals, err)
		}
	})

	t.Run("T08 same time, other value, no sequence: conflict kept apart", func(t *testing.T) {
		s := newStore(t)
		_, _, _ = s.Commit(ctx, commit(obs(t, "e1", 50, base, nil)))
		r, _, err := s.Commit(ctx, commit(obs(t, "e2", 60, base, nil)))
		if err != nil || r.State != Superseded || r.ReasonCode != "VALUE_CONFLICT" {
			t.Fatalf("same time: %+v %v", r, err)
		}
	})

	t.Run("sequence wins over observed_at; lower sequence superseded", func(t *testing.T) {
		s := newStore(t)
		seq := func(n int) func(map[string]any) {
			return func(m map[string]any) { m["source_epoch"] = 1; m["sequence"] = n }
		}
		_, _, _ = s.Commit(ctx, commit(obs(t, "e1", 50, base, seq(10))))
		r, _, _ := s.Commit(ctx, commit(obs(t, "e2", 60, base.Add(-time.Second), seq(11)))) // clock behind, sequence ahead
		if r.State != Committed || r.ContextRevision != 2 {
			t.Fatalf("higher sequence: %+v", r)
		}
		r, _, _ = s.Commit(ctx, commit(obs(t, "e3", 70, base.Add(time.Second), seq(9))))
		if r.State != Superseded {
			t.Fatalf("lower sequence: %+v", r)
		}
	})

	t.Run("T01 the same observation twice at once commits once", func(t *testing.T) {
		s := newStore(t)
		v := obs(t, "e1", 50, base, nil)
		var wg sync.WaitGroup
		var mu sync.Mutex
		committed, replayed := 0, 0
		for range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, rep, err := s.Commit(ctx, commit(v))
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err != nil:
					t.Error(err)
				case rep:
					replayed++
				case r.State == Committed:
					committed++
				}
			}()
		}
		wg.Wait()
		if committed != 1 || replayed != 7 {
			t.Fatalf("committed %d, replayed %d", committed, replayed)
		}
		if chs, _ := s.Changes(ctx, "", 0); len(chs) != 1 {
			t.Fatalf("%d change events", len(chs))
		}
	})

	t.Run("snapshot of several entities, in order", func(t *testing.T) {
		s := newStore(t)
		_, _, _ = s.Commit(ctx, commit(obs(t, "e1", 50, base, nil)))
		other := commit(obs(t, "e2", 80, base, nil))
		other.EntityID = "u-2048"
		_, _, _ = s.Commit(ctx, other)
		l, err := s.Snapshot(ctx, []EntityKey{{"user", "u-2048"}, {"user", "u-none"}, {"user", "u-1024"}}, []string{"risk.score"})
		if err != nil || len(l) != 3 || l[0].Revision != 1 || len(l[0].Values) != 1 || !jsonHas(l[0].Values[0].Value, `"score":80`) ||
			l[1].Revision != 0 || len(l[1].Values) != 0 || l[2].Revision != 1 || !jsonHas(l[2].Values[0].Value, `"score":50`) {
			t.Fatalf("snapshot: %+v %v", l, err)
		}
	})

	t.Run("snapshot never mixes two states of the store", func(t *testing.T) {
		// A writer commits u-a then u-b, again and again: in any one state of the store u-a's
		// revision is u-b's or one more. Reading the entities one after another (b first) can
		// see b ahead of a; one snapshot never does.
		s := newStore(t)
		const n = 40
		done := make(chan struct{})
		go func() {
			defer close(done)
			for i := range n {
				at := base.Add(time.Duration(i-n) * time.Second)
				for _, id := range []string{"u-a", "u-b"} {
					c := commit(obs(t, fmt.Sprintf("%s-%d", id, i), i, at, nil))
					c.EntityID = id
					if _, _, err := s.Commit(ctx, c); err != nil {
						t.Error(err)
						return
					}
				}
			}
		}()
		for reads := 0; ; reads++ {
			select {
			case <-done:
				if reads == 0 {
					t.Log("writer finished before the first read")
				}
				return
			default:
			}
			l, err := s.Snapshot(ctx, []EntityKey{{"user", "u-b"}, {"user", "u-a"}}, []string{"risk.score"})
			if err != nil {
				t.Fatal(err)
			}
			if b, a := l[0].Revision, l[1].Revision; a != b && a != b+1 {
				t.Fatalf("mixed snapshot: u-a revision %d, u-b revision %d", a, b)
			}
		}
	})

	t.Run("T12 a retracted value does not come back with a late older observation", func(t *testing.T) {
		s := newStore(t)
		_, _, _ = s.Commit(ctx, commit(obs(t, "e1", 90, base, nil)))
		names, rev, err := s.Retract(ctx, Retraction{TenantID: "default", EntityType: "user", EntityID: "u-1024", Source: "siem-virtual",
			At: base.Add(30 * time.Second), EventSource: "/ztop/default/pip/test"})
		if err != nil || len(names) != 1 || names[0] != "risk.score" || rev != 2 {
			t.Fatalf("retract: %v %d %v", names, rev, err)
		}
		if vals, _, _ := s.Values(ctx, "user", "u-1024", nil); len(vals) != 0 {
			t.Fatalf("still held: %+v", vals)
		}
		chs, _ := s.Changes(ctx, "", 0)
		var ev struct {
			Data map[string]any `json:"data"`
		}
		_ = json.Unmarshal(chs[len(chs)-1].Event, &ev)
		if len(chs) != 2 || ev.Data["cause"] != CauseRetraction || ev.Data["context_revision"] != float64(2) {
			t.Fatalf("change event: %d %v", len(chs), ev.Data)
		}
		// a resend of an observation from before the retraction (another event_id, still valid)
		r, _, err := s.Commit(ctx, commit(obs(t, "e0", 95, base.Add(10*time.Second), nil)))
		if err != nil || r.State != Superseded || r.ReasonCode != ReasonRetracted || r.ContextRevision != 2 {
			t.Fatalf("late observation: %+v %v", r, err)
		}
		if vals, _, _ := s.Values(ctx, "user", "u-1024", nil); len(vals) != 0 {
			t.Fatalf("came back: %+v", vals)
		}
		// a new observation after the retraction is taken
		if r, _, _ := s.Commit(ctx, commit(obs(t, "e2", 40, base.Add(40*time.Second), nil))); r.State != Committed || r.ContextRevision != 3 {
			t.Fatalf("new observation: %+v", r)
		}
		// retracting what a source does not hold changes nothing
		if names, rev, err := s.Retract(ctx, Retraction{TenantID: "default", EntityType: "user", EntityID: "u-1024", Source: "other"}); err != nil || len(names) != 0 || rev != 3 {
			t.Fatalf("nothing held: %v %d %v", names, rev, err)
		}
	})

	t.Run("T12 a named retraction keeps out an observation not yet arrived", func(t *testing.T) {
		s := newStore(t)
		names, _, err := s.Retract(ctx, Retraction{TenantID: "default", EntityType: "user", EntityID: "u-1024", Source: "siem-virtual",
			Names: []string{"risk.score"}, At: base.Add(30 * time.Second), EventSource: "/ztop/default/pip/test"})
		if err != nil || len(names) != 1 {
			t.Fatalf("retract: %v %v", names, err)
		}
		if r, _, _ := s.Commit(ctx, commit(obs(t, "e1", 90, base, nil))); r.State != Superseded || r.ReasonCode != ReasonRetracted {
			t.Fatalf("observation from before: %+v", r)
		}
	})

	t.Run("T12 sequences: only a later sequence after the retraction", func(t *testing.T) {
		s := newStore(t)
		seq := func(n int) func(map[string]any) {
			return func(m map[string]any) { m["source_epoch"] = 1; m["sequence"] = n }
		}
		_, _, _ = s.Commit(ctx, commit(obs(t, "e1", 90, base, seq(10))))
		if _, _, err := s.Retract(ctx, Retraction{TenantID: "default", EntityType: "user", EntityID: "u-1024", Source: "siem-virtual", At: base}); err != nil {
			t.Fatal(err)
		}
		if r, _, _ := s.Commit(ctx, commit(obs(t, "e2", 80, base.Add(5*time.Second), seq(9)))); r.State != Superseded || r.ReasonCode != ReasonRetracted {
			t.Fatalf("lower sequence after the retraction: %+v", r)
		}
		if r, _, _ := s.Commit(ctx, commit(obs(t, "e3", 20, base.Add(5*time.Second), seq(11)))); r.State != Committed {
			t.Fatalf("higher sequence: %+v", r)
		}
	})

	t.Run("changes after a cursor", func(t *testing.T) {
		s := newStore(t)
		for i := range 3 {
			_, _, _ = s.Commit(ctx, commit(obs(t, fmt.Sprintf("e%d", i), 10*i, base.Add(time.Duration(i)*time.Second), nil)))
		}
		all, _ := s.Changes(ctx, "", 0)
		rest, _ := s.Changes(ctx, all[0].Cursor, 0)
		if len(all) != 3 || len(rest) != 2 || rest[0].Cursor != all[1].Cursor {
			t.Fatalf("cursor: %d %d", len(all), len(rest))
		}
	})

	// A cursor that is not kept cannot be read on from (410 cursor_expired); the last one kept
	// can, with nothing after it. Before, the memory store began again at the oldest change and
	// the SQL store found nothing after it, for good.
	t.Run("a cursor not kept", func(t *testing.T) {
		s := newStore(t)
		for i := range 2 {
			_, _, _ = s.Commit(ctx, commit(obs(t, fmt.Sprintf("e%d", i), 10*i, base.Add(time.Duration(i)*time.Second), nil)))
		}
		for _, c := range []string{"0190a1b2-c3d4-7e5f-8a6b-7c8d9e0f1a2b", "not-a-cursor"} {
			if chs, err := s.Changes(ctx, c, 0); !errors.Is(err, ErrCursorExpired) {
				t.Fatalf("%s: %d events, %v", c, len(chs), err)
			}
		}
		all, _ := s.Changes(ctx, "", 0)
		last := all[len(all)-1].Cursor
		chs, err := s.Changes(ctx, last, 0)
		if err != nil {
			t.Fatalf("last cursor: %v", err)
		}
		for _, ch := range chs {
			if !ch.Late {
				t.Fatalf("an event after the last cursor: %s", ch.Cursor)
			}
		}
	})
}

func jsonHas(b []byte, s string) bool {
	c, _ := contextcontract.Canonicalize(b)
	return len(c) > 0 && contains(string(c), s)
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// D147: propagation follows the change consumers' cursors.
func runPropagation(t *testing.T, s Store) {
	ctx := context.Background()
	if err := s.Advance(ctx, "urn:ztop:pdp:default", ""); err != nil { // a consumer connects
		t.Fatal(err)
	}
	r1, _, err := s.Commit(ctx, commit(obs(t, "p1", 50, base, nil)))
	if err != nil || r1.Propagation != PropagationPending {
		t.Fatalf("a registered consumer has not received it: %+v %v", r1, err)
	}
	r2, _, _ := s.Commit(ctx, commit(obs(t, "p2", 60, base.Add(time.Second), nil)))
	chs, _ := s.Changes(ctx, "", 0)
	if len(chs) < 2 {
		t.Fatalf("changes %d", len(chs))
	}
	first := chs[len(chs)-2].Cursor
	_ = s.Advance(ctx, "urn:ztop:pdp:default", first)
	if a, _ := s.Receipt(ctx, r1.ReceiptID); a.Propagation != PropagationDelivered {
		t.Fatalf("consumer past p1: %+v", a)
	}
	if b, _ := s.Receipt(ctx, r2.ReceiptID); b.Propagation != PropagationPending {
		t.Fatalf("consumer not yet at p2: %+v", b)
	}
	// a second consumer behind keeps p1 pending; the cursor never moves back
	_ = s.Advance(ctx, "urn:ztop:kisa-adapter:default", "")
	if a, _ := s.Receipt(ctx, r1.ReceiptID); a.Propagation != PropagationPending {
		t.Fatalf("second consumer has not received p1: %+v", a)
	}
	last := chs[len(chs)-1].Cursor
	_ = s.Advance(ctx, "urn:ztop:pdp:default", last)
	_ = s.Advance(ctx, "urn:ztop:kisa-adapter:default", last)
	_ = s.Advance(ctx, "urn:ztop:pdp:default", first) // older: ignored
	if b, _ := s.Receipt(ctx, r2.ReceiptID); b.Propagation != PropagationDelivered {
		t.Fatalf("every consumer past p2: %+v", b)
	}
	// a replay answers with the propagation of now
	if r, replayed, _ := s.Commit(ctx, commit(obs(t, "p2", 60, base.Add(time.Second), nil))); !replayed || r.Propagation != PropagationDelivered {
		t.Fatalf("replay: %+v %v", r, replayed)
	}
}

func TestMemoryPropagation(t *testing.T) { runPropagation(t, NewMemory()) }

// A consumer silent for longer than ConsumerIdle is not waited for.
func TestMemoryIdleConsumer(t *testing.T) {
	m := NewMemory()
	_ = m.Advance(context.Background(), "gone", "")
	m.consumers["gone"] = memConsumer{seen: time.Now().Add(-2 * ConsumerIdle)}
	if r, _, _ := m.Commit(context.Background(), commit(obs(t, "i1", 50, base, nil))); r.Propagation != PropagationDelivered {
		t.Fatalf("idle consumer counted: %+v", r)
	}
}

func TestMemoryContract(t *testing.T) {
	runContract(t, func(*testing.T) Store { return NewMemory() })
}

// runExpiry (T12): after expired values are purged, an older observation that is still valid
// is not taken (the purge leaves the value's order), a newer one is.
func runExpiry(t *testing.T, s Store, purge func(cutoff time.Time)) {
	ctx := context.Background()
	_, _, _ = s.Commit(ctx, commit(obs(t, "e1", 90, base, nil)))
	purge(base.Add(10 * time.Minute))
	if vals, _, _ := s.Values(ctx, "user", "u-1024", nil); len(vals) != 0 {
		t.Fatalf("not purged: %+v", vals)
	}
	if r, _, _ := s.Commit(ctx, commit(obs(t, "e0", 10, base.Add(-time.Minute), nil))); r.State != Superseded || r.ReasonCode != "STALE" {
		t.Fatalf("older after the purge: %+v", r)
	}
	if r, _, _ := s.Commit(ctx, commit(obs(t, "e2", 30, base.Add(time.Second), nil))); r.State != Committed {
		t.Fatalf("newer after the purge: %+v", r)
	}
}

func TestMemoryExpiry(t *testing.T) {
	m := NewMemory()
	runExpiry(t, m, func(cutoff time.Time) { m.Expire(cutoff) })
}

// TestMemoryFailNoReceipt: a failed write answers an error and nothing is kept (D145, T10).
func TestMemoryFailNoReceipt(t *testing.T) {
	m := NewMemory()
	m.Fail = ErrUnavailable
	v := obs(t, "e1", 50, base, nil)
	if _, _, err := m.Commit(context.Background(), commit(v)); !errors.Is(err, ErrUnavailable) {
		t.Fatal(err)
	}
	r, replayed, err := m.Commit(context.Background(), commit(v))
	if err != nil || replayed || r.State != Committed {
		t.Fatalf("resend after failure: %+v %v %v", r, replayed, err)
	}
}

// TestSQLContract runs the same contract on PostgreSQL. ZTOP_CONTEXT_TEST_DSN must name an empty
// scratch schema where the test may create the V0006 + V0008 tables (search_path in the DSN).
func TestSQLContract(t *testing.T) {
	dsn := os.Getenv("ZTOP_CONTEXT_TEST_DSN")
	if dsn == "" {
		t.Skip("ZTOP_CONTEXT_TEST_DSN not set (PostgreSQL scratch schema)")
	}
	ctx := context.Background()
	runContract(t, func(t *testing.T) Store {
		d, err := db.Open(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.Close() })
		for _, q := range testSchema {
			if _, err := d.ExecContext(ctx, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		return &SQL{DB: d}
	})
}

// TestSQLExpiry runs runExpiry with the purge statement of ztop-pip and the management server.
func TestSQLExpiry(t *testing.T) {
	dsn := os.Getenv("ZTOP_CONTEXT_TEST_DSN")
	if dsn == "" {
		t.Skip("ZTOP_CONTEXT_TEST_DSN not set (PostgreSQL scratch schema)")
	}
	ctx := context.Background()
	d, err := db.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	for _, q := range testSchema {
		if _, err := d.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	runExpiry(t, &SQL{DB: d}, func(cutoff time.Time) {
		if _, err := d.ExecContext(ctx, PurgeExpiredQuery, cutoff, cutoff.Add(TombstoneRetention)); err != nil {
			t.Fatal(err)
		}
	})
}

// TestSQLSnapshotOneTransaction: a commit between two entities of one Snapshot is not seen for
// the second one (one repeatable read transaction), while a separate read sees it.
func TestSQLSnapshotOneTransaction(t *testing.T) {
	dsn := os.Getenv("ZTOP_CONTEXT_TEST_DSN")
	if dsn == "" {
		t.Skip("ZTOP_CONTEXT_TEST_DSN not set (PostgreSQL scratch schema)")
	}
	ctx := context.Background()
	d, err := db.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, q := range testSchema {
		if _, err := d.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	s := &SQL{DB: d}
	if _, _, err := s.Commit(ctx, commit(obs(t, "s1", 10, base, nil))); err != nil {
		t.Fatal(err)
	}
	other := commit(obs(t, "s2", 20, base, nil))
	other.EntityID = "u-2048"
	if _, _, err := s.Commit(ctx, other); err != nil {
		t.Fatal(err)
	}
	once := false
	s.afterEntity = func() {
		if once {
			return
		}
		once = true
		c := commit(obs(t, "s3", 90, base.Add(time.Second), nil))
		c.EntityID = "u-2048"
		if _, _, err := (&SQL{DB: d}).Commit(ctx, c); err != nil {
			t.Error(err)
		}
	}
	l, err := s.Snapshot(ctx, []EntityKey{{"user", "u-1024"}, {"user", "u-2048"}}, []string{"risk.score"})
	if err != nil || len(l) != 2 || l[1].Revision != 1 || !jsonHas(l[1].Values[0].Value, `"score":20`) {
		t.Fatalf("the commit after the first entity shows in the snapshot: %+v %v", l, err)
	}
	s.afterEntity = nil
	if vals, rev, err := s.Values(ctx, "user", "u-2048", []string{"risk.score"}); err != nil || rev != 2 || !jsonHas(vals[0].Value, `"score":90`) {
		t.Fatalf("after: %+v %d %v", vals, rev, err)
	}
	// an entity with no value: its revision, no values
	if l, err := s.Snapshot(ctx, []EntityKey{{"user", "u-none"}, {"user", "u-2048"}}, nil); err != nil || len(l) != 2 || l[0].Revision != 0 || len(l[0].Values) != 0 || l[1].Revision != 2 {
		t.Fatalf("no value: %+v %v", l, err)
	}
	// a caller already gone is not read for
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Snapshot(gone, []EntityKey{{"user", "u-2048"}}, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("cancelled: %v", err)
	}
}

func TestSQLPropagation(t *testing.T) {
	dsn := os.Getenv("ZTOP_CONTEXT_TEST_DSN")
	if dsn == "" {
		t.Skip("ZTOP_CONTEXT_TEST_DSN not set (PostgreSQL scratch schema)")
	}
	ctx := context.Background()
	d, err := db.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, q := range testSchema {
		if _, err := d.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	runPropagation(t, &SQL{DB: d})
}

// scratchSQL opens the ZTOP_CONTEXT_TEST_DSN scratch schema with fresh tables, or skips.
func scratchSQL(t *testing.T) *SQL {
	t.Helper()
	dsn := os.Getenv("ZTOP_CONTEXT_TEST_DSN")
	if dsn == "" {
		t.Skip("ZTOP_CONTEXT_TEST_DSN not set (PostgreSQL scratch schema)")
	}
	ctx := context.Background()
	d, err := db.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	for _, q := range testSchema {
		if _, err := d.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return &SQL{DB: d}
}

// outboxRows inserts n change events created step apart from at, numbered from first (doc "n").
func outboxRows(t *testing.T, s *SQL, first, n int, at time.Time, step time.Duration) {
	t.Helper()
	if _, err := s.DB.ExecContext(context.Background(), `INSERT INTO event_outbox (id, created_at, doc)
		SELECT gen_random_uuid(), $1::timestamptz + (i - $2) * $3::interval, jsonb_build_object('type', 'kr.ztop.context.v1', 'n', i)
		FROM generate_series($2::int, $2::int + $4::int - 1) i`, at, first, fmt.Sprintf("%d microseconds", step.Microseconds()), n); err != nil {
		t.Fatal(err)
	}
}

func changeNo(t *testing.T, ch Change) int {
	t.Helper()
	var d struct{ N int }
	if err := json.Unmarshal(ch.Event, &d); err != nil {
		t.Fatal(err)
	}
	return d.N
}

// More events in the overlap window than one page: reading on from the last event of each page
// gets them all in a few pages, in order. Before the fix every page after the first started at
// the window again, all but one event repeated, and a stream that moves only on new events
// stopped for good (2026-10-22 C4: 155,662 events never came after 1,000 EPS).
func TestSQLChangesMoveOnPastFullOverlap(t *testing.T) {
	s := scratchSQL(t)
	ctx := context.Background()
	outboxRows(t, s, 0, 1200, base, 500*time.Microsecond) // 1,200 events in 0.6 s
	seen, cursor, last := map[int]bool{}, "", -1
	for page := 0; len(seen) < 1200; page++ {
		if page == 5 {
			t.Fatalf("after 5 pages of 500: %d of 1200 events", len(seen))
		}
		chs, err := s.Changes(ctx, cursor, 500)
		if err != nil || len(chs) == 0 {
			t.Fatalf("page %d: %d events, %v", page, len(chs), err)
		}
		for _, ch := range chs {
			if n := changeNo(t, ch); !seen[n] {
				if n < last {
					t.Fatalf("event %d after %d", n, last)
				}
				seen[n], last = true, n
			}
		}
		cursor = chs[len(chs)-1].Cursor
	}
}

// The overlap window before the cursor comes again, marked Late, in order and
// limited to the MaxLateChanges nearest the cursor; a late commit in it is read, one before not.
func TestSQLChangesLate(t *testing.T) {
	s := scratchSQL(t)
	ctx := context.Background()
	outboxRows(t, s, 0, 3, base, time.Second) // 0 s, 1 s, 2 s
	all, err := s.Changes(ctx, "", 0)
	if err != nil || len(all) != 3 || all[0].Late {
		t.Fatalf("from the start: %+v %v", all, err)
	}
	cur := all[2].Cursor // at 2 s: the window is 0 s..2 s
	chs, err := s.Changes(ctx, cur, 0)
	if err != nil || len(chs) != 2 || !chs[0].Late || !chs[1].Late || changeNo(t, chs[0]) != 0 || changeNo(t, chs[1]) != 1 {
		t.Fatalf("window: %+v %v", chs, err)
	}
	// commits that land after the cursor was read: one in the window, one before it, one after
	outboxRows(t, s, 10, 1, base.Add(1500*time.Millisecond), 0)
	outboxRows(t, s, 20, 1, base.Add(-time.Second), 0)
	outboxRows(t, s, 30, 1, base.Add(3*time.Second), 0)
	chs, err = s.Changes(ctx, cur, 0)
	var got []string
	for _, ch := range chs {
		got = append(got, fmt.Sprintf("%d:%v", changeNo(t, ch), ch.Late))
	}
	if err != nil || fmt.Sprint(got) != "[0:true 1:true 10:true 30:false]" {
		t.Fatalf("after late commits: %v %v", got, err)
	}
	// a page of limit after the cursor, the window still all there
	if chs, _ := s.Changes(ctx, cur, 1); len(chs) != 4 || chs[3].Late {
		t.Fatalf("limit 1: %+v", chs)
	}
}
