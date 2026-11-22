// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-20
// Purpose: The policy context store shared by the PCH and the PDP direct input: one commit per observation (RFC 0001 3.4, 3.13, D145).

// Package contextstore keeps policy context observations for the PCH (formerly PIP) and the PDP
// direct input: the same tables, the same commit, so one event_id is committed once whichever
// way it came (RFC 0001, D140, D145). A commit writes, in one transaction, the idempotency row
// (pip_ingest_dedupe), the current value (pip_attributes), the entity revision
// (context_entities), the observation history (context_observations) and the change event
// (event_outbox); the receipt is answered only after it. Nothing is acknowledged from memory.
// A value removed (retraction) or purged after expiry leaves a tombstone (context_tombstones) so a
// late older observation never brings it back (PCH-T12).
package contextstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/k-ztop/platform/runtime/internal/cloudevents"
	"github.com/k-ztop/platform/runtime/internal/contextcontract"
)

// Receipt states and propagation (spec api/runtime/schemas/context_receipt.v1).
const (
	Committed  = "committed"
	Duplicate  = "duplicate"
	Superseded = "superseded"

	PropagationPending   = "pending"
	PropagationDelivered = "delivered"
)

// ConsumerIdle: a change consumer silent for longer is not waited for (its stream is gone).
// An open stream touches its row at least every ConsumerTouch.
const (
	ConsumerIdle  = time.Hour
	ConsumerTouch = time.Minute
)

// Receipt is api/runtime/schemas/context_receipt.v1.
type Receipt struct {
	SchemaVersion   string    `json:"schema_version"`
	ReceiptID       string    `json:"receipt_id"`
	EventID         string    `json:"event_id"`
	TenantID        string    `json:"tenant_id"`
	SourceID        string    `json:"source_id"`
	State           string    `json:"state"`
	ContextRevision int64     `json:"context_revision"`
	CommittedAt     time.Time `json:"committed_at"`
	Propagation     string    `json:"propagation"`
	ReasonCode      string    `json:"reason_code,omitempty"`

	// changeID is the outbox id of the receipt's change event ("" = none: duplicate, superseded).
	changeID string
}

// storedReceipt is the receipt as kept in pip_ingest_dedupe: with its change event id, which
// the API does not show.
type storedReceipt struct {
	Receipt
	ChangeID string `json:"change_id,omitempty"`
}

// Commit is one validated observation ready to store.
type Commit struct {
	Obs *contextcontract.Valid
	// EntityType and EntityID are the canonical entity in the tenant (after alias resolution).
	EntityType, EntityID string
	// Retention of the idempotency row (default 7 days, at least 24 hours).
	Retention time.Duration
	// EventSource is the CloudEvents source of the change event (/ztop/<tenant>/pip/<instance>).
	EventSource string
}

// Errors of a commit.
var (
	// ErrIdempotencyConflict: the same (source, event_id) was committed with another body (409).
	ErrIdempotencyConflict = errors.New("same event_id with another body")
	// ErrUnavailable: the store could not write; nothing was acknowledged (503 store_unavailable).
	ErrUnavailable = errors.New("context store unavailable")
	// ErrNotFound: no such receipt.
	ErrNotFound = errors.New("not found")
	// ErrCursorExpired: the change cursor is not kept (past the retention, or never given out):
	// the changes since cannot be replayed (410 cursor_expired).
	ErrCursorExpired = errors.New("change cursor not kept")
)

// Value is one current value with its metadata (a ContextSnapshot value).
type Value struct {
	EntityType, EntityID string
	Name                 string
	Source               string
	Value                json.RawMessage
	ObservedAt           time.Time
	EffectiveExpiresAt   time.Time
	Quality              contextcontract.Quality
	EvidenceRefs         []string
	Revision             int64
}

// EntityKey is one canonical entity of the tenant.
type EntityKey struct {
	Type, ID string
}

// EntityValues are one entity's current values and its context revision (0 = never written).
type EntityValues struct {
	Values   []Value
	Revision int64
}

// Change is one committed change event read back from the outbox (GET /context/v1/changes).
type Change struct {
	Cursor string          // outbox id (UUIDv7, ordered by time)
	Event  json.RawMessage // the CloudEvent
	// Late marks an event read again from the overlap window before the cursor (it may have
	// committed after the cursor's event). It does not move the reader's cursor.
	Late bool
}

// Store is implemented by SQL (PostgreSQL, tenant schema) and Memory (tests).
type Store interface {
	// Commit stores one observation. replayed is true when the same body was committed before
	// (the first receipt comes back).
	Commit(ctx context.Context, c Commit) (r Receipt, replayed bool, err error)
	// Receipt reads a receipt again by its id.
	Receipt(ctx context.Context, receiptID string) (Receipt, error)
	// Values returns the current values of names for one entity, every source.
	Values(ctx context.Context, entityType, entityID string, names []string) ([]Value, int64, error)
	// Snapshot returns the current values of names and the revision of several entities, all
	// read from one store snapshot (consistency snapshot, RFC 0001 3.6), in the order given.
	Snapshot(ctx context.Context, entities []EntityKey, names []string) ([]EntityValues, error)
	// Changes returns at most limit change events after cursor ("" = from the oldest kept), in
	// order; the cursor of the last one that is not Late is where to read from next. Before them
	// may come Late events of the overlap window, which the caller drops when already sent.
	// A cursor that is not kept answers ErrCursorExpired.
	Changes(ctx context.Context, after string, limit int) ([]Change, error)
	// Advance records that consumer has received the change events up to cursor (or only that it
	// is still there, cursor ""). Receipts use it for propagation (D147).
	Advance(ctx context.Context, consumer, cursor string) error
	// Retract removes the values a source holds for an entity and leaves their tombstones
	// (PCH-T12). It returns the names removed and the entity revision (raised when something was
	// removed or a named value retracted; a change event with cause retraction goes with it).
	Retract(ctx context.Context, r Retraction) (names []string, revision int64, err error)
}

// Retraction is the removal of what one source holds for an entity (a signal that ends the
// state, the risk rules finding no input any more ...).
type Retraction struct {
	TenantID             string
	EntityType, EntityID string
	Source               string
	// Names to retract; empty = every attribute the source holds for the entity. A named
	// attribute gets its tombstone even when nothing is held yet (a late observation of it from
	// before At stays out).
	Names []string
	// At is the time of the retraction (zero: now). An observation of the source observed at
	// or before it is superseded with RETRACTED.
	At time.Time
	// EventSource is the CloudEvents source of the change event.
	EventSource string
}

// TombstoneRetention is how long a tombstone is kept: longer than the observation history and
// the idempotency rows (7 days by default), so a resend within their windows is still
// recognized (design 01 6). The management server purges older ones.
const TombstoneRetention = 30 * 24 * time.Hour

// Tombstone causes and the receipt reason of an observation they hide.
const (
	CauseRetraction = "retraction"
	CauseExpiry     = "expiry"

	ReasonRetracted = "RETRACTED"
)

// retracted reports whether a tombstone (the removed value's order and the retraction time)
// hides an observation: observed at or before at, or (both with sequences) not after the
// removed value's sequence.
func retracted(tAt time.Time, tEpoch, tSeq *int64, epoch, seq *int64, at time.Time) bool {
	if !at.After(tAt) {
		return true
	}
	if tEpoch != nil && tSeq != nil && epoch != nil && seq != nil {
		if *epoch != *tEpoch {
			return *epoch < *tEpoch
		}
		return *seq <= *tSeq
	}
	return false
}

// tombstoneReason is the receipt reason of an observation a tombstone of cause hides: an
// expired value purged keeps the plain order rule (STALE), a retraction says so.
func tombstoneReason(cause string) string {
	if cause == CauseExpiry {
		return "STALE"
	}
	return ReasonRetracted
}

// Propagation of a receipt (D147, RFC 0001 3.2): delivered when the change event was handed to
// every registered change consumer (each one's cursor is at or past it in the change stream's
// order) or when no consumer is registered (nothing to deliver); else pending. A receipt
// without a change event (duplicate, superseded) is delivered. A consumer idle for longer than
// ConsumerIdle is not counted. failed is not produced: consumers read the outbox, there is no
// relay to give up. Ids are compared by stream position, never as strings: UUIDv7 ids of one
// millisecond are not ordered.

// DefaultRetention of the idempotency rows (RFC 0001 Q4).
const DefaultRetention = 7 * 24 * time.Hour

func retention(d time.Duration) time.Duration {
	if d <= 0 {
		return DefaultRetention
	}
	return max(d, 24*time.Hour)
}

// newer reports whether a (the stored value) wins over b (the new one), by source order:
// sequence within the same epoch, a higher epoch, else observed_at. equal is true for the same
// time without sequences (a conflict when the values differ).
func newer(aEpoch, aSeq *int64, aAt time.Time, bEpoch, bSeq *int64, bAt time.Time) (aWins, equal bool) {
	if aEpoch != nil && bEpoch != nil && aSeq != nil && bSeq != nil {
		if *aEpoch != *bEpoch {
			return *aEpoch > *bEpoch, false
		}
		return *aSeq >= *bSeq, false
	}
	if aAt.Equal(bAt) {
		return false, true
	}
	return aAt.After(bAt), false
}

// changeEvent builds the kr.ztop.context.v1 CloudEvent of a commit (spec events/context.v1).
func changeEvent(c Commit, id string, revision int64, at time.Time) json.RawMessage {
	o := c.Obs
	ent := map[string]any{"type": o.Entity.Type, "id": o.Entity.ID}
	if o.Entity.Authority != "" {
		ent["authority"] = o.Entity.Authority
	}
	return contextEvent(c.EventSource, o.TenantID, ent, []string{o.Attribute}, revision, "observation", o.EventID, id, at)
}

// retractEvent is the change event of a retraction (cause retraction, the canonical entity).
func retractEvent(r Retraction, names []string, id string, revision int64, at time.Time) json.RawMessage {
	ent := map[string]any{"type": r.EntityType, "id": r.EntityID}
	return contextEvent(r.EventSource, r.TenantID, ent, names, revision, CauseRetraction, "", id, at)
}

func contextEvent(source, tenant string, ent map[string]any, names []string, revision int64, cause, origin, id string, at time.Time) json.RawMessage {
	data := map[string]any{
		"tenant_id": tenant, "actor": map[string]any{"type": "workload", "id": "ztop-pip"},
		"action": "context_changed", "outcome": "success", "severity": "info",
		"entity": ent, "changed_attributes": names, "context_revision": revision, "cause": cause,
	}
	if origin != "" {
		data["origin_event_id"] = origin
	}
	ev := map[string]any{
		"specversion": "1.0", "id": id, "source": source, "type": "kr.ztop.context.v1",
		"time": at.UTC().Format(time.RFC3339Nano), "datacontenttype": "application/json",
		"dataschema": "https://github.com/k-ztop/spec/blob/main/events/context.v1.schema.json",
		"tenantid":   tenant, "sequence": nextSequence(), "data": data,
	}
	b, _ := json.Marshal(ev)
	return b
}

var seqMu sync.Mutex
var seqLast int64

// nextSequence is the envelope sequence (D60: 20 digits, increasing per publishing instance).
func nextSequence() string {
	seqMu.Lock()
	defer seqMu.Unlock()
	n := time.Now().UnixMicro()
	if n <= seqLast {
		n = seqLast + 1
	}
	seqLast = n
	return fmt.Sprintf("%020d", n)
}

// newID is a UUIDv7 (D35).
func newID() string { return cloudevents.NewUUIDv7() }
