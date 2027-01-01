// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: PostgreSQL policy context store on the tenant schema (management server migration V0008, RFC 0001 3.13).

package contextstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// SQL is the Store on the tenant schema. The management server owns the tables (B4); the
// runtime role writes them. Every commit is one transaction; any error rolls it back and is
// returned as ErrUnavailable (wrapped), so no receipt is ever answered for a lost write.
type SQL struct {
	DB *sql.DB
	// afterEntity, in tests, runs between the entities of a Snapshot (a commit there must not show).
	afterEntity func()
}

// Commit implements Store.
func (s *SQL) Commit(ctx context.Context, c Commit) (Receipt, bool, error) {
	r, replayed, err := s.commit(ctx, c)
	if err != nil && !errors.Is(err, ErrIdempotencyConflict) {
		return Receipt{}, false, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return r, replayed, err
}

func (s *SQL) commit(ctx context.Context, c Commit) (Receipt, bool, error) {
	o := c.Obs
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Receipt{}, false, err
	}
	defer tx.Rollback() //nolint:errcheck // after Commit this is a no-op
	now := time.Now().UTC()
	keep := now.Add(retention(c.Retention))
	// 1. Idempotency row first: a concurrent commit of the same (source, event_id) waits on the
	// unique key and then sees this row (one commit, T01).
	res, err := tx.ExecContext(ctx, `INSERT INTO pip_ingest_dedupe (source, id, seen_at, operation, digest, keep_until)
		VALUES ($1, $2, $3, 'observation', $4, $5) ON CONFLICT (source, id) DO NOTHING`, o.SourceID, o.EventID, now, o.Digest, keep)
	if err != nil {
		return Receipt{}, false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var digest sql.NullString
		var receipt []byte
		if err := tx.QueryRowContext(ctx, `SELECT digest, receipt FROM pip_ingest_dedupe WHERE source = $1 AND id = $2`,
			o.SourceID, o.EventID).Scan(&digest, &receipt); err != nil {
			return Receipt{}, false, err
		}
		if !digest.Valid || digest.String != o.Digest || len(receipt) == 0 {
			// Another body, or an id first seen on the older /pip/v1 path.
			return Receipt{}, false, ErrIdempotencyConflict
		}
		r, err := s.readReceipt(ctx, tx, receipt)
		return r, err == nil, err
	}
	// 2. Source order against the stored value (locked).
	var oldAt time.Time
	var oldEpoch, oldSeq sql.NullInt64
	var oldValue []byte
	state, reason := Committed, ""
	err = tx.QueryRowContext(ctx, `SELECT observed_at, source_epoch, sequence, value FROM pip_attributes
		WHERE entity_type = $1 AND entity_id = $2 AND name = $3 AND source = $4 FOR UPDATE`,
		c.EntityType, c.EntityID, o.Attribute, o.SourceID).Scan(&oldAt, &oldEpoch, &oldSeq, &oldValue)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// 2b. Nothing held: a tombstone of a removed or purged value keeps older ones out (T12).
		var tAt time.Time
		var tEpoch, tSeq sql.NullInt64
		var cause string
		err = tx.QueryRowContext(ctx, `SELECT at, source_epoch, sequence, cause FROM context_tombstones
			WHERE entity_type = $1 AND entity_id = $2 AND name = $3 AND source = $4`,
			c.EntityType, c.EntityID, o.Attribute, o.SourceID).Scan(&tAt, &tEpoch, &tSeq, &cause)
		switch {
		case errors.Is(err, sql.ErrNoRows):
		case err != nil:
			return Receipt{}, false, err
		case retracted(tAt, nullInt(tEpoch), nullInt(tSeq), o.SourceEpoch, o.Sequence, o.ObservedAt):
			state, reason = Superseded, tombstoneReason(cause)
		}
	case err != nil:
		return Receipt{}, false, err
	default:
		wins, equal := newer(nullInt(oldEpoch), nullInt(oldSeq), oldAt, o.SourceEpoch, o.Sequence, o.ObservedAt)
		switch {
		case equal && !sameJSON(oldValue, o.Value):
			state, reason = Superseded, "VALUE_CONFLICT"
			if _, err := tx.ExecContext(ctx, `INSERT INTO pip_attribute_conflicts (entity_type, entity_id, name, sources, at) VALUES ($1, $2, $3, $4, $5)`,
				c.EntityType, c.EntityID, o.Attribute, "{"+o.SourceID+"}", now); err != nil {
				return Receipt{}, false, err
			}
		case wins || equal:
			state, reason = Superseded, "STALE"
		}
	}
	// 3. Entity revision.
	var rev int64
	if state == Committed {
		err = tx.QueryRowContext(ctx, `INSERT INTO context_entities (entity_type, entity_id, revision, updated_at) VALUES ($1, $2, 1, $3)
			ON CONFLICT (entity_type, entity_id) DO UPDATE SET revision = context_entities.revision + 1, updated_at = EXCLUDED.updated_at
			RETURNING revision`, c.EntityType, c.EntityID, now).Scan(&rev)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT coalesce((SELECT revision FROM context_entities WHERE entity_type = $1 AND entity_id = $2), 0)`,
			c.EntityType, c.EntityID).Scan(&rev)
	}
	if err != nil {
		return Receipt{}, false, err
	}
	// 4. Current value (with the context columns; the old primary key stays, T43).
	if state == Committed {
		quality, _ := json.Marshal(o.Quality)
		prov, _ := json.Marshal(o.Provenance)
		var exp any
		if !o.EffectiveExpiresAt.IsZero() {
			exp = o.EffectiveExpiresAt
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO pip_attributes (entity_type, entity_id, name, source, value, observed_at, expires_at, static,
				event_id, quality, provenance, effective_expires_at, source_epoch, sequence, revision)
			VALUES ($1, $2, $3, $4, $5::jsonb, $6, $7, false, $8, $9::jsonb, $10::jsonb, $7, $11, $12, $13)
			ON CONFLICT (entity_type, entity_id, name, source) DO UPDATE SET value = EXCLUDED.value, observed_at = EXCLUDED.observed_at,
				expires_at = EXCLUDED.expires_at, static = false, event_id = EXCLUDED.event_id, quality = EXCLUDED.quality,
				provenance = EXCLUDED.provenance, effective_expires_at = EXCLUDED.effective_expires_at, source_epoch = EXCLUDED.source_epoch,
				sequence = EXCLUDED.sequence, revision = EXCLUDED.revision`,
			c.EntityType, c.EntityID, o.Attribute, o.SourceID, string(o.Value), o.ObservedAt, exp, o.EventID, string(quality), string(prov),
			ptr(o.SourceEpoch), ptr(o.Sequence), rev); err != nil {
			return Receipt{}, false, err
		}
	}
	// 5. History and change event.
	doc := historyDoc(c, now, rev)
	if _, err := tx.ExecContext(ctx, `INSERT INTO context_observations (source, event_id, entity_type, entity_id, name, doc, state, revision, observed_at, received_at)
		VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10)`,
		o.SourceID, o.EventID, c.EntityType, c.EntityID, o.Attribute, string(doc), state, rev, o.ObservedAt, now); err != nil {
		return Receipt{}, false, err
	}
	r := Receipt{SchemaVersion: "1.0", ReceiptID: newID(), EventID: o.EventID, TenantID: o.TenantID, SourceID: o.SourceID,
		State: state, ContextRevision: rev, CommittedAt: now, Propagation: PropagationPending, ReasonCode: reason}
	if state == Committed {
		id := newID()
		r.changeID = id
		if _, err := tx.ExecContext(ctx, `INSERT INTO event_outbox (id, created_at, doc) VALUES ($1, $2, $3::jsonb)`,
			id, now, string(changeEvent(c, id, rev, now))); err != nil {
			return Receipt{}, false, err
		}
		if _, err := tx.ExecContext(ctx, `SELECT pg_notify('pip_changed', $1)`, c.EntityType+"|"+c.EntityID+"|"+o.Attribute); err != nil {
			return Receipt{}, false, err
		}
	}
	rb, _ := json.Marshal(storedReceipt{Receipt: r, ChangeID: r.changeID})
	if _, err := tx.ExecContext(ctx, `UPDATE pip_ingest_dedupe SET state = $3, receipt = $4::jsonb WHERE source = $1 AND id = $2`,
		o.SourceID, o.EventID, state, string(rb)); err != nil {
		return Receipt{}, false, err
	}
	if r.Propagation, err = propagationOf(ctx, tx, r.changeID); err != nil {
		return Receipt{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return Receipt{}, false, err
	}
	return r, false, nil
}

// Retract implements Store: rows, tombstones, revision and change event in one transaction.
func (s *SQL) Retract(ctx context.Context, r Retraction) ([]string, int64, error) {
	names, rev, err := s.retract(ctx, r)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return names, rev, nil
}

func (s *SQL) retract(ctx context.Context, r Retraction) ([]string, int64, error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // after Commit this is a no-op
	names, err := RetractTx(ctx, tx, r)
	if err != nil {
		return nil, 0, err
	}
	var rev int64
	if len(names) == 0 {
		err = tx.QueryRowContext(ctx, `SELECT coalesce((SELECT revision FROM context_entities WHERE entity_type = $1 AND entity_id = $2), 0)`,
			r.EntityType, r.EntityID).Scan(&rev)
		return nil, rev, err
	}
	now := time.Now().UTC()
	if err := tx.QueryRowContext(ctx, `INSERT INTO context_entities (entity_type, entity_id, revision, updated_at) VALUES ($1, $2, 1, $3)
		ON CONFLICT (entity_type, entity_id) DO UPDATE SET revision = context_entities.revision + 1, updated_at = EXCLUDED.updated_at
		RETURNING revision`, r.EntityType, r.EntityID, now).Scan(&rev); err != nil {
		return nil, 0, err
	}
	id := newID()
	if _, err := tx.ExecContext(ctx, `INSERT INTO event_outbox (id, created_at, doc) VALUES ($1, $2, $3::jsonb)`,
		id, now, string(retractEvent(r, names, id, rev, now))); err != nil {
		return nil, 0, err
	}
	for _, n := range names {
		if _, err := tx.ExecContext(ctx, `SELECT pg_notify('pip_changed', $1)`, r.EntityType+"|"+r.EntityID+"|"+n); err != nil {
			return nil, 0, err
		}
	}
	return names, rev, tx.Commit()
}

// RetractTx removes, inside tx, the values r.Source holds for the entity (r.Names, or all) and
// leaves a tombstone for each, and for each named attribute that was not held. It neither
// raises the revision nor writes a change event: Retract does, and the older /pip/v1 path
// (signal invalidation) raises the revision itself. It returns the names, sorted.
func RetractTx(ctx context.Context, tx *sql.Tx, r Retraction) ([]string, error) {
	at := r.At
	if at.IsZero() {
		at = time.Now().UTC()
	}
	keep := time.Now().UTC().Add(TombstoneRetention)
	rows, err := tx.QueryContext(ctx, `WITH gone AS (
			DELETE FROM pip_attributes WHERE entity_type = $1 AND entity_id = $2 AND source = $3
				AND (cardinality($4::text[]) = 0 OR name = ANY($4::text[]))
			RETURNING name, observed_at, source_epoch, sequence)
		INSERT INTO context_tombstones (entity_type, entity_id, name, source, at, source_epoch, sequence, cause, keep_until)
		SELECT $1::text, $2::text, name, $3::text, greatest(observed_at, $5::timestamptz), source_epoch, sequence, $6::text, $7::timestamptz FROM gone
		UNION ALL
		SELECT DISTINCT $1::text, $2::text, n, $3::text, $5::timestamptz, NULL::bigint, NULL::bigint, $6::text, $7::timestamptz
			FROM unnest($4::text[]) AS n WHERE n NOT IN (SELECT name FROM gone)
		ON CONFLICT (entity_type, entity_id, name, source) DO UPDATE SET at = greatest(context_tombstones.at, EXCLUDED.at),
			source_epoch = EXCLUDED.source_epoch, sequence = EXCLUDED.sequence, cause = EXCLUDED.cause,
			keep_until = greatest(context_tombstones.keep_until, EXCLUDED.keep_until)
		RETURNING name`, r.EntityType, r.EntityID, r.Source, textArray(r.Names), at, CauseRetraction, keep)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		names = append(names, n)
	}
	sort.Strings(names)
	return names, rows.Err()
}

// PurgeExpiredQuery removes the values expired before $1 and leaves their tombstones (cause
// expiry, the value's own order), so an older observation still valid does not come back after
// the purge (T12). Static values are kept. $2 is the tombstones' keep_until. The management
// server's retention runs the same statement (queries.sql pip.purge_attributes).
const PurgeExpiredQuery = `WITH gone AS (
		DELETE FROM pip_attributes WHERE NOT static AND coalesce(effective_expires_at, expires_at) < $1::timestamptz
		RETURNING entity_type, entity_id, name, source, observed_at, source_epoch, sequence)
	INSERT INTO context_tombstones (entity_type, entity_id, name, source, at, source_epoch, sequence, cause, keep_until)
	SELECT entity_type, entity_id, name, source, observed_at, source_epoch, sequence, 'expiry', $2::timestamptz FROM gone
	ON CONFLICT (entity_type, entity_id, name, source) DO UPDATE SET at = greatest(context_tombstones.at, EXCLUDED.at),
		source_epoch = EXCLUDED.source_epoch, sequence = EXCLUDED.sequence, cause = EXCLUDED.cause,
		keep_until = greatest(context_tombstones.keep_until, EXCLUDED.keep_until)`

// PurgeTombstonesQuery removes the tombstones past their keep_until ($1).
const PurgeTombstonesQuery = `DELETE FROM context_tombstones WHERE keep_until < $1::timestamptz`

type querier interface {
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

// propagationOf counts the change consumers (seen within ConsumerIdle) whose cursor is before
// the change event in the stream order (created_at, id); an unknown cursor counts as before.
// Stored cursors (text) are compared with the outbox id as uuid, NULL when not one, here and in
// Advance: comparing id::text read the whole outbox on every commit while a change consumer was
// registered, no index on id::text (measured: ingest p50 4.6 s at 100 events per second without it).
func propagationOf(ctx context.Context, q querier, changeID string) (string, error) {
	if changeID == "" {
		return PropagationDelivered, nil
	}
	var behind int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM context_consumers c
		JOIN event_outbox x ON x.id = $1::uuid
		LEFT JOIN event_outbox e ON e.id = (CASE WHEN pg_input_is_valid(c.cursor, 'uuid') THEN c.cursor::uuid END)
		WHERE c.updated_at > now() - $2::interval AND (e.id IS NULL OR (e.created_at, e.id) < (x.created_at, x.id))`,
		changeID, fmt.Sprintf("%d seconds", int(ConsumerIdle.Seconds()))).Scan(&behind)
	if err != nil {
		return "", err
	}
	if behind > 0 {
		return PropagationPending, nil
	}
	return PropagationDelivered, nil
}

// readReceipt decodes a stored receipt and sets its propagation now.
func (s *SQL) readReceipt(ctx context.Context, q querier, b []byte) (Receipt, error) {
	var st storedReceipt
	if err := json.Unmarshal(b, &st); err != nil {
		return Receipt{}, err
	}
	r := st.Receipt
	r.changeID = st.ChangeID
	p, err := propagationOf(ctx, q, r.changeID)
	r.Propagation = p
	return r, err
}

// Advance implements Store: the cursor only moves forward in the stream order; "" only touches
// the row.
func (s *SQL) Advance(ctx context.Context, consumer, cursor string) error {
	if _, err := s.DB.ExecContext(ctx, `INSERT INTO context_consumers (consumer_id, cursor, updated_at) VALUES ($1, $2, now())
		ON CONFLICT (consumer_id) DO UPDATE SET updated_at = now(),
		cursor = CASE WHEN EXCLUDED.cursor = '' THEN context_consumers.cursor
			WHEN context_consumers.cursor = '' THEN EXCLUDED.cursor
			WHEN (SELECT (created_at, id) FROM event_outbox WHERE id = (CASE WHEN pg_input_is_valid(EXCLUDED.cursor, 'uuid') THEN EXCLUDED.cursor::uuid END)) >
			     coalesce((SELECT (created_at, id) FROM event_outbox WHERE id = (CASE WHEN pg_input_is_valid(context_consumers.cursor, 'uuid') THEN context_consumers.cursor::uuid END)), (to_timestamp(0), '00000000-0000-0000-0000-000000000000'::uuid))
			THEN EXCLUDED.cursor ELSE context_consumers.cursor END`,
		consumer, cursor); err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return nil
}

// Receipt implements Store.
func (s *SQL) Receipt(ctx context.Context, id string) (Receipt, error) {
	var b []byte
	err := s.DB.QueryRowContext(ctx, `SELECT receipt FROM pip_ingest_dedupe WHERE operation = 'observation' AND receipt->>'receipt_id' = $1`, id).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return Receipt{}, ErrNotFound
	}
	if err != nil {
		return Receipt{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	r, err := s.readReceipt(ctx, s.DB, b)
	if err != nil {
		return Receipt{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return r, nil
}

// Values implements Store.
func (s *SQL) Values(ctx context.Context, typ, id string, names []string) ([]Value, int64, error) {
	l, err := s.Snapshot(ctx, []EntityKey{{Type: typ, ID: id}}, names)
	if err != nil {
		return nil, 0, err
	}
	return l[0].Values, l[0].Revision, nil
}

// snapshotQuery reads the revision and the values of names (empty: all) of every entity asked,
// in one statement: PostgreSQL runs a statement on one snapshot, so a commit is either seen for
// every entity or for none, without a transaction of its own. One row per value, or one row with
// no value for an entity that has none; n is the entity's place in the request (1-based).
const snapshotQuery = `SELECT k.n, coalesce(e.revision, 0), a.name, a.source, a.value, a.observed_at, coalesce(a.effective_expires_at, a.expires_at),
	a.quality, a.provenance, coalesce(a.revision, 0)
	FROM unnest($1::text[], $2::text[]) WITH ORDINALITY AS k(entity_type, entity_id, n)
	LEFT JOIN context_entities e ON e.entity_type = k.entity_type AND e.entity_id = k.entity_id
	LEFT JOIN pip_attributes a ON a.entity_type = k.entity_type AND a.entity_id = k.entity_id
		AND (cardinality($3::text[]) = 0 OR a.name = ANY($3::text[]))
	ORDER BY k.n, a.name, a.source`

// Snapshot implements Store: one statement, so every entity is read from the same snapshot (a
// commit between two entities is either seen for both or for none) in one round trip (D148: a
// read transaction per query was most of the policy context query's cost).
func (s *SQL) Snapshot(ctx context.Context, entities []EntityKey, names []string) ([]EntityValues, error) {
	types, ids := make([]string, len(entities)), make([]string, len(entities))
	for i, e := range entities {
		types[i], ids[i] = e.Type, e.ID
	}
	if names == nil {
		names = []string{} // all of them: a nil slice would be NULL, not empty
	}
	rows, err := s.DB.QueryContext(ctx, snapshotQuery, types, ids, names)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer rows.Close()
	out := make([]EntityValues, len(entities))
	last := int64(0)
	for rows.Next() {
		var n, rev int64
		var name, source sql.NullString
		v := Value{}
		var observed, exp sql.NullTime
		var value, quality, prov []byte
		if err := rows.Scan(&n, &rev, &name, &source, &value, &observed, &exp, &quality, &prov, &v.Revision); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		if n < 1 || n > int64(len(entities)) {
			return nil, fmt.Errorf("%w: entity %d of %d", ErrUnavailable, n, len(entities))
		}
		if n != last && last != 0 && s.afterEntity != nil {
			s.afterEntity()
		}
		last = n
		e := &out[n-1]
		e.Revision = rev
		if !name.Valid {
			continue // the entity has no value
		}
		v.EntityType, v.EntityID, v.Name, v.Source, v.Value, v.ObservedAt = entities[n-1].Type, entities[n-1].ID, name.String, source.String, value, observed.Time
		if exp.Valid {
			v.EffectiveExpiresAt = exp.Time
		}
		if len(quality) > 0 {
			_ = json.Unmarshal(quality, &v.Quality)
		} else {
			v.Quality.Status = "unknown" // a value from the older /pip/v1 path has no quality evidence
		}
		var p struct {
			EvidenceRefs []string `json:"evidence_refs"`
		}
		_ = json.Unmarshal(prov, &p)
		v.EvidenceRefs = p.EvidenceRefs
		e.Values = append(e.Values, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return out, nil
}

// ChangeOverlap is how far before the cursor's time Changes reads again: a transaction that
// took its time before another committed later can carry an earlier created_at. Consumers drop
// events whose id they have seen (duplicates are normal, RFC 0001 3.7).
const ChangeOverlap = 2 * time.Second

// MaxLateChanges bounds the overlap window read again on each call, nearest the cursor first
// (where a late commit lands). Above it (more than 2,500 events/s) only the newest are re-read.
const MaxLateChanges = 5000

// Changes implements Store. The cursor is the outbox id of the last event read. Events after it
// come by (created_at, id) keyset, so a page always moves on however many events share the
// overlap window; the window itself is read separately and marked Late (it used to be the start
// of the page, and more than limit events in it stopped the stream for good, 2026-10-22 C4).
func (s *SQL) Changes(ctx context.Context, after string, limit int) ([]Change, error) {
	if limit <= 0 {
		limit = 500
	}
	var out []Change
	if after != "" && !uuidText(after) {
		return nil, ErrCursorExpired
	}
	if after != "" {
		late, err := s.changes(ctx, `SELECT e.id::text, e.doc FROM event_outbox e, event_outbox c
			WHERE c.id = $1::uuid AND e.doc->>'type' = 'kr.ztop.context.v1'
			AND e.created_at >= c.created_at - $3::interval AND (e.created_at, e.id) < (c.created_at, c.id)
			ORDER BY e.created_at DESC, e.id DESC LIMIT $2`, true, after, MaxLateChanges, fmt.Sprintf("%d milliseconds", ChangeOverlap.Milliseconds()))
		if err != nil {
			return nil, err
		}
		slices.Reverse(late)
		out = late
	}
	// ORDER BY event_outbox.id: a bare id names the text column out, which sorted every page as
	// text instead of reading the keyset index (management V0012).
	next, err := s.changes(ctx, `SELECT id::text, doc FROM event_outbox WHERE doc->>'type' = 'kr.ztop.context.v1'
		AND ($1 = '' OR (created_at, id) > (SELECT created_at, id FROM event_outbox WHERE id = $1::uuid))
		ORDER BY created_at, event_outbox.id LIMIT $2`, false, after, limit)
	if err != nil {
		return nil, err
	}
	if after != "" && len(out) == 0 && len(next) == 0 {
		// nothing around the cursor: it may be gone (outbox rows are purged after delivery and
		// retention); reading from a missing cursor would find nothing, for good
		var kept bool
		if err := s.DB.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM event_outbox WHERE id = $1::uuid)`, after).Scan(&kept); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		if !kept {
			return nil, ErrCursorExpired
		}
	}
	return append(out, next...), nil
}

// uuidText tells whether s is a UUID in text form (a cursor this store gave out).
func uuidText(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case !strings.ContainsRune("0123456789abcdefABCDEF", c):
			return false
		}
	}
	return true
}

func (s *SQL) changes(ctx context.Context, q string, late bool, args ...any) ([]Change, error) {
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer rows.Close()
	var out []Change
	for rows.Next() {
		ch := Change{Late: late}
		if err := rows.Scan(&ch.Cursor, &ch.Event); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		out = append(out, ch)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return out, nil
}

// historyDoc is the stored observation: the producer's members plus what the server set.
func historyDoc(c Commit, at time.Time, rev int64) []byte {
	var m map[string]any
	b, _ := json.Marshal(c.Obs.Observation)
	_ = json.Unmarshal(b, &m)
	m["received_at"] = at
	m["digest"] = c.Obs.Digest
	m["context_revision"] = rev
	m["canonical_entity"] = map[string]string{"type": c.EntityType, "id": c.EntityID}
	if !c.Obs.EffectiveExpiresAt.IsZero() {
		m["effective_expires_at"] = c.Obs.EffectiveExpiresAt
	}
	out, _ := json.Marshal(m)
	return out
}

func nullInt(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	return &n.Int64
}

func ptr(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

// textArray renders names as a PostgreSQL text[] literal.
func textArray(names []string) string {
	if len(names) == 0 {
		return "{}"
	}
	b, _ := json.Marshal(names)
	s := string(b)
	return "{" + s[1:len(s)-1] + "}"
}
