// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Test copy of the tables the store needs (V0001 event_outbox, V0006 pip_*, V0008 context columns, V0010 tombstones), for a scratch schema.

package contextstore

// testSchema recreates, in the scratch schema of ZTOP_CONTEXT_TEST_DSN, the tables of the
// management server migrations the store writes. The real ones are the management server's
// (V0001, V0006 and the V0008 draft of RFC 0001 3.13); keep this in step with them.
var testSchema = []string{
	`DROP TABLE IF EXISTS pip_ingest_dedupe, pip_attributes, pip_attribute_conflicts, context_entities, context_observations, context_consumers, context_tombstones, event_outbox`,
	`CREATE TABLE event_outbox (id uuid PRIMARY KEY, created_at timestamptz NOT NULL, doc jsonb NOT NULL, delivered_at timestamptz)`,
	`CREATE TABLE pip_attributes (entity_type text NOT NULL, entity_id text NOT NULL, name text NOT NULL, source text NOT NULL,
		value jsonb NOT NULL, observed_at timestamptz NOT NULL, expires_at timestamptz, static boolean NOT NULL DEFAULT false,
		PRIMARY KEY (entity_type, entity_id, name, source))`,
	`CREATE TABLE pip_attribute_conflicts (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, entity_type text NOT NULL,
		entity_id text NOT NULL, name text NOT NULL, sources text[] NOT NULL, at timestamptz NOT NULL)`,
	`CREATE TABLE pip_ingest_dedupe (source text NOT NULL, id text NOT NULL, seen_at timestamptz NOT NULL, PRIMARY KEY (source, id))`,
	// V0008 (RFC 0001 3.13)
	`ALTER TABLE pip_ingest_dedupe ADD COLUMN operation text NOT NULL DEFAULT 'ingest', ADD COLUMN digest text, ADD COLUMN state text,
		ADD COLUMN receipt jsonb, ADD COLUMN keep_until timestamptz`,
	`ALTER TABLE pip_attributes ADD COLUMN event_id text, ADD COLUMN quality jsonb, ADD COLUMN provenance jsonb,
		ADD COLUMN effective_expires_at timestamptz, ADD COLUMN source_epoch bigint, ADD COLUMN sequence bigint, ADD COLUMN revision bigint`,
	`CREATE TABLE context_entities (entity_type text NOT NULL, entity_id text NOT NULL, revision bigint NOT NULL, updated_at timestamptz NOT NULL,
		PRIMARY KEY (entity_type, entity_id))`,
	`CREATE TABLE context_observations (source text NOT NULL, event_id text NOT NULL, entity_type text NOT NULL, entity_id text NOT NULL,
		name text NOT NULL, doc jsonb NOT NULL, state text NOT NULL, revision bigint NOT NULL, observed_at timestamptz NOT NULL,
		received_at timestamptz NOT NULL, PRIMARY KEY (source, event_id))`,
	`CREATE TABLE context_consumers (consumer_id text PRIMARY KEY, cursor text NOT NULL, updated_at timestamptz NOT NULL)`,
	// V0010 (PCH-T12)
	`CREATE TABLE context_tombstones (entity_type text NOT NULL, entity_id text NOT NULL, name text NOT NULL, source text NOT NULL,
		at timestamptz NOT NULL, source_epoch bigint, sequence bigint, cause text NOT NULL CHECK (cause IN ('retraction', 'expiry')),
		keep_until timestamptz NOT NULL, PRIMARY KEY (entity_type, entity_id, name, source))`,
}
