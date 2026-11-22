// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Observation types of the PCH policy context contract (spec data-model/observation.v1, RFC 0001 3.4).

package contextcontract

import (
	"encoding/json"
	"time"
)

// SchemaVersion is the contract version this package checks.
const SchemaVersion = "1.0"

// EntityRef is data-model/context_entity_ref.v1: type, id and the authority that issued the id.
type EntityRef struct {
	Type      string `json:"type"`
	ID        string `json:"id"`
	Authority string `json:"authority,omitempty"`
}

// Quality is ObservationQuality.
type Quality struct {
	Status     string   `json:"status"`
	Confidence *float64 `json:"confidence"`
}

// Provenance is ObservationProvenance.
type Provenance struct {
	Producer       string   `json:"producer"`
	SchemaRef      string   `json:"schema_ref"`
	MappingVersion string   `json:"mapping_version"`
	ModelVersion   string   `json:"model_version,omitempty"`
	EvidenceRefs   []string `json:"evidence_refs,omitempty"`
}

// Observation is data-model/observation.v1. The JSON member names are those of the spec; a
// test in runtime/pip reads the spec examples into both this and the generated model.
type Observation struct {
	SchemaVersion string                     `json:"schema_version"`
	EventID       string                     `json:"event_id"`
	TenantID      string                     `json:"tenant_id"`
	SourceID      string                     `json:"source_id"`
	Entity        EntityRef                  `json:"entity"`
	Attribute     string                     `json:"attribute"`
	Value         json.RawMessage            `json:"value"`
	ObservedAt    time.Time                  `json:"observed_at"`
	ExpiresAt     *time.Time                 `json:"expires_at,omitempty"`
	Quality       Quality                    `json:"quality"`
	Provenance    Provenance                 `json:"provenance"`
	SourceEpoch   *int64                     `json:"source_epoch,omitempty"`
	Sequence      *int64                     `json:"sequence,omitempty"`
	Extensions    map[string]json.RawMessage `json:"extensions,omitempty"`
}

// Valid is an observation that passed every check, with what the server derived from it.
type Valid struct {
	Observation
	// Authority is the resolved authority (the entity's, or the tenant default for its type).
	Authority string
	// EffectiveExpiresAt = min(expires_at, observed_at + catalog max ttl, observed_at + source max ttl);
	// zero for a static attribute without expires_at.
	EffectiveExpiresAt time.Time
	// Digest is the idempotency digest of the body (sha256 over RFC 8785).
	Digest string
	// ReceivedAt is the server time of the check.
	ReceivedAt time.Time
}
