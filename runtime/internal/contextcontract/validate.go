// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-20
// Purpose: The one observation validator used by the PCH path and the PDP direct path (RFC 0001 3.4, D140, D145).

package contextcontract

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
)

// Limits of one observation (RFC 0001 3.4, 3.12).
const (
	MaxObservationBytes  = 256 * 1024
	MaxExtensionBytes    = 32 * 1024
	MaxJSONDepth         = 16
	MaxFutureSkew        = 60 * time.Second
	reservedSourcePrefix = "pch-"
)

// Attribute is what the validator needs to know about one catalog entry.
type Attribute struct {
	Name string
	// EntityTypes the attribute may be observed on (empty: any).
	EntityTypes []string
	// ValueType is the catalog value_type (string, number, bool, list, object); empty: any.
	ValueType string
	// ValueSchema names a built-in value check: "risk.v1", "device_posture.v1" or "".
	ValueSchema string
	// Dynamic attributes need expires_at.
	Dynamic bool
	// MaxTTL caps observed_at to effective expiry (0: no cap).
	MaxTTL time.Duration
	// Calculated attributes need provenance.model_version and evidence_refs.
	Calculated bool
	// Nullable allows a null value.
	Nullable bool
	// AllowedSources may write it (empty: any source the sender may use).
	AllowedSources []string
}

// Env is what one check depends on besides the body.
type Env struct {
	Now func() time.Time
	// Tenant of the authenticated sender.
	Tenant string
	// SourceAllowed reports whether the sender may write as source (its Source registration).
	SourceAllowed func(source string) bool
	// SourceMaxTTL is the source's ttl cap (0: none).
	SourceMaxTTL func(source string) time.Duration
	// SourceRights are the write rights of a Source (allowed_attributes, allowed_entity_types,
	// D132). Nil: no Source-level limit (the caller checks elsewhere).
	SourceRights func(source string) Rights
	// Catalog returns the entry of an attribute; ok false = not in the catalog. Nil: catalog not
	// loaded yet, every observation is refused (503 catalog_not_ready, RFC 0001 3.5).
	Catalog func(name string) (Attribute, bool)
	// DefaultAuthority per entity type (RFC 0001 Q1); missing type = authority required.
	DefaultAuthority map[string]string
	// ScoreScale gives the range of a risk.v1 score from source by model (provenance.model_version):
	// known false = the Source registers score models and this is not one of them (rejected,
	// score_model_not_registered, PCH-T18). Nil: every score is on the common scale 0 to 100.
	ScoreScale func(source, model string) (lo, hi float64, known bool)
	// RequiredExtensions the policy bundle needs and this server knows (D140: an unknown required one is unsupported_extension).
	KnownExtensions    map[string]bool
	RequiredExtensions []string
}

// Rights is what a Source may write through /context/v1 (source.v1 allowed_attributes and
// allowed_entity_types).
type Rights struct {
	// Attributes are catalog names or namespaces ending in .* (risk.*); empty = none.
	Attributes []string
	// EntityTypes the Source may write about; empty = any the catalog allows.
	EntityTypes []string
}

// AllowsAttribute reports whether name is one of the Source's attributes or in one of its namespaces.
func (r Rights) AllowsAttribute(name string) bool {
	for _, a := range r.Attributes {
		if a == name || (strings.HasSuffix(a, ".*") && strings.HasPrefix(name, strings.TrimSuffix(a, "*"))) {
			return true
		}
	}
	return false
}

// FieldError is one problem.v1 errors[] item.
type FieldError struct {
	Path    string `json:"path"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Problem is a rejected observation: HTTP status, problem code (problems/<code>.md) and field errors.
type Problem struct {
	Status int
	Code   string
	Errors []FieldError
}

func (p *Problem) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d %s", p.Status, p.Code)
	for _, e := range p.Errors {
		fmt.Fprintf(&b, "; %s %s: %s", e.Path, e.Code, e.Message)
	}
	return b.String()
}

func reject(status int, code, path, field, msg string) *Problem {
	p := &Problem{Status: status, Code: code}
	if field != "" {
		p.Errors = []FieldError{{Path: path, Code: field, Message: msg}}
	}
	return p
}

func envelope(path, msg string) *Problem {
	return reject(400, "invalid_request", path, "invalid_envelope", msg)
}

func semantic(path, code, msg string) *Problem {
	return reject(422, "validation_failed", path, code, msg)
}

var (
	reTenant    = regexp.MustCompile(`^[a-z][a-z0-9-]{2,31}$`)
	reSource    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reAttribute = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	reSchemaRef = regexp.MustCompile(`^kr\.ztop\.attribute\.[a-z][a-z0-9_]*\.[0-9]+$`)
	reMAC       = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
	reExtension = regexp.MustCompile(`^[a-z][a-z0-9-]*(\.[a-z0-9_-]+)+$`)
)

// ErrCatalogNotReady is the problem for an observation before the first catalog load.
var ErrCatalogNotReady = &Problem{Status: 503, Code: "unavailable", Errors: []FieldError{{Path: "", Code: "catalog_not_ready", Message: "the attribute catalog is not loaded yet"}}}

// ValidateObservation runs every check of RFC 0001 3.4 on one body, in this order: size and JSON,
// envelope, tenant, source rights, catalog, value, times, entity authority. The first failing
// step answers (one problem per observation, so both paths give the same answer).
func ValidateObservation(body []byte, env Env) (*Valid, *Problem) {
	now := time.Now
	if env.Now != nil {
		now = env.Now
	}
	received := now().UTC()
	if len(body) > MaxObservationBytes {
		return nil, &Problem{Status: 413, Code: "payload_too_large"}
	}
	if depth(body) > MaxJSONDepth {
		return nil, reject(400, "invalid_request", "", "invalid_json", fmt.Sprintf("JSON nested deeper than %d", MaxJSONDepth))
	}
	digest, err := Digest(body)
	if err != nil {
		return nil, reject(400, "invalid_request", "", "invalid_json", err.Error())
	}
	var o Observation
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&o); err != nil {
		return nil, envelope(jsonPath(err), envelopeMessage(err))
	}
	if p := checkEnvelope(&o, body); p != nil {
		return nil, p
	}
	if o.TenantID != env.Tenant {
		return nil, &Problem{Status: 403, Code: "tenant_mismatch"}
	}
	if strings.HasPrefix(o.SourceID, reservedSourcePrefix) || env.SourceAllowed == nil || !env.SourceAllowed(o.SourceID) {
		return nil, reject(403, "forbidden", "/source_id", "source_not_authorized", "the sender may not write as this source")
	}
	if env.Catalog == nil {
		return nil, ErrCatalogNotReady
	}
	attr, ok := env.Catalog(o.Attribute)
	if !ok {
		return nil, semantic("/attribute", "unknown_attribute", o.Attribute+" is not in the catalog")
	}
	if len(attr.EntityTypes) > 0 && !contains(attr.EntityTypes, o.Entity.Type) {
		return nil, semantic("/entity/type", "entity_type_not_allowed", fmt.Sprintf("%s is not observed on %s", o.Attribute, o.Entity.Type))
	}
	if len(attr.AllowedSources) > 0 && !contains(attr.AllowedSources, o.SourceID) {
		return nil, reject(403, "forbidden", "/source_id", "source_not_authorized", "the source may not write "+o.Attribute)
	}
	if env.SourceRights != nil {
		r := env.SourceRights(o.SourceID)
		if !r.AllowsAttribute(o.Attribute) {
			return nil, reject(403, "forbidden", "/attribute", "source_not_authorized", "the source's allowed_attributes do not include "+o.Attribute)
		}
		if len(r.EntityTypes) > 0 && !contains(r.EntityTypes, o.Entity.Type) {
			return nil, semantic("/entity/type", "entity_type_not_allowed", "the source may not write about "+o.Entity.Type+" entities")
		}
	}
	if attr.Calculated && (o.Provenance.ModelVersion == "" || len(o.Provenance.EvidenceRefs) == 0) {
		return nil, envelope("/provenance", "a calculated attribute needs model_version and evidence_refs")
	}
	lo, hi := 0.0, 100.0
	if attr.ValueSchema == "risk.v1" && env.ScoreScale != nil {
		var known bool
		if lo, hi, known = env.ScoreScale(o.SourceID, o.Provenance.ModelVersion); !known {
			return nil, semantic("/provenance/model_version", "score_model_not_registered",
				"the source registers its score models and "+o.Provenance.ModelVersion+" is not one of them")
		}
	}
	if p := checkValue(attr, o.Value, lo, hi); p != nil {
		return nil, p
	}
	if attr.ValueSchema == "device_posture.v1" {
		o.Value = LegacyCompliance(o.Value)
	}
	for _, k := range env.RequiredExtensions {
		if _, sent := o.Extensions[k]; sent && !env.KnownExtensions[k] {
			return nil, semantic("/extensions/"+k, "unsupported_extension", "required extension "+k+" is not supported")
		}
	}
	v := &Valid{Observation: o, Digest: digest, ReceivedAt: received}
	// Times.
	if o.ObservedAt.After(received.Add(MaxFutureSkew)) {
		return nil, semantic("/observed_at", "expired_observation", "observed_at is more than 60 seconds in the future")
	}
	if o.ExpiresAt == nil {
		if attr.Dynamic {
			return nil, semantic("/expires_at", "expired_observation", "a dynamic attribute needs expires_at")
		}
	} else {
		exp := o.ExpiresAt.UTC()
		if !exp.After(o.ObservedAt) {
			return nil, semantic("/expires_at", "expired_observation", "expires_at must be after observed_at")
		}
		if attr.MaxTTL > 0 {
			exp = minTime(exp, o.ObservedAt.Add(attr.MaxTTL))
		}
		if env.SourceMaxTTL != nil {
			if ttl := env.SourceMaxTTL(o.SourceID); ttl > 0 {
				exp = minTime(exp, o.ObservedAt.Add(ttl))
			}
		}
		if !exp.After(received) {
			return nil, semantic("/expires_at", "expired_observation", "the observation has already expired")
		}
		v.EffectiveExpiresAt = exp
	}
	// Entity authority.
	v.Authority = o.Entity.Authority
	if v.Authority == "" {
		v.Authority = env.DefaultAuthority[o.Entity.Type]
		if v.Authority == "" {
			return nil, semantic("/entity/authority", "authority_required", "no default authority for "+o.Entity.Type+" entities")
		}
	}
	return v, nil
}

func checkEnvelope(o *Observation, body []byte) *Problem {
	var raw map[string]json.RawMessage
	_ = json.Unmarshal(body, &raw)
	switch {
	case o.SchemaVersion != SchemaVersion:
		return envelope("/schema_version", "schema_version must be "+SchemaVersion)
	case o.EventID == "" || len(o.EventID) > 128:
		return envelope("/event_id", "event_id needs 1 to 128 characters")
	case !reTenant.MatchString(o.TenantID):
		return envelope("/tenant_id", "bad tenant_id")
	case !reSource.MatchString(o.SourceID):
		return envelope("/source_id", "bad source_id")
	case o.Entity.Type == "" || o.Entity.ID == "" || len(o.Entity.Type) > 64 || len(o.Entity.ID) > 256 || len(o.Entity.Authority) > 512:
		return envelope("/entity", "entity needs type and id")
	case !reAttribute.MatchString(o.Attribute):
		return envelope("/attribute", "bad attribute name")
	case raw["value"] == nil:
		return envelope("/value", "value is required")
	case o.ObservedAt.IsZero():
		return envelope("/observed_at", "observed_at is required")
	case o.Quality.Status != "complete" && o.Quality.Status != "partial" && o.Quality.Status != "unknown":
		return envelope("/quality/status", "quality.status must be complete, partial or unknown")
	case o.Quality.Confidence == nil || *o.Quality.Confidence < 0 || *o.Quality.Confidence > 1 || math.IsNaN(*o.Quality.Confidence):
		return envelope("/quality/confidence", "quality.confidence must be 0 to 1")
	case o.Provenance.Producer == "" || o.Provenance.MappingVersion == "":
		return envelope("/provenance", "provenance needs producer and mapping_version")
	case !reSchemaRef.MatchString(o.Provenance.SchemaRef):
		return envelope("/provenance/schema_ref", "schema_ref must be kr.ztop.attribute.<name>.<version>")
	case (o.SourceEpoch == nil) != (o.Sequence == nil):
		return envelope("/sequence", "source_epoch and sequence come together")
	case o.SourceEpoch != nil && (*o.SourceEpoch < 0 || *o.Sequence < 0):
		return envelope("/sequence", "source_epoch and sequence are not negative")
	}
	// Server-set members are not part of the struct, so DisallowUnknownFields refused them above.
	size := 0
	for k, v := range o.Extensions {
		if !reExtension.MatchString(k) {
			return envelope("/extensions/"+k, "extension keys are reverse-DNS names")
		}
		if t := bytes.TrimSpace(v); len(t) == 0 || t[0] != '{' {
			return envelope("/extensions/"+k, "an extension is an object")
		}
		size += len(v)
	}
	if size > MaxExtensionBytes {
		return &Problem{Status: 413, Code: "payload_too_large", Errors: []FieldError{{Path: "/extensions", Code: "payload_too_large", Message: "extensions over 32 KiB"}}}
	}
	return nil
}

// LegacyCompliance turns the old spelling "not-compliant" of a device.posture compliance into
// "noncompliant" (device_posture.v1, the CAEP-aligned value, D179). Accepted through 0.9; 1.0
// takes only the spec values. Anything else is returned as it is.
func LegacyCompliance(raw json.RawMessage) json.RawMessage {
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&m) != nil || m["compliance"] != "not-compliant" {
		return raw
	}
	m["compliance"] = "noncompliant"
	b, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return b
}

// checkValue applies the catalog value type and the built-in value schemas. Strings are never
// turned into numbers. A risk.v1 score must be in [lo, hi]: the common scale 0 to 100, or the
// range of the Source's registered model (PCH-T18).
func checkValue(a Attribute, raw json.RawMessage, lo, hi float64) *Problem {
	t := bytes.TrimSpace(raw)
	bad := func(msg string) *Problem { return semantic("/value", "value_schema_invalid", msg) }
	if string(t) == "null" {
		if a.Nullable {
			return nil
		}
		return bad("null is not a value of " + a.Name)
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(t))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return bad("value is not JSON")
	}
	switch a.ValueType {
	case "string":
		if _, ok := v.(string); !ok {
			return bad("value must be a string")
		}
	case "number":
		if _, ok := v.(json.Number); !ok {
			return bad("value must be a number")
		}
	case "bool":
		if _, ok := v.(bool); !ok {
			return bad("value must be true or false")
		}
	case "list":
		if _, ok := v.([]any); !ok {
			return bad("value must be a list")
		}
	case "object":
		if _, ok := v.(map[string]any); !ok {
			return bad("value must be an object")
		}
	}
	switch a.ValueSchema {
	case "risk.v1":
		m, ok := v.(map[string]any)
		if !ok {
			return bad("risk.score is an object {score, ...}")
		}
		n, ok := m["score"].(json.Number)
		if !ok {
			return bad("score must be a number")
		}
		f, err := n.Float64()
		if err != nil || f < lo || f > hi {
			return bad(fmt.Sprintf("score must be %g to %g", lo, hi))
		}
	case "device_posture.v1":
		m, ok := v.(map[string]any)
		if !ok {
			return bad("device.posture is an object")
		}
		if c, ok := m["compliance"]; ok {
			s, _ := c.(string)
			if s != "compliant" && s != "noncompliant" && s != "not-compliant" && s != "unknown" {
				return bad("compliance must be compliant, noncompliant or unknown")
			}
		}
		if ma, ok := m["mac_addresses"]; ok { // D175: the managed device list RADIUS MACs are looked up in
			l, isList := ma.([]any)
			if !isList || len(l) > 32 {
				return bad("mac_addresses is a list of at most 32 MAC addresses")
			}
			for _, x := range l {
				if s, _ := x.(string); !reMAC.MatchString(s) {
					return bad("mac_addresses are lower case with colons, e.g. aa:bb:cc:dd:ee:ff")
				}
			}
		}
		if mg, ok := m["managed"]; ok {
			if _, isBool := mg.(bool); !isBool {
				return bad("managed must be true or false")
			}
		}
	}
	return nil
}

// depth returns the deepest nesting of objects and arrays (outside strings).
func depth(b []byte) int {
	d, maxD, inStr, esc := 0, 0, false, false
	for _, c := range b {
		switch {
		case esc:
			esc = false
		case inStr && c == '\\':
			esc = true
		case c == '"':
			inStr = !inStr
		case inStr:
		case c == '{' || c == '[':
			d++
			maxD = max(maxD, d)
		case c == '}' || c == ']':
			d--
		}
	}
	return maxD
}

func jsonPath(err error) string {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) && te.Field != "" {
		return "/" + strings.ReplaceAll(te.Field, ".", "/")
	}
	if s := err.Error(); strings.HasPrefix(s, "json: unknown field ") {
		return "/" + strings.Trim(strings.TrimPrefix(s, "json: unknown field "), `"`)
	}
	return ""
}

func envelopeMessage(err error) string {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		return fmt.Sprintf("%s has the wrong type (%s)", te.Field, te.Value)
	}
	var pe *time.ParseError
	if errors.As(err, &pe) {
		return "times are RFC 3339"
	}
	if strings.HasPrefix(err.Error(), "json: unknown field ") {
		return "unknown member " + strings.TrimPrefix(err.Error(), "json: unknown field ") + " (extensions go under extensions)"
	}
	return "body does not match the observation envelope"
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
