// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: Connects the shared observation vectors to the validator, plus checks the vectors do not cover.

package contextcontract

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// vectorEnv builds the validator environment from the vectors' context block.
func vectorEnv(now time.Time) Env {
	b, _ := os.ReadFile("testdata/observation-vectors.json")
	var v struct {
		Context struct {
			AuthenticatedTenant string   `json:"authenticated_tenant"`
			AllowedSources      []string `json:"allowed_sources"`
			Catalog             map[string]struct {
				EntityTypes []string `json:"entity_types"`
				ValueSchema string   `json:"value_schema"`
				Dynamic     bool     `json:"dynamic"`
				MaxTTL      int      `json:"max_ttl_seconds"`
				Calculated  bool     `json:"calculated"`
			} `json:"catalog"`
			DefaultAuthority map[string]string `json:"default_authority"`
		} `json:"context"`
	}
	_ = json.Unmarshal(b, &v)
	c := v.Context
	return Env{
		Now:           func() time.Time { return now },
		Tenant:        c.AuthenticatedTenant,
		SourceAllowed: func(s string) bool { return contains(c.AllowedSources, s) },
		Catalog: func(name string) (Attribute, bool) {
			e, ok := c.Catalog[name]
			if !ok {
				return Attribute{}, false
			}
			return Attribute{Name: name, EntityTypes: e.EntityTypes, ValueSchema: e.ValueSchema, ValueType: "object", Dynamic: e.Dynamic,
				MaxTTL: time.Duration(e.MaxTTL) * time.Second, Calculated: e.Calculated}, true
		},
		DefaultAuthority: c.DefaultAuthority,
	}
}

func init() {
	validator = func(body []byte, now time.Time) (int, string, []string) {
		_, p := ValidateObservation(body, vectorEnv(now))
		if p == nil {
			return 202, "", nil
		}
		var codes []string
		for _, e := range p.Errors {
			codes = append(codes, e.Code)
		}
		return p.Status, p.Code, codes
	}
}

func TestValidDerivedValues(t *testing.T) {
	now := time.Date(2026, 10, 20, 3, 0, 0, 0, time.UTC)
	_, bodies := loadObservations(t, now)
	env := vectorEnv(now)
	env.SourceMaxTTL = func(string) time.Duration { return 60 * time.Second }
	v, p := ValidateObservation(bodies["valid risk score"], env)
	if p != nil {
		t.Fatal(p)
	}
	// expires_at now+300s, catalog cap 3600s, source cap 60s: the source cap wins.
	if !v.EffectiveExpiresAt.Equal(now.Add(60*time.Second)) || v.Authority != "https://auth.example.org/realms/ztop" || !strings.HasPrefix(v.Digest, "sha256:") {
		t.Fatalf("derived %+v", v)
	}
	// Same body with members reordered: same digest (the idempotency key does not see order).
	var m map[string]any
	_ = json.Unmarshal(bodies["valid risk score"], &m)
	re, _ := json.MarshalIndent(m, "", "  ")
	v2, _ := ValidateObservation(re, env)
	if v2 == nil || v2.Digest != v.Digest {
		t.Fatal("digest depends on layout")
	}
}

func TestValidateLimits(t *testing.T) {
	now := time.Now()
	env := vectorEnv(now)
	if _, p := ValidateObservation([]byte(strings.Repeat(" ", MaxObservationBytes+1)), env); p == nil || p.Status != 413 {
		t.Fatalf("size: %v", p)
	}
	deep := strings.Repeat(`{"a":`, 20) + "1" + strings.Repeat("}", 20)
	if _, p := ValidateObservation([]byte(deep), env); p == nil || p.Status != 400 || p.Errors[0].Code != "invalid_json" {
		t.Fatalf("depth: %v", p)
	}
	if _, p := ValidateObservation([]byte(`{"event_id":"a","event_id":"b"}`), env); p == nil || p.Errors[0].Code != "invalid_json" {
		t.Fatalf("duplicate member: %v", p)
	}
	_, bodies := loadObservations(t, now)
	env.Catalog = nil
	if _, p := ValidateObservation(bodies["valid risk score"], env); p != ErrCatalogNotReady {
		t.Fatalf("catalog not loaded: %v", p)
	}
	env = vectorEnv(now)
	env.SourceAllowed = func(string) bool { return true }
	var m map[string]any
	_ = json.Unmarshal(bodies["valid risk score"], &m)
	m["source_id"] = "pch-response-engine"
	b, _ := json.Marshal(m)
	if _, p := ValidateObservation(b, env); p == nil || p.Status != 403 {
		t.Fatalf("reserved source name accepted: %v", p)
	}
}

// D132: a Source writes only its allowed_attributes (namespaces with .*) about its allowed entity types.
func TestValidateSourceRights(t *testing.T) {
	now := time.Date(2026, 10, 20, 3, 0, 0, 0, time.UTC)
	_, bodies := loadObservations(t, now)
	body := bodies["valid risk score"]
	for _, c := range []struct {
		name   string
		rights Rights
		status int
		code   string
	}{
		{"namespace", Rights{Attributes: []string{"risk.*"}}, 0, ""},
		{"exact name, user allowed", Rights{Attributes: []string{"device.posture", "risk.score"}, EntityTypes: []string{"user"}}, 0, ""},
		{"no allowed_attributes = none", Rights{}, 403, "source_not_authorized"},
		{"other namespace", Rights{Attributes: []string{"device.*"}}, 403, "source_not_authorized"},
		{"prefix is not a namespace", Rights{Attributes: []string{"risk"}}, 403, "source_not_authorized"},
		{"entity type not allowed", Rights{Attributes: []string{"risk.*"}, EntityTypes: []string{"device"}}, 422, "entity_type_not_allowed"},
	} {
		env := vectorEnv(now)
		r := c.rights
		env.SourceRights = func(string) Rights { return r }
		_, p := ValidateObservation(body, env)
		switch {
		case c.status == 0 && p != nil:
			t.Errorf("%s: refused %v", c.name, p)
		case c.status != 0 && (p == nil || p.Status != c.status || p.Errors[0].Code != c.code):
			t.Errorf("%s: want %d %s, got %v", c.name, c.status, c.code, p)
		}
	}
}

// D179: device.posture compliance is noncompliant (device_posture.v1); the old spelling
// not-compliant is still taken in 0.9 and stored as noncompliant.
func TestLegacyCompliance(t *testing.T) {
	a := Attribute{Name: "device.posture", ValueType: "object", ValueSchema: "device_posture.v1"}
	for _, c := range []string{"compliant", "noncompliant", "not-compliant", "unknown"} {
		if p := checkValue(a, json.RawMessage(`{"compliance":"`+c+`"}`), 0, 100); p != nil {
			t.Errorf("%s refused: %+v", c, p)
		}
	}
	if p := checkValue(a, json.RawMessage(`{"compliance":"bad"}`), 0, 100); p == nil {
		t.Error("bad compliance taken")
	}
	got := string(LegacyCompliance(json.RawMessage(`{"compliance":"not-compliant","patch_level_days":12}`)))
	if got != `{"compliance":"noncompliant","patch_level_days":12}` {
		t.Errorf("converted: %s", got)
	}
	if got := string(LegacyCompliance(json.RawMessage(`{"compliance": "compliant"}`))); got != `{"compliance": "compliant"}` {
		t.Errorf("left alone: %s", got)
	}
}
