// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Interfaces for reading entity attributes from the PIP with validity and missing reasons.

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
)

// AttributeSource reads subject attributes (F2).
type AttributeSource interface {
	Attributes(ctx context.Context, entityType, entityID string, names []string) (map[string]any, error)
}

// F2Result is one F2 answer: values, when each stops being valid (expires_at) and why the
// others are missing (NO_SOURCE, EXPIRED).
type F2Result struct {
	Values  map[string]any
	Until   map[string]time.Time
	Missing map[string]string
	// Meta keeps where each value came from (source, observed_at, stale); the F2 answer has
	// them and they used to be dropped (RFC 0001 3.14).
	Meta map[string]AttributeMeta
	// SnapshotID and Revision come from the policy context query (ContextClient): the
	// snapshot read and the entity's context revision. Empty and -1 with F2.
	SnapshotID string
	Revision   int64
}

// DetailedSource also reports validity and missing reasons. The PDP caps the decision ttl at
// the earliest expires_at and tells an expired attribute from an unknown one (KF-PIP-13, policy
// model v0.2 4.2).
type DetailedSource interface {
	Lookup(ctx context.Context, entityType, entityID string, names []string) (F2Result, error)
}

// EntityLookup is one entity of a ManySource lookup and the names asked for it.
type EntityLookup struct {
	Type, ID string
	// Kind is the alias kind of ID when it is not the canonical id: "mac" for a device the PEP
	// knows only by its MAC (D175). The policy context query sends it as the entity authority,
	// which the PCH resolves through its alias table; other sources do not resolve it.
	Kind  string
	Names []string
	// MaxAge per name the policies declared (required_context max_age_seconds); the shorter of
	// it and the client's own wins.
	MaxAge map[string]int
}

// ask adds one required_context item to the lookup.
func (l *EntityLookup) ask(r policy.ContextRequirement) {
	if !slices.Contains(l.Names, r.Name) {
		l.Names = append(l.Names, r.Name)
	}
	if r.MaxAgeSeconds > 0 {
		if l.MaxAge == nil {
			l.MaxAge = map[string]int{}
		}
		if m := l.MaxAge[r.Name]; m == 0 || r.MaxAgeSeconds < m {
			l.MaxAge[r.Name] = r.MaxAgeSeconds
		}
	}
}

// ManySource reads several entities in one call, results in the order asked (the policy
// context query, D148). The PDP uses it for the subject and its device together and for the
// revision check after a permit.
type ManySource interface {
	LookupMany(ctx context.Context, ls []EntityLookup) ([]F2Result, error)
}

// AttributeMeta is the evidence of one value.
type AttributeMeta struct {
	Source     string
	ObservedAt time.Time
	Stale      bool
}

// PIPClient calls F2 POST /pip/v1/attributes.
type PIPClient struct {
	URL  string
	HTTP *http.Client
	// StaleAsMissing turns a value F2 marks stale (older than its catalog max_age) into a
	// missing one with reason STALE instead of using it as current (D140).
	StaleAsMissing bool
}

// Attributes implements AttributeSource. Missing values are left out.
func (c *PIPClient) Attributes(ctx context.Context, et, id string, names []string) (map[string]any, error) {
	r, err := c.Lookup(ctx, et, id, names)
	return r.Values, err
}

// Lookup implements DetailedSource.
func (c *PIPClient) Lookup(ctx context.Context, et, id string, names []string) (F2Result, error) {
	body, _ := json.Marshal(map[string]any{"entities": []any{map[string]any{"type": et, "id": id}}, "names": names})
	//nolint:gosec // the PIP URL is the operator's configuration; the request only fills the JSON body
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+"/pip/v1/attributes", bytes.NewReader(body))
	if err != nil {
		return F2Result{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.HTTP.Do(req) //nolint:gosec // see above
	if err != nil {
		return F2Result{}, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return F2Result{}, fmt.Errorf("F2 status %d", res.StatusCode)
	}
	var out struct {
		Values []struct {
			Name       string     `json:"name"`
			Value      any        `json:"value"`
			ExpiresAt  *time.Time `json:"expires_at"`
			Source     string     `json:"source"`
			ObservedAt time.Time  `json:"observed_at"`
			Stale      bool       `json:"stale"`
		} `json:"values"`
		Missing []struct {
			Name   string `json:"name"`
			Reason string `json:"reason"`
		} `json:"missing"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return F2Result{}, err
	}
	r := F2Result{Values: map[string]any{}, Until: map[string]time.Time{}, Missing: map[string]string{}, Meta: map[string]AttributeMeta{}, Revision: -1}
	for _, v := range out.Values {
		if v.Stale && c.StaleAsMissing {
			r.Missing[v.Name] = "STALE"
			continue
		}
		r.Values[v.Name] = v.Value
		r.Meta[v.Name] = AttributeMeta{Source: v.Source, ObservedAt: v.ObservedAt, Stale: v.Stale}
		if v.ExpiresAt != nil {
			r.Until[v.Name] = *v.ExpiresAt
		}
	}
	for _, m := range out.Missing {
		r.Missing[m.Name] = m.Reason
	}
	return r, nil
}
