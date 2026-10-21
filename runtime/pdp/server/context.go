// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-20
// Purpose: ContextResolver of the PDP: reads the PCH policy context query instead of F2, keeping quality and validity.

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// ContextClient reads attributes with POST /context/v1/query and implements
// DetailedSource, so the decision code is the same as with F2. Differences from F2:
//   - the end of validity of a value is its usable_until (expiry and max age together);
//   - a value whose quality is unknown is not used: it is missing with QUALITY_INSUFFICIENT
//     (UseUnknownQuality: used as F2 does, for values of the older paths that carry no quality);
//   - every reason (NO_SOURCE, EXPIRED, STALE, UNKNOWN_ATTRIBUTE, AMBIGUOUS_ALIAS ...) is kept.
type ContextClient struct {
	URL    string
	Tenant string
	HTTP   *http.Client
	// MaxAge per attribute name for the query (0: the catalog's).
	MaxAge map[string]int
	// UseUnknownQuality uses values whose quality is unknown (written by /pip/v1, feeds, the
	// response engine) instead of reporting them missing: decisions then read what F2 gives.
	UseUnknownQuality bool
}

// Attributes implements AttributeSource.
func (c *ContextClient) Attributes(ctx context.Context, et, id string, names []string) (map[string]any, error) {
	r, err := c.Lookup(ctx, et, id, names)
	return r.Values, err
}

// Lookup implements DetailedSource.
func (c *ContextClient) Lookup(ctx context.Context, et, id string, names []string) (F2Result, error) {
	attrs := make([]map[string]any, 0, len(names))
	for _, n := range names {
		a := map[string]any{"name": n}
		if m := c.MaxAge[n]; m > 0 {
			a["max_age_seconds"] = m
		}
		attrs = append(attrs, a)
	}
	body, _ := json.Marshal(map[string]any{"schema_version": "1.0", "tenant_id": c.Tenant, "consistency": "snapshot",
		"entities": []any{map[string]any{"type": et, "id": id}}, "attributes": attrs})
	//nolint:gosec // the PCH URL is the operator's configuration; the request only fills the JSON body
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+"/context/v1/query", bytes.NewReader(body))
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
		return F2Result{}, fmt.Errorf("context query status %d", res.StatusCode)
	}
	var snap struct {
		SnapshotID      string `json:"snapshot_id"`
		EntityRevisions []struct {
			Revision int64 `json:"revision"`
		} `json:"entity_revisions"`
		Values []struct {
			Attribute       string    `json:"attribute"`
			Value           any       `json:"value"`
			ObservedAt      time.Time `json:"observed_at"`
			UsableUntil     time.Time `json:"usable_until"`
			SelectedSources []string  `json:"selected_sources"`
			Quality         struct {
				Status string `json:"status"`
			} `json:"quality"`
		} `json:"values"`
		Missing []struct {
			Attribute string `json:"attribute"`
			Reason    string `json:"reason"`
		} `json:"missing"`
	}
	if err := json.NewDecoder(res.Body).Decode(&snap); err != nil {
		return F2Result{}, err
	}
	r := F2Result{Values: map[string]any{}, Until: map[string]time.Time{}, Missing: map[string]string{}, Meta: map[string]AttributeMeta{},
		SnapshotID: snap.SnapshotID, Revision: -1}
	if len(snap.EntityRevisions) > 0 {
		r.Revision = snap.EntityRevisions[0].Revision
	}
	for _, v := range snap.Values {
		if v.Quality.Status == "unknown" && !c.UseUnknownQuality {
			r.Missing[v.Attribute] = "QUALITY_INSUFFICIENT"
			continue
		}
		r.Values[v.Attribute] = v.Value
		if !v.UsableUntil.IsZero() {
			r.Until[v.Attribute] = v.UsableUntil
		}
		src := ""
		if len(v.SelectedSources) > 0 {
			src = v.SelectedSources[0]
		}
		r.Meta[v.Attribute] = AttributeMeta{Source: src, ObservedAt: v.ObservedAt}
	}
	for _, m := range snap.Missing {
		r.Missing[m.Attribute] = m.Reason
	}
	return r, nil
}
