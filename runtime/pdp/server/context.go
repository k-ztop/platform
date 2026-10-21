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
	rs, err := c.LookupMany(ctx, []EntityLookup{{Type: et, ID: id, Names: names}})
	if err != nil {
		return F2Result{}, err
	}
	return rs[0], nil
}

// LookupMany implements ManySource: one query for several entities (the subject and its device,
// a permit used to cost four queries one after another). The query asks every entity for
// the union of the names; each result keeps only the names asked for that entity.
func (c *ContextClient) LookupMany(ctx context.Context, ls []EntityLookup) ([]F2Result, error) {
	var names []string
	seen := map[string]bool{}
	ents := make([]any, 0, len(ls))
	for _, l := range ls {
		ents = append(ents, map[string]any{"type": l.Type, "id": l.ID})
		for _, n := range l.Names {
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
	}
	attrs := make([]map[string]any, 0, len(names))
	for _, n := range names {
		a := map[string]any{"name": n}
		if m := c.MaxAge[n]; m > 0 {
			a["max_age_seconds"] = m
		}
		attrs = append(attrs, a)
	}
	body, _ := json.Marshal(map[string]any{"schema_version": "1.0", "tenant_id": c.Tenant, "consistency": "snapshot",
		"entities": ents, "attributes": attrs})
	//nolint:gosec // the PCH URL is the operator's configuration; the request only fills the JSON body
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+"/context/v1/query", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.HTTP.Do(req) //nolint:gosec // see above
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("context query status %d", res.StatusCode)
	}
	type entity struct {
		Type string `json:"type"`
		ID   string `json:"id"`
	}
	var snap struct {
		SnapshotID      string `json:"snapshot_id"`
		EntityRevisions []struct {
			Entity   entity `json:"entity"`
			Revision int64  `json:"revision"`
		} `json:"entity_revisions"`
		Values []struct {
			Entity          entity    `json:"entity"`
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
			Entity    entity `json:"entity"`
			Attribute string `json:"attribute"`
			Reason    string `json:"reason"`
		} `json:"missing"`
	}
	if err := json.NewDecoder(res.Body).Decode(&snap); err != nil {
		return nil, err
	}
	out := make([]F2Result, len(ls))
	asked := make([]map[string]bool, len(ls))
	for i, l := range ls {
		out[i] = F2Result{Values: map[string]any{}, Until: map[string]time.Time{}, Missing: map[string]string{}, Meta: map[string]AttributeMeta{},
			SnapshotID: snap.SnapshotID, Revision: -1}
		asked[i] = map[string]bool{}
		for _, n := range l.Names {
			asked[i][n] = true
		}
	}
	// which request entities an answer item is about (a device subject asks for itself twice);
	// a single-entity query, or an answer item without its entity, is about the first one
	at := func(e entity) []int {
		if len(ls) == 1 || e.Type == "" {
			return []int{0}
		}
		var is []int
		for i, l := range ls {
			if l.Type == e.Type && l.ID == e.ID {
				is = append(is, i)
			}
		}
		return is
	}
	for _, er := range snap.EntityRevisions {
		for _, i := range at(er.Entity) {
			if out[i].Revision < 0 {
				out[i].Revision = er.Revision
			}
		}
	}
	for _, v := range snap.Values {
		for _, i := range at(v.Entity) {
			if !asked[i][v.Attribute] {
				continue
			}
			r := &out[i]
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
	}
	for _, m := range snap.Missing {
		for _, i := range at(m.Entity) {
			if asked[i][m.Attribute] {
				out[i].Missing[m.Attribute] = m.Reason
			}
		}
	}
	return out, nil
}
