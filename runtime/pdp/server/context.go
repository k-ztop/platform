// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-20
// Purpose: ContextResolver of the PDP: reads the PCH policy context query instead of F2, keeping quality and validity (RFC 0001 3.14).

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// ContextClient reads attributes with POST /context/v1/query (RFC 0001 3.6) and implements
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

	// noSelector is set once the PCH refused entity_types (an older PCH): every entity is then
	// asked for every name, as before.
	noSelector atomic.Bool
}

// contextQuery is the body of POST /context/v1/query (RFC 0001 3.6).
type contextQuery struct {
	SchemaVersion string           `json:"schema_version"`
	TenantID      string           `json:"tenant_id"`
	Consistency   string           `json:"consistency"`
	Entities      []queryEntity    `json:"entities"`
	Attributes    []queryAttribute `json:"attributes"`
}

type queryEntity struct {
	Type      string `json:"type"`
	ID        string `json:"id"`
	Authority string `json:"authority,omitempty"`
}

type queryAttribute struct {
	Name          string   `json:"name"`
	MaxAgeSeconds int      `json:"max_age_seconds,omitempty"`
	EntityTypes   []string `json:"entity_types,omitempty"`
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
// D148: a permit used to cost four queries one after another). A name only some entities ask for
// carries their entity types (entity_types), so the PCH answers it for those only (required_context
// per entity, design 01 7); each result keeps only the names asked for that entity.
func (c *ContextClient) LookupMany(ctx context.Context, ls []EntityLookup) ([]F2Result, error) {
	var names []string
	types := map[string][]string{} // entity types asking for a name
	askers := map[string]int{}
	maxAge := map[string]int{}
	ents := make([]queryEntity, 0, len(ls))
	for _, l := range ls {
		ents = append(ents, queryEntity{Type: l.Type, ID: l.ID, Authority: l.Kind})
		for _, n := range l.Names {
			if askers[n] == 0 {
				names = append(names, n)
				if m := c.MaxAge[n]; m > 0 {
					maxAge[n] = m
				}
			}
			askers[n]++
			if !slices.Contains(types[n], l.Type) {
				types[n] = append(types[n], l.Type)
			}
			if m := l.MaxAge[n]; m > 0 && (maxAge[n] == 0 || m < maxAge[n]) {
				maxAge[n] = m
			}
		}
	}
	selected := !c.noSelector.Load()
	query := func(selectors bool) (*http.Response, bool, error) {
		used := false
		attrs := make([]queryAttribute, 0, len(names))
		for _, n := range names {
			a := queryAttribute{Name: n, MaxAgeSeconds: maxAge[n]}
			if selectors && askers[n] < len(ls) {
				a.EntityTypes = types[n]
				used = true
			}
			attrs = append(attrs, a)
		}
		body, _ := json.Marshal(contextQuery{SchemaVersion: "1.0", TenantID: c.Tenant, Consistency: "snapshot", Entities: ents, Attributes: attrs})
		//nolint:gosec // the PCH URL is the operator's configuration; the request only fills the JSON body
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+"/context/v1/query", bytes.NewReader(body))
		if err != nil {
			return nil, used, err
		}
		req.Header.Set("Content-Type", "application/json")
		res, err := c.HTTP.Do(req) //nolint:gosec // see above
		return res, used, err
	}
	res, used, err := query(selected)
	if err != nil {
		return nil, err
	}
	if res.StatusCode == http.StatusBadRequest && used {
		// a PCH before entity_types refuses the member: ask it the union from now on (DV-RC6)
		_ = res.Body.Close()
		c.noSelector.Store(true)
		if res, _, err = query(false); err != nil {
			return nil, err
		}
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
	// encoding/json/v2 without the v1 case-insensitive member matching (PF-3: reading the answer
	// was 10% of the PDP's CPU); the PCH writes the member names exactly
	if err := jsonv2.UnmarshalRead(res.Body, &snap, jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true)); err != nil {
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
	var atBuf [4]int
	at := func(e entity) []int {
		if len(ls) == 1 || e.Type == "" {
			atBuf[0] = 0
			return atBuf[:1]
		}
		is := atBuf[:0]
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
