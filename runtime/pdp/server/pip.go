// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Interfaces for reading entity attributes from the PIP with validity and missing reasons.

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
}

// DetailedSource also reports validity and missing reasons. The PDP caps the decision ttl at
// the earliest expires_at and tells an expired attribute from an unknown one (KF-PIP-13, policy
// model v0.2 4.2).
type DetailedSource interface {
	Lookup(ctx context.Context, entityType, entityID string, names []string) (F2Result, error)
}

// PIPClient calls F2 POST /pip/v1/attributes.
type PIPClient struct {
	URL  string
	HTTP *http.Client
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
			Name      string     `json:"name"`
			Value     any        `json:"value"`
			ExpiresAt *time.Time `json:"expires_at"`
		} `json:"values"`
		Missing []struct {
			Name   string `json:"name"`
			Reason string `json:"reason"`
		} `json:"missing"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return F2Result{}, err
	}
	r := F2Result{Values: map[string]any{}, Until: map[string]time.Time{}, Missing: map[string]string{}}
	for _, v := range out.Values {
		r.Values[v.Name] = v.Value
		if v.ExpiresAt != nil {
			r.Until[v.Name] = *v.ExpiresAt
		}
	}
	for _, m := range out.Missing {
		r.Missing[m.Name] = m.Reason
	}
	return r, nil
}
