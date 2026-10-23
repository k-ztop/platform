// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-22
// Purpose: D175: a device known only by its MAC is looked up among the managed devices and trusted up to S.

package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/k-ztop/platform/runtime/pdp/server"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/testkit/fixtures"
)

// The PCH knows aa:bb:cc:dd:ee:01 as a managed, compliant device; any other MAC is unknown.
// Through a PEP whose contract has device_id (and device_id_kind): S is permitted with low
// device assurance, C is DENY_DEVICE + DEVICE_ID_WEAK, an unknown or malformed MAC is DENY_DEVICE
// + DEVICE_NOT_MANAGED, and a device id without the kind keeps its full trust (C permitted).
func TestDeviceByMAC(t *testing.T) {
	var asked []map[string]any
	pch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Entities []map[string]any `json:"entities"`
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		ok := map[string]any{"status": "complete"}
		until := time.Now().Add(time.Minute)
		posture := map[string]any{"device_id": "d-1", "managed": true, "compliance": "compliant"}
		vals, missing, revs := []any{}, []any{}, []any{}
		for _, e := range q.Entities {
			if e["type"] == "device" {
				asked = append(asked, e)
			}
			known := e["type"] == "device" && (e["id"] == "d-1" && e["authority"] == nil || e["id"] == "aa:bb:cc:dd:ee:01" && e["authority"] == "mac")
			switch {
			case known:
				revs = append(revs, map[string]any{"entity": e, "revision": 4})
				vals = append(vals, map[string]any{"entity": e, "attribute": "device.posture", "value": posture, "observed_at": time.Now(), "usable_until": until, "quality": ok})
			case e["type"] == "device":
				missing = append(missing, map[string]any{"entity": e, "attribute": "device.posture", "reason": "NO_SOURCE"})
			default:
				revs = append(revs, map[string]any{"entity": e, "revision": 2})
				vals = append(vals, map[string]any{"entity": e, "attribute": "risk.score", "value": map[string]any{"score": 5}, "observed_at": time.Now(), "usable_until": until, "quality": ok})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"snapshot_id": "s", "entity_revisions": revs, "values": vals, "missing": missing})
	}))
	defer pch.Close()
	content, _ := json.Marshal(fixtures.ModelBundleContent())
	b, err := policy.Load(context.Background(), fixtures.ModelRevision, content)
	if err != nil {
		t.Fatal(err)
	}
	peps := server.NewPepRegistry()
	// a RADIUS PEP carries out no obligation, so the model's restricted access for S (watermark)
	// cannot replace a failed device condition; pep-web can.
	if err := peps.Set([]byte(`[{"name":"web","capabilities":["download_block","watermark"],"attribute_contract":[
		{"name":"subject.properties.acr"},{"name":"subject.properties.device_id"},{"name":"subject.properties.device_id_kind"}]},
		{"name":"radius","capabilities":[],"attribute_contract":[
		{"name":"subject.properties.acr"},{"name":"subject.properties.device_id"},{"name":"subject.properties.device_id_kind"}]}]`)); err != nil {
		t.Fatal(err)
	}
	srv := server.New(server.Config{Tenant: fixtures.Tenant, PublicBase: "https://default.test", Insecure: true,
		PIP: &server.ContextClient{URL: pch.URL, Tenant: fixtures.Tenant, HTTP: pch.Client()}, Peps: peps})
	srv.SetBundle(b)
	api := httptest.NewServer(srv)
	defer api.Close()
	decide := func(grade, dev, kind string, pep ...string) []string {
		t.Helper()
		props := map[string]any{"acr": "loa3", "device_id": dev}
		if kind != "" {
			props["device_id_kind"] = kind
		}
		body, _ := json.Marshal(map[string]any{"subject": map[string]any{"type": "user", "id": "u-1", "properties": props},
			"resource": map[string]any{"type": "network", "id": "wifi", "properties": map[string]any{"n2sf_grade": grade}},
			"action":   map[string]any{"name": "read"}, "context": map[string]any{"pep_id": append(pep, "radius")[0], "network_zone": "internal"}})
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, api.URL+"/access/v1/evaluation", strings.NewReader(string(body)))
		res, err := api.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var d struct {
			Decision bool `json:"decision"`
			Context  struct {
				Reasons []string `json:"reason_codes"`
			} `json:"context"`
		}
		_ = json.NewDecoder(res.Body).Decode(&d)
		if d.Decision {
			return []string{"permit"}
		}
		return d.Context.Reasons
	}
	for _, c := range []struct {
		name, grade, dev, kind, want string
	}{
		{"managed MAC on S", "S", "AA-BB-CC-DD-EE-01", "mac", "permit"},
		{"managed MAC on C", "C", "aa:bb:cc:dd:ee:01", "mac", "DENY_DEVICE,DEVICE_ID_WEAK"},
		{"unknown MAC on S", "S", "aa:bb:cc:dd:ee:02", "mac", "DENY_DEVICE,DEVICE_NOT_MANAGED"},
		{"not a MAC", "S", "198.51.100.7", "mac", "DENY_DEVICE,DEVICE_NOT_MANAGED"},
		{"device id (certificate) on C", "C", "d-1", "", "permit"},
	} {
		if got := strings.Join(decide(c.grade, c.dev, c.kind), ","); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// through a PEP that can carry out the model's restricted access, an unknown MAC on S gets it
	if got := strings.Join(decide("S", "aa:bb:cc:dd:ee:02", "mac", "web"), ","); got != "permit" {
		t.Errorf("restricted access for an unknown MAC: %s", got)
	}
	for _, e := range asked {
		if e["authority"] == "mac" && e["id"] != "aa:bb:cc:dd:ee:01" && e["id"] != "aa:bb:cc:dd:ee:02" {
			t.Errorf("MAC asked unnormalized: %v", e)
		}
	}
}
