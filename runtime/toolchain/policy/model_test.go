// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for policy models, using the platform default policy resources.

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// defaults reads the platform default resources (policies/, D129) as kind -> name -> spec JSON.
func defaults(t *testing.T) map[string]map[string]json.RawMessage {
	t.Helper()
	out := map[string]map[string]json.RawMessage{}
	files, _ := filepath.Glob("../../../policies/*/*.yaml")
	if len(files) == 0 {
		t.Fatal("no default policy files")
	}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // test fixture path
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		for {
			var doc struct {
				Kind     string `yaml:"kind"`
				Metadata struct {
					TenantID string `yaml:"tenant_id"`
					Name     string `yaml:"name"`
				} `yaml:"metadata"`
				Spec any `yaml:"spec"`
			}
			if err := dec.Decode(&doc); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			if doc.Metadata.TenantID != "platform" {
				t.Errorf("%s %s: platform defaults use tenant_id platform", f, doc.Metadata.Name)
			}
			js, err := json.Marshal(doc.Spec)
			if err != nil {
				t.Fatalf("%s %s: %v", f, doc.Metadata.Name, err)
			}
			if out[doc.Kind] == nil {
				out[doc.Kind] = map[string]json.RawMessage{}
			}
			if _, dup := out[doc.Kind][doc.Metadata.Name]; dup {
				t.Errorf("%s %s twice", doc.Kind, doc.Metadata.Name)
			}
			out[doc.Kind][doc.Metadata.Name] = js
		}
	}
	return out
}

func strict(t *testing.T, raw json.RawMessage, v any) {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		t.Fatalf("%s: %v", raw[:min(len(raw), 60)], err)
	}
}

func TestDefaultModels(t *testing.T) {
	d := defaults(t)
	for _, name := range []string{"n2sf", "nist", "kzta"} {
		var m Model
		strict(t, d["PolicyModel"][name], &m)
		if !m.ReadOnly || m.ModelVersion != 1 || m.Framework != name {
			t.Errorf("%s: read_only, model_version 1 and framework %s expected", name, name)
		}
		if p := m.Check(); len(p) > 0 {
			t.Errorf("model %s:\n  %s", name, strings.Join(p, "\n  "))
		}
		if d["PolicySet"][m.Allow.PolicySet] == nil {
			t.Errorf("%s: policy set %s missing", name, m.Allow.PolicySet)
		}
		for _, r := range m.Response.DetectionRules {
			if d["DetectionRule"][r] == nil {
				t.Errorf("%s: detection rule %s missing", name, r)
			}
		}
		for _, r := range m.Response.ResponseRules {
			raw := d["ResponseRule"][r]
			if raw == nil {
				t.Errorf("%s: response rule %s missing", name, r)
				continue
			}
			var rr struct {
				Playbooks []string `json:"playbooks"`
				When      struct {
					Incidents []string `json:"incidents"`
				} `json:"when"`
			}
			_ = json.Unmarshal(raw, &rr)
			for _, p := range rr.Playbooks {
				if d["Playbook"][p] == nil {
					t.Errorf("response rule %s: playbook %s missing", r, p)
				}
			}
		}
	}
	// PB-6, PB-8 and PB-9 are off and need approval (v0.2 8.4).
	for _, n := range []string{"ztop-pb-6", "ztop-pb-8", "ztop-pb-9"} {
		var p struct {
			Enabled   bool   `json:"enabled"`
			Execution string `json:"execution"`
		}
		_ = json.Unmarshal(d["Playbook"][n], &p)
		if p.Enabled || p.Execution != "approval" {
			t.Errorf("%s: must be off and approval", n)
		}
	}
}

// tenantBundle builds a tenant bundle from the defaults with the given model and extra sites.
func tenantBundle(t *testing.T, model string, sites map[string]any) *Bundle {
	t.Helper()
	d := defaults(t)
	var ps map[string]any
	_ = json.Unmarshal(d["PolicySet"]["ztop-base"], &ps)
	var pol map[string]any
	_ = json.Unmarshal(d["Policy"]["ztop-base-actions"], &pol)
	var md map[string]any
	_ = json.Unmarshal(d["PolicyModel"][model], &md)
	all := map[string]any{"default": map[string]any{"default": true, "resources": map[string]any{}, "model_ref": map[string]any{"name": model}}}
	for k, v := range sites {
		all[k] = v
	}
	c := map[string]any{
		"policy_sets": map[string]any{"ztop-base": ps},
		"policies":    map[string]any{"ztop-base-actions": map[string]any{"version": 1, "spec": pol}},
		"models":      map[string]any{model: md},
		"sites":       all,
		"resources":   map[string]any{"doc": map[string]any{"type": "web_page", "id": "/registered", "n2sf_grade": "C", "site_ref": "default"}},
	}
	b, _ := json.Marshal(c)
	bun, err := Load(context.Background(), "default:tenant@1", b)
	if err != nil {
		t.Fatal(err)
	}
	return bun
}

var now = time.Date(2026, 10, 18, 9, 0, 0, 0, time.UTC)

// request: user u-1 on device d-7, loa/amr given, resource grade g, action a.
func request(g, a, acr string, amr ...string) map[string]any {
	am := []any{}
	for _, x := range amr {
		am = append(am, x)
	}
	return map[string]any{
		"subject":  map[string]any{"type": "user", "id": "u-1", "properties": map[string]any{"acr": acr, "amr": am, "device_id": "d-7", "auth_time": float64(now.Unix() - 60), "clearance": "C"}},
		"resource": map[string]any{"type": "web_page", "id": "/doc", "properties": map[string]any{"n2sf_grade": g}},
		"action":   map[string]any{"name": a},
		"context":  map[string]any{"network_zone": "internal", "session_id": "s-1"},
	}
}

var everything = []string{"subject.properties.acr", "subject.properties.amr", "subject.properties.device_id", "subject.properties.auth_time",
	"subject.properties.clearance", "subject.properties.groups", "subject.properties.roles"}

func posture(managed bool, compliance string) map[string]any {
	return map[string]any{"device_id": "d-7", "managed": managed, "compliance": compliance, "last_seen": "2026-10-18T08:59:00Z", "source": "edr"}
}

func decideIn(t *testing.T, b *Bundle, in Input) Result {
	t.Helper()
	if in.Now.IsZero() {
		in.Now = now
	}
	if in.Contract == nil {
		in.Contract = everything
	}
	r, err := b.Decide(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestModelScenarios is the decision table of policy model v0.2 8.5 (NIST SP 1800-35).
func TestModelScenarios(t *testing.T) {
	b := tenantBundle(t, "n2sf", nil)
	risk := func(s int) map[string]any { return map[string]any{"score": float64(s)} }
	good := map[string]any{AttrRisk: risk(10), AttrPosture: posture(true, "compliant"), AttrClearance: "C"}
	cases := []struct {
		name    string
		in      Input
		outcome string
		code    string
	}{
		{"B-1 permit (S, managed, loa2)", Input{Request: request("S", "read", "loa2", "pwd", "otp"), Attributes: good}, "permit", AllowPolicy},
		{"O any device loa1", Input{Request: request("O", "read", "loa1", "pwd"), Attributes: map[string]any{}}, "permit", AllowPolicy},
		{"C-4 device not compliant on C", Input{Request: request("C", "read", "loa3", "hwk"), Attributes: map[string]any{AttrRisk: risk(10), AttrPosture: posture(true, "noncompliant")}}, "deny", DenyDevice},
		{"C-4 step-up does not lift the device", Input{Request: request("C", "read", "loa1", "pwd"), Attributes: map[string]any{AttrRisk: risk(10), AttrPosture: posture(false, "unknown")}}, "deny", DenyDevice},
		{"posture unknown = evaluation error", Input{Request: request("S", "read", "loa2"), Attributes: map[string]any{AttrRisk: risk(10)}, Missing: map[string]string{AttrPosture: "EXPIRED"}}, "error", EvalAttributeExpired},
		{"loa below the cell = pending", Input{Request: request("S", "read", "loa1", "pwd"), Attributes: good}, "pending", StepUpRequired},
		{"C needs phishing resistance", Input{Request: request("C", "read", "loa3", "pwd", "otp"), Attributes: good}, "pending", StepUpRequired},
		{"C permit with hwk", Input{Request: request("C", "read", "loa3", "hwk"), Attributes: good}, "permit", AllowPolicy},
		{"B-8 sensitive action needs fresh auth", Input{Request: withAllowed(withAuthAge(request("C", "download", "loa3", "hwk"), 900), "download"), Attributes: good}, "pending", StepUpRequired},
		{"risk at deny", Input{Request: request("S", "read", "loa2"), Attributes: map[string]any{AttrRisk: risk(75), AttrPosture: posture(true, "compliant")}}, "deny", DenyRisk},
		{"risk band asks loa3", Input{Request: request("S", "read", "loa2"), Attributes: map[string]any{AttrRisk: risk(50), AttrPosture: posture(true, "compliant")}}, "pending", StepUpRequired},
		{"no risk on S = error", Input{Request: request("S", "read", "loa2"), Attributes: map[string]any{AttrPosture: posture(true, "compliant")}}, "error", EvalAttributeMissing},
		{"remote on C", Input{Request: withZone(request("C", "read", "loa3", "hwk"), "internet"), Attributes: good}, "deny", DenyNetwork},
		{"external on C has no access", Input{Request: withGroups(request("C", "read", "loa3", "hwk"), "external"), Attributes: good}, "deny", DenyCell},
		{"action outside the permissions", Input{Request: request("S", "delete", "loa2"), Attributes: good}, "deny", DenyNoPolicy},
		{"no obligations: capabilities not needed", Input{Request: withAllowed(request("S", "read", "loa2"), "x"), Attributes: good, Capabilities: []string{"record"}}, "permit", AllowPolicy},
		{"clearance below C", Input{Request: request("C", "read", "loa3", "hwk"), Attributes: map[string]any{AttrRisk: risk(10), AttrPosture: posture(true, "compliant"), AttrClearance: "S"}}, "deny", DenyGrade},
		{"too many sessions on C", Input{Request: request("C", "read", "loa3", "hwk"), Attributes: map[string]any{AttrRisk: risk(10), AttrPosture: posture(true, "compliant"), AttrClearance: "C", AttrActiveSessions: float64(2)}}, "deny", DenyConcurrency},
	}
	for _, c := range cases {
		r := decideIn(t, b, c.in)
		if r.Outcome() != c.outcome || !slices.Contains(r.ReasonCodes, c.code) {
			t.Errorf("%s: %s %v (stages %+v), want %s %s", c.name, r.Outcome(), r.ReasonCodes, r.Stages, c.outcome, c.code)
		}
		if r.Model != "n2sf" || r.Site != "default" {
			t.Errorf("%s: model %s site %s", c.name, r.Model, r.Site)
		}
		if !r.Allow && r.TTL != 0 {
			t.Errorf("%s: non-permit with ttl %d", c.name, r.TTL)
		}
	}
}

func withAuthAge(req map[string]any, age int64) map[string]any {
	req["subject"].(map[string]any)["properties"].(map[string]any)["auth_time"] = float64(now.Unix() - age)
	return req
}

func withZone(req map[string]any, z string) map[string]any {
	req["context"].(map[string]any)["network_zone"] = z
	return req
}

func withGroups(req map[string]any, g ...string) map[string]any {
	l := []any{}
	for _, x := range g {
		l = append(l, x)
	}
	req["subject"].(map[string]any)["properties"].(map[string]any)["groups"] = l
	return req
}

func withAllowed(req map[string]any, a ...string) map[string]any {
	l := []any{}
	for _, x := range a {
		l = append(l, x)
	}
	req["resource"].(map[string]any)["properties"].(map[string]any)["allowed_actions"] = l
	return req
}

func TestModelObligationsAndTTL(t *testing.T) {
	over := map[string]any{"user": map[string]any{"S": map[string]any{"obligations": []any{map[string]any{"type": "watermark"}}, "session": map[string]any{"max": 3600, "idle": 600}}}}
	b := tenantBundle(t, "n2sf", map[string]any{"gw": map[string]any{"resources": map[string]any{"selector": map[string]any{"id_prefixes": []any{"/gw/"}}}, "overrides": over}})
	attrs := map[string]any{AttrRisk: map[string]any{"score": float64(10)}, AttrPosture: posture(true, "compliant")}
	req := request("S", "read", "loa2")
	req["resource"].(map[string]any)["id"] = "/gw/mail"
	// conditional permit with the site's watermark; the PEP can enforce it
	r := decideIn(t, b, Input{Request: req, Attributes: attrs, Capabilities: []string{"watermark"}})
	if r.Outcome() != "permit_conditional" || r.Site != "gw" || len(r.Obligations) != 1 {
		t.Fatalf("conditional: %s %s %v", r.Outcome(), r.Site, r.Obligations)
	}
	// the PEP cannot: deny
	r = decideIn(t, b, Input{Request: request2(req), Attributes: attrs, Capabilities: []string{"record"}})
	if r.Outcome() != "deny" || r.ReasonCodes[0] != DenyObligationUnsupported {
		t.Fatalf("unsupported: %s %v", r.Outcome(), r.ReasonCodes)
	}
	// ttl: session max 3600 after auth 60 s ago leaves 3540, policy 300 -> 300; the session ends in 100 s -> 100
	req = request2(req)
	req["context"].(map[string]any)["session_expires_at"] = now.Add(100 * time.Second).Format(time.RFC3339)
	r = decideIn(t, b, Input{Request: req, Attributes: attrs})
	if r.TTL != 100 {
		t.Fatalf("ttl %d, want 100 (session end)", r.TTL)
	}
	// a registered resource takes its grade and site from the bundle, not from the PEP
	req = request("O", "read", "loa1")
	req["resource"].(map[string]any)["id"] = "/registered"
	r = decideIn(t, b, Input{Request: req, Attributes: map[string]any{}})
	if r.Level != "C" || r.Allow {
		t.Fatalf("registered resource: level %s allow %v", r.Level, r.Allow)
	}
}

func request2(req map[string]any) map[string]any {
	b, _ := json.Marshal(req)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func TestSiteOverrideOnlyTightens(t *testing.T) {
	d := defaults(t)
	var md map[string]any
	_ = json.Unmarshal(d["PolicyModel"]["n2sf"], &md)
	c := map[string]any{
		"policy_sets": map[string]any{"ztop-base": map[string]any{"policies": []any{"p"}, "combining": "deny-overrides"}},
		"policies":    map[string]any{"p": map[string]any{"spec": map[string]any{"engine": "opa", "language": "rego", "source": map[string]any{"inline": "package p\nimport rego.v1\ndecision := {\"allow\": true}\n"}}}},
		"models":      map[string]any{"n2sf": md},
		"sites": map[string]any{
			"default": map[string]any{"default": true, "resources": map[string]any{}, "model_ref": map[string]any{"name": "n2sf"}},
			"loose":   map[string]any{"resources": map[string]any{}, "overrides": map[string]any{"user": map[string]any{"C": map[string]any{"device": map[string]any{"trust": "registered"}}}}},
		},
	}
	b, _ := json.Marshal(c)
	if _, err := Load(context.Background(), "default:tenant@1", b); err == nil || !strings.Contains(err.Error(), "device.trust") {
		t.Fatalf("relaxing override accepted: %v", err)
	}
}

func TestModelCheckAndRelaxed(t *testing.T) {
	d := defaults(t)
	var base, copyM Model
	strict(t, d["PolicyModel"]["n2sf"], &base)
	strict(t, d["PolicyModel"]["n2sf"], &copyM)
	// a tenant copy may tighten ...
	cell := copyM.Matrix["user"]["S"]
	idle := 300
	cell.Session = &Session{Max: cell.Session.Max, Idle: &idle}
	copyM.Matrix["user"]["S"] = cell
	if r := RelaxedModel(&base, &copyM); len(r) != 0 {
		t.Fatalf("tightening reported: %v", r)
	}
	// ... but not relax
	cell.MinLoa = "loa1"
	cell.Device = nil
	copyM.Matrix["user"]["S"] = cell
	r := RelaxedModel(&base, &copyM)
	if !slices.Contains(r, "matrix.user.S.min_loa") || !slices.Contains(r, "matrix.user.S.device.trust") {
		t.Fatalf("relaxing not reported: %v", r)
	}
	// hierarchy: C asking less than S is a model error
	c := copyM.Matrix["user"]["C"]
	c.MinLoa = "loa1"
	copyM.Matrix["user"]["C"] = c
	if p := copyM.Check(); len(p) == 0 {
		t.Fatal("C below S accepted")
	}
	// strictest merge of two classes
	m := base.Merge(base.Matrix["user"]["S"], base.Matrix["external"]["S"])
	if m.MinLoa != "loa2" || m.Device.Trust != "managed" || *m.Session.Idle != 1800 {
		t.Fatalf("merge: %+v", m)
	}
}

func TestEveryDefaultModelDecides(t *testing.T) {
	for _, m := range []string{"n2sf", "nist", "kzta"} {
		b := tenantBundle(t, m, nil)
		attrs := map[string]any{AttrRisk: map[string]any{"score": float64(10)}, AttrPosture: posture(true, "compliant"), AttrClearance: "C"}
		if r := decideIn(t, b, Input{Request: request("S", "read", "loa2"), Attributes: attrs}); !r.Allow {
			t.Errorf("%s: S read loa2 managed device: %v %+v", m, r.ReasonCodes, r.Stages)
		}
		if r := decideIn(t, b, Input{Request: request("C", "read", "loa2"), Attributes: attrs}); r.Outcome() != "pending" {
			t.Errorf("%s: top level with loa2 must ask step-up: %s %v", m, r.Outcome(), r.ReasonCodes)
		}
		w := request("O", "read", "")
		w["subject"] = map[string]any{"type": "service", "id": "svc-1", "properties": map[string]any{"identity_proofs": []any{"mtls"}}}
		if r := decideIn(t, b, Input{Request: w, Attributes: map[string]any{}}); !r.Allow || !slices.Contains(r.Classes, "workload") {
			t.Errorf("%s: workload on the lowest level: %v %v", m, r.ReasonCodes, r.Classes)
		}
	}
}

// RT-10 response state: PB-2 forces step-up, PB-4 makes earlier sign-ins repeat, PB-3 shortens.
func TestResponseState(t *testing.T) {
	b := tenantBundle(t, "n2sf", nil)
	base := func() map[string]any {
		return map[string]any{AttrRisk: map[string]any{"score": float64(10)}, AttrPosture: posture(true, "compliant")}
	}
	a := base()
	a[AttrRespStepUp] = map[string]any{"acr_values": "loa3"}
	if r := decideIn(t, b, Input{Request: request("S", "read", "loa2"), Attributes: a}); r.Outcome() != "pending" || r.Obligations[0]["params"].(map[string]any)["acr_values"] != "loa3" {
		t.Fatalf("PB-2: %s %v", r.Outcome(), r.Obligations)
	}
	a = base()
	a[AttrRespReauthAfter] = float64(now.Unix() - 10) // revoked 10 s ago, signed in 60 s ago
	r := decideIn(t, b, Input{Request: request("S", "read", "loa2"), Attributes: a})
	if r.Outcome() != "pending" || r.Obligations[0]["params"].(map[string]any)["max_age"] != 10 {
		t.Fatalf("PB-4: %s %v", r.Outcome(), r.Obligations)
	}
	a[AttrRespReauthAfter] = float64(now.Unix() - 60) // revoked in the second of the sign-in: sign in again
	if r := decideIn(t, b, Input{Request: request("S", "read", "loa2"), Attributes: a}); r.Outcome() != "pending" {
		t.Fatalf("PB-4 in the sign-in's second: %s %v", r.Outcome(), r.ReasonCodes)
	}
	a[AttrRespReauthAfter] = float64(now.Unix() - 120) // signed in again after it
	if r := decideIn(t, b, Input{Request: request("S", "read", "loa2"), Attributes: a}); !r.Allow {
		t.Fatalf("PB-4 after a new sign-in: %v", r.ReasonCodes)
	}
	a = base()
	a[AttrRespTTL] = float64(30)
	if r := decideIn(t, b, Input{Request: request("S", "read", "loa2"), Attributes: a}); !r.Allow || r.TTL != 30 {
		t.Fatalf("PB-3: %v ttl %d", r.Allow, r.TTL)
	}
}

// restrictedBundle is the n2sf model with restricted access (KR-35) on user.S for a device that
// is not managed (C-6, BYOD) and on user.C for remote access (H-6).
func restrictedBundle(t *testing.T) *Bundle {
	t.Helper()
	d := defaults(t)
	var ps, pol, md map[string]any
	_ = json.Unmarshal(d["PolicySet"]["ztop-base"], &ps)
	_ = json.Unmarshal(d["Policy"]["ztop-base-actions"], &pol)
	_ = json.Unmarshal(d["PolicyModel"]["n2sf"], &md)
	user := md["matrix"].(map[string]any)["user"].(map[string]any)
	user["S"].(map[string]any)["restricted"] = map[string]any{"when": []any{"device"}, "actions": []any{"read"},
		"obligations": []any{map[string]any{"type": "download_block"}, map[string]any{"type": "watermark"}}}
	c := user["C"].(map[string]any)
	c["network"] = map[string]any{"zones": []any{"internal"}, "remote": "deny"}
	c["restricted"] = map[string]any{"when": []any{"network"}, "obligations": []any{map[string]any{"type": "download_block"}}}
	content := map[string]any{
		"policy_sets": map[string]any{"ztop-base": ps},
		"policies":    map[string]any{"ztop-base-actions": map[string]any{"version": 1, "spec": pol}},
		"models":      map[string]any{"n2sf": md},
		"sites":       map[string]any{"default": map[string]any{"default": true, "resources": map[string]any{}, "model_ref": map[string]any{"name": "n2sf"}}},
	}
	b, _ := json.Marshal(content)
	bun, err := Load(context.Background(), "default:tenant@1", b)
	if err != nil {
		t.Fatal(err)
	}
	return bun
}

// TestRestrictedAccess is NIST SP 1800-35 C-6 and H-6 (policy model v0.2 8.5, KR-35): a failed
// device or network condition with restricted access gives a conditional permit the PEP must
// enforce; another action, a PEP that cannot enforce it, or a cell without it stays denied.
func TestRestrictedAccess(t *testing.T) {
	b := restrictedBundle(t)
	risk := map[string]any{"score": float64(10)}
	byod := map[string]any{AttrRisk: risk, AttrPosture: posture(false, "unknown"), AttrClearance: "C"}
	good := map[string]any{AttrRisk: risk, AttrPosture: posture(true, "compliant"), AttrClearance: "C"}
	enforce := []string{"download_block", "watermark", "record"}
	cases := []struct {
		name    string
		in      Input
		outcome string
		code    string
	}{
		{"C-6 BYOD read with a PEP that enforces", Input{Request: request("S", "read", "loa2", "pwd", "otp"), Attributes: byod, Capabilities: enforce}, "permit_conditional", AllowRestricted},
		{"C-6 BYOD write stays denied", Input{Request: withAllowed(request("S", "write", "loa2", "pwd", "otp"), "write"), Attributes: byod, Capabilities: enforce}, "deny", DenyDevice},
		{"C-6 PEP cannot enforce", Input{Request: request("S", "read", "loa2", "pwd", "otp"), Attributes: byod, Capabilities: []string{"watermark"}}, "deny", DenyDevice},
		{"C-6 PEP capabilities unknown", Input{Request: request("S", "read", "loa2", "pwd", "otp"), Attributes: byod}, "deny", DenyDevice},
		{"C-6 managed device: plain permit", Input{Request: request("S", "read", "loa2", "pwd", "otp"), Attributes: good, Capabilities: enforce}, "permit", AllowPolicy},
		{"C-6 restricted still needs the loa", Input{Request: request("S", "read", "loa1", "pwd"), Attributes: byod, Capabilities: enforce}, "pending", StepUpRequired},
		{"H-6 C remote read", Input{Request: withZone(request("C", "read", "loa3", "hwk"), "internet"), Attributes: good, Capabilities: enforce}, "permit_conditional", AllowRestricted},
		{"H-6 C remote download denied", Input{Request: withAllowed(withZone(request("C", "download", "loa3", "hwk"), "internet"), "download"), Attributes: good, Capabilities: enforce}, "deny", DenyNetwork},
		{"H-6 C internal read: plain permit", Input{Request: request("C", "read", "loa3", "hwk"), Attributes: good, Capabilities: enforce}, "permit", AllowPolicy},
		{"C-4 C device not compliant: no fallback", Input{Request: request("C", "read", "loa3", "hwk"), Attributes: map[string]any{AttrRisk: risk, AttrPosture: posture(true, "noncompliant"), AttrClearance: "C"}, Capabilities: enforce}, "deny", DenyDevice},
	}
	for _, c := range cases {
		r := decideIn(t, b, c.in)
		if r.Outcome() != c.outcome || !slices.Contains(r.ReasonCodes, c.code) {
			t.Errorf("%s: %s %v (stages %+v), want %s %s", c.name, r.Outcome(), r.ReasonCodes, r.Stages, c.outcome, c.code)
		}
		if c.code == AllowRestricted && !slices.Contains(obligationTypes(r.Obligations), "download_block") {
			t.Errorf("%s: obligations %v lack the restriction", c.name, r.Obligations)
		}
	}
	// the default models have no restricted access: C-6 BYOD on S is denied
	r := decideIn(t, tenantBundle(t, "n2sf", nil), Input{Request: request("S", "read", "loa2", "pwd", "otp"), Attributes: byod, Capabilities: enforce})
	if r.Outcome() != "deny" || !slices.Contains(r.ReasonCodes, DenyDevice) {
		t.Errorf("default model BYOD: %s %v", r.Outcome(), r.ReasonCodes)
	}
}

// Restricted access is checked like every relaxation (KR-35).
func TestRestrictedMetaPolicy(t *testing.T) {
	m := &Model{Levels: []Level{{Name: "C", N2SFGrades: []string{"C"}}, {Name: "O"}}}
	base := Cell{Device: &Device{Trust: "managed"}}
	withR := Cell{Device: &Device{Trust: "managed"}, Restricted: &Restricted{When: []string{"device"}, Obligations: []map[string]any{{"type": "download_block"}}}}
	if !slices.Contains(m.Relaxed(base, withR), "restricted.when") {
		t.Error("adding restricted access to a device condition is not a relaxation")
	}
	if len(m.Relaxed(withR, withR)) != 0 {
		t.Error("same restricted access reported as relaxed")
	}
	more := Cell{Device: &Device{Trust: "managed"}, Restricted: &Restricted{When: []string{"device"}, Actions: []string{"read", "write"}, Obligations: []map[string]any{{"type": "download_block"}}}}
	if !slices.Contains(m.Relaxed(withR, more), "restricted.actions") {
		t.Error("more restricted actions is not a relaxation")
	}
	fewer := Cell{Device: &Device{Trust: "managed"}, Restricted: &Restricted{When: []string{"device"}, Obligations: []map[string]any{{"type": "watermark"}}}}
	if !slices.Contains(m.Relaxed(withR, fewer), "restricted.obligations") {
		t.Error("dropping a restricted obligation is not a relaxation")
	}
	if p := m.checkCell(Cell{Restricted: &Restricted{When: []string{"device"}, Obligations: []map[string]any{{"type": "x"}}}}, "human", 1); len(p) == 0 {
		t.Error("restricted on a cell without a device condition accepted")
	}
	// merge: only where both classes allow it
	merged := m.Merge(withR, base)
	if merged.Restricted != nil {
		t.Error("merge kept restricted access one class does not allow")
	}
	// N2SF grade C: no restricted access on the device (meta-policy)
	md, _ := json.Marshal(map[string]any{"spec": map[string]any{"model_version": 1, "levels": []any{map[string]any{"name": "C", "n2sf_grades": []any{"C"}}},
		"subject_classes": []any{map[string]any{"name": "user", "kind": "human"}}, "allow": map[string]any{"policy_set": "x"},
		"matrix": map[string]any{"user": map[string]any{"C": map[string]any{"device": map[string]any{"trust": "compliant"},
			"restricted": map[string]any{"when": []any{"device"}, "obligations": []any{map[string]any{"type": "download_block"}}}}}}}})
	issues, err := CheckModelResource("PolicyModel", md, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, i := range issues {
		found = found || i.Code == "not_relaxable" && strings.HasSuffix(i.Path, "/restricted/when")
	}
	if !found {
		t.Errorf("restricted device access on grade C accepted: %+v", issues)
	}
}
