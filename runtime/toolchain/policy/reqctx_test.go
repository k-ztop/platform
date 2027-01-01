// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: Tests of required_context from the Rego AST: views, computed keys, catalog check and required values.

package policy

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	modelv1 "github.com/k-ztop/spec/gen/go/model/v1"
)

const regoHead = "package p\nimport rego.v1\ndefault decision := {\"allow\": false, \"reason_codes\": [\"DENY_NO_POLICY\"]}\n"

// legacyBundle is a bundle of one policy set with the given policy source.
func legacyBundle(src string) []byte {
	b, _ := json.Marshal(map[string]any{
		"policy_set": map[string]any{"policies": []any{"p"}, "combining": "deny-overrides"},
		"policies":   map[string]any{"p": map[string]any{"spec": map[string]any{"engine": "opa", "language": "rego", "source": map[string]any{"inline": src}}}},
	})
	return b
}

// modelBundle is a tenant bundle with a policy model whose cell lets the policy decide.
func modelBundle(src string) []byte {
	b, _ := json.Marshal(map[string]any{
		"policy_sets": map[string]any{"base": map[string]any{"policies": []any{"p"}, "combining": "deny-overrides"}},
		"policies":    map[string]any{"p": map[string]any{"spec": map[string]any{"engine": "opa", "language": "rego", "source": map[string]any{"inline": src}}}},
		"models": map[string]any{"m": map[string]any{
			"framework": "custom", "model_version": 1,
			"levels":          []any{map[string]any{"name": "lo", "n2sf_grades": []any{"O"}}},
			"subject_classes": []any{map[string]any{"name": "user", "kind": "human"}},
			"matrix":          map[string]any{"user": map[string]any{"lo": map[string]any{"min_loa": "loa1", "risk_unavailable": "open"}}},
			"allow":           map[string]any{"policy_set": "base"},
		}},
		"sites": map[string]any{"all": map[string]any{"default": true, "resources": map[string]any{}, "model_ref": map[string]any{"name": "m"}}},
	})
	return b
}

func TestRequiredContextFromAST(t *testing.T) {
	src := regoHead + `decision := {"allow": true, "ttl": 60} if {
  input.attributes["hr.department"] == "it"
  input.entity_attributes.subject["hr.zone"] in {"a", "b"}
  input.entity_attributes["device"]["net.zone"] == "x"
  input.attributes["risk.score"].score < 50
  object.get(input.attributes, ["device.posture", "managed"], false) == true
  object.get(input.entity_attributes.device, "dev.patch_days", 9999) <= 30
  # a comment: input.attributes["not.read"] is not a read
  s := "input.attributes[\"not.read2\"]"
  s != ""
}
`
	pc, err := regoContext("p", src)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, u := range pc.uses {
		k := u.view + ":" + u.name
		if u.typ != "" {
			got[k] = u.typ
		} else if _, ok := got[k]; !ok {
			got[k] = ""
		}
	}
	want := map[string]string{
		"attributes:hr.department": "string", "subject:hr.zone": "string", "device:net.zone": "string",
		"attributes:risk.score": "object", "attributes:device.posture": "object", "device:dev.patch_days": "number",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: type %q, want %q (all %v)", k, got[k], v, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("reads %v, want %v", got, want)
	}
	if len(pc.dynamic) != 0 {
		t.Errorf("dynamic: %v", pc.dynamic)
	}
	b, err := Load(context.Background(), "r@1", legacyBundle(src))
	if err != nil {
		t.Fatal(err)
	}
	var views []string
	for _, r := range b.RequiredContextItems() {
		views = append(views, r.View+":"+r.Name)
	}
	if !slices.Equal(views, []string{"device:dev.patch_days", "attributes:device.posture", "attributes:hr.department", "subject:hr.zone", "device:net.zone", "attributes:risk.score"}) {
		t.Fatalf("items %v", views)
	}
}

// A computed key is refused by the bundle build, kept as a warning when a PDP loads a bundle,
// and accepted with a metadata declaration (whose names are then asked for).
func TestRequiredContextComputedKeys(t *testing.T) {
	for _, src := range []string{
		regoHead + "decision := {\"allow\": true} if { some k; input.attributes[k] == \"x\" }\n",
		regoHead + "decision := {\"allow\": true} if { a := input.attributes; a[\"hr.zone\"] == \"x\" }\n",
		regoHead + "decision := {\"allow\": true} if { some v in input.entity_attributes.device; v == 1 }\n",
		regoHead + "decision := {\"allow\": true} if { x := input; x.attributes[\"hr.zone\"] == 1 }\n",
		regoHead + "decision := {\"allow\": true} if { input.entity_attributes[input.subject.type][\"hr.zone\"] }\n",
	} {
		_, err := LoadWith(context.Background(), "r@1", legacyBundle(src), LoadOptions{StrictContext: true})
		if err == nil || !strings.Contains(err.Error(), "computed attribute keys") {
			t.Errorf("strict %q: %v", src[len(regoHead):], err)
		}
		b, err := Load(context.Background(), "r@1", legacyBundle(src))
		if err != nil || len(b.Warnings()) != 1 {
			t.Errorf("PDP load %q: %v %v", src[len(regoHead):], err, b)
		}
		if is := ValidatePolicy(policySpec(src), ""); !hasIssue(is, "required_context_dynamic") {
			t.Errorf("validate %q: %v", src[len(regoHead):], is)
		}
	}
	declared := `package p
import rego.v1

# METADATA
# custom:
#   required_context:
#     - {name: hr.zone, required: true}
#     - {name: hr.grade, max_age_seconds: 600}
#     - {name: net.zone, entity: device, max_age_seconds: 60}
default decision := {"allow": false}
decision := {"allow": true} if {
  some k in ["hr.zone", "hr.grade"]
  input.attributes[k] == "x"
  some v in input.entity_attributes.device
  v == "y"
}
`
	b, err := LoadWith(context.Background(), "r@1", legacyBundle(declared), LoadOptions{StrictContext: true})
	if err != nil {
		t.Fatal(err)
	}
	items := b.RequiredContextItems()
	if len(items) != 3 || items[0] != (ContextRequirement{View: ViewAttributes, Name: "hr.grade", MaxAgeSeconds: 600}) ||
		items[1] != (ContextRequirement{View: ViewAttributes, Name: "hr.zone", Required: true}) ||
		items[2] != (ContextRequirement{View: ViewDevice, Name: "net.zone", MaxAgeSeconds: 60}) {
		t.Fatalf("declared items %+v", items)
	}
	for _, bad := range []string{
		"#     - {name: hr.zone, entity: group}\n",
		"#     - {name: HR.zone}\n",
		"#     - {name: hr.zone, need: yes}\n",
	} {
		src := "package p\nimport rego.v1\n\n# METADATA\n# custom:\n#   required_context:\n" + bad + "default decision := {\"allow\": false}\n"
		if _, err := Load(context.Background(), "r@1", legacyBundle(src)); err == nil || !strings.Contains(err.Error(), "required_context") {
			t.Errorf("bad declaration %q: %v", bad, err)
		}
	}
	if _, err := Load(context.Background(), "r@1", legacyBundle(regoHead+"decision := {\"allow\": true} if input.entity_attributes.group[\"hr.zone\"]\n")); err == nil ||
		!strings.Contains(err.Error(), "subject and device only") {
		t.Errorf("unknown entity: %v", err)
	}
}

func TestRequiredContextCatalog(t *testing.T) {
	cat := map[string]CatalogEntry{
		"hr.zone":        {Name: "hr.zone", EntityType: "user", AllowedEntityTypes: []string{"user", "device"}, ValueType: "string"},
		"hr.grade":       {Name: "hr.grade", EntityType: "user", ValueType: "number"},
		"dev.patch_days": {Name: "dev.patch_days", EntityType: "device", ValueType: "number"},
		"grp.size":       {Name: "grp.size", EntityType: "group", ValueType: "number"},
	}
	ok := regoHead + `decision := {"allow": true} if {
  input.attributes["hr.zone"] == "a"
  input.entity_attributes.device["hr.zone"] == "b"
  input.attributes["hr.grade"] >= 3
  input.entity_attributes.device["dev.patch_days"] < 30
  input.attributes["risk.score"].score < 50
  input.attributes["device.posture"].managed == true
}
`
	if _, err := LoadWith(context.Background(), "r@1", legacyBundle(ok), LoadOptions{StrictContext: true, Catalog: cat}); err != nil {
		t.Fatalf("matching policy refused: %v", err)
	}
	for body, want := range map[string]string{
		`input.attributes["hr.unknown"] == "a"`:           "not in the attribute catalog",
		`input.attributes["hr.grade"] == "3"`:             "used as string, the catalog value type is number",
		`input.attributes["risk.score"] > 50`:             "used as number, the catalog value type is object",
		`input.entity_attributes.device["hr.grade"] == 1`: "read from the device",
		`input.attributes["dev.patch_days"] < 30`:         "read input.entity_attributes.device",
		`input.attributes["hr.zone"][0] == "a"`:           "used as list",
		`startswith(input.attributes["hr.grade"], "x")`:   "used as string",
		`input.entity_attributes.subject["grp.size"] > 1`: "read from the subject",
	} {
		src := regoHead + "decision := {\"allow\": true} if {\n  " + body + "\n}\n"
		_, err := LoadWith(context.Background(), "r@1", legacyBundle(src), LoadOptions{StrictContext: true, Catalog: cat})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
		// without a catalog (the PDP) the same bundle loads
		if _, err := Load(context.Background(), "r@1", legacyBundle(src)); err != nil {
			t.Errorf("%s without catalog: %v", body, err)
		}
	}
}

// device.registration (the PCH's device registry, G2') is in the standard catalog: a tenant
// policy that requires a registered device builds against a tenant catalog without the entry,
// reads it from the device only, and the PDP asks the PCH for it on the device.
func TestDeviceRegistrationStandard(t *testing.T) {
	src := regoHead + `decision := {"allow": false, "reason_codes": ["DENY_DEVICE_UNREGISTERED"]} if {
  input.entity_attributes.device["device.registration"].registered == false
}
`
	cat := map[string]CatalogEntry{"hr.zone": {Name: "hr.zone", EntityType: "user", ValueType: "string"}}
	b, err := LoadWith(context.Background(), "r@1", legacyBundle(src), LoadOptions{StrictContext: true, Catalog: cat})
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	found := false
	for _, r := range b.RequiredContextItems() {
		if r.View == ViewDevice && r.Name == "device.registration" {
			found = true
		}
	}
	if !found {
		t.Errorf("required context %+v lacks device.registration on the device", b.RequiredContextItems())
	}
	bad := regoHead + "decision := {\"allow\": true} if input.attributes[\"device.registration\"].registered\n"
	if _, err := LoadWith(context.Background(), "r@1", legacyBundle(bad), LoadOptions{StrictContext: true, Catalog: cat}); err == nil ||
		!strings.Contains(err.Error(), "read input.entity_attributes.device") {
		t.Errorf("subject view: %v", err)
	}
}

// A required attribute that is missing is an evaluation error before the policy runs; the PCH
// reason follows the code. Without the declaration Rego sees it undefined, as before.
func TestRequiredContextMissing(t *testing.T) {
	src := `package p
import rego.v1

# METADATA
# custom:
#   required_context:
#     - {name: hr.zone, required: true}
#     - {name: net.zone, entity: device, required: true}
default decision := {"allow": false, "reason_codes": ["DENY_NO_POLICY"]}
decision := {"allow": true, "ttl": 60} if not input.attributes["hr.blocked"]
`
	req := map[string]any{
		"subject":  map[string]any{"type": "user", "id": "u-1", "properties": map[string]any{"acr": "loa1", "device_id": "d-1"}},
		"resource": map[string]any{"type": "web_page", "id": "/x", "properties": map[string]any{"n2sf_grade": "O"}},
		"action":   map[string]any{"name": "read"},
	}
	for _, content := range [][]byte{legacyBundle(src), modelBundle(src)} {
		b, err := LoadWith(context.Background(), "r@1", content, LoadOptions{StrictContext: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			name    string
			in      Input
			allow   bool
			reasons []string
		}{
			{"both there", Input{Attributes: map[string]any{"hr.zone": "a", "risk.score": map[string]any{"score": 1.0}},
				Entities: map[string]map[string]any{"subject": {"hr.zone": "a"}, "device": {"net.zone": "x"}}}, true, nil},
			{"subject value stale", Input{Attributes: map[string]any{"risk.score": map[string]any{"score": 1.0}}, Missing: map[string]string{"hr.zone": "STALE"},
				Entities: map[string]map[string]any{"subject": {}, "device": {"net.zone": "x"}}}, false, []string{EvalAttributeMissing, "STALE"}},
			{"device value expired", Input{Attributes: map[string]any{"hr.zone": "a", "risk.score": map[string]any{"score": 1.0}},
				Entities: map[string]map[string]any{"subject": {"hr.zone": "a"}, "device": {}}, EntityMissing: map[string]map[string]string{"device": {"net.zone": "EXPIRED"}}},
				false, []string{EvalAttributeExpired}},
			{"no device", Input{Attributes: map[string]any{"hr.zone": "a", "risk.score": map[string]any{"score": 1.0}},
				Entities: map[string]map[string]any{"subject": {"hr.zone": "a"}}}, false, []string{EvalAttributeMissing}},
		} {
			c.in.Request = req
			r, err := b.Decide(context.Background(), c.in)
			if err != nil {
				t.Fatal(err)
			}
			if r.Allow != c.allow || c.reasons != nil && !slices.Equal(r.ReasonCodes, c.reasons) {
				t.Errorf("%s: allow %v %v, want %v %v", c.name, r.Allow, r.ReasonCodes, c.allow, c.reasons)
			}
			if !c.allow && r.Outcome() != "error" {
				t.Errorf("%s: outcome %s", c.name, r.Outcome())
			}
		}
	}
}

func hasIssue(is []Issue, code string) bool {
	return slices.ContainsFunc(is, func(i Issue) bool { return i.Code == code })
}

func policySpec(src string) modelv1.PolicySpec {
	return modelv1.PolicySpec{Engine: modelv1.PolicyEngineOpa, Language: "rego", Source: modelv1.PolicySource{Inline: &src}}
}
