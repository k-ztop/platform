// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Conformance fixture with policies, seed attributes and expected decisions for the testkit.

// Package fixtures is the conformance fixture: one policy set, seed attributes for the PIP and
// PEP attribute contracts. A target that loads it (ztop-pdp -bundle-file, ztop-pip -seed-file,
// ztop-pdp -peps-file) must give exactly the decisions in Expected.
//
// `ztop-testkit fixture <name>` writes each file so a live installation can load them.
package fixtures

import (
	_ "embed"
	"encoding/json"
)

//go:embed conformance.rego
var conformanceRego string

// Names used by the fixture.
const (
	Tenant      = "default"
	PolicySet   = "conformance"
	Revision    = "default:conformance@1"
	Issuer      = "https://auth.example.test/realms/ztop" // subject issuer (IdP)
	TrustedPEP  = "pep-testkit"                           // contract includes acr, groups, clearance
	UnknownPEP  = "pep-untrusted"                         // not registered: empty contract
	RiskDenyMin = 70                                      // profile threshold: risk.score >= 70 denies
)

// Rego returns the policy text.
func Rego() string { return conformanceRego }

// BundleContent is the bundle body in the management server's policy set content form
// ({policy_set, policies: {name: {version, spec}}}, TargetDigest.policySetContent) plus the
// profiles the PDP's fixed stages read (KR-2, draft).
func BundleContent() map[string]any {
	return map[string]any{
		"policy_set": map[string]any{
			"policies":      []any{"conformance-base"},
			"combining":     "deny-overrides",
			"profile_chain": []any{"n2sf-conformance"},
		},
		"policies": map[string]any{
			"conformance-base": map[string]any{
				"version": 1,
				"spec": map[string]any{
					"engine":   "opa",
					"language": "rego",
					"source":   map[string]any{"inline": conformanceRego},
					"profile":  "n2sf-conformance",
				},
			},
		},
		"profiles": map[string]any{
			"n2sf-conformance": map[string]any{
				"domain":     "n2sf",
				"thresholds": map[string]any{"risk_deny": RiskDenyMin, "decision_ttl_max": 300, "risk_unavailable": "deny_cs"},
				"grade_rules": map[string]any{
					"C": map[string]any{"min_clearance": "C", "min_acr": "loa2"},
					"S": map[string]any{"min_clearance": "S", "min_acr": "loa2"},
				},
			},
		},
	}
}

// BundleFile is the file loaded by `ztop-pdp -bundle-file`: revision plus content.
func BundleFile() map[string]any {
	return map[string]any{"revision": Revision, "engine": "opa", "content": BundleContent()}
}

// Subject of the fixture.
type Subject struct {
	ID         string
	Props      map[string]any
	Risk       int    // -1 = no risk score in the PIP
	Clearance  string // given to the PIP as n2sf.clearance and, for trusted PEPs, in properties
	Department string
	// Device is the subject's device (properties.device_id) and its posture in the PIP:
	// "compliant", "noncompliant" or "" (no device). Grade C needs a compliant one.
	Device, Posture string
}

// Subjects of the fixture.
var Subjects = map[string]Subject{
	"alice":   {ID: "u-alice", Risk: 10, Clearance: "S", Department: "dev", Props: props("loa2", []string{"pwd", "otp"}, "dev")},
	"bob":     {ID: "u-bob", Risk: 20, Department: "guest", Props: props("loa1", []string{"pwd"}, "guest")},
	"mallory": {ID: "u-mallory", Risk: 90, Department: "dev", Props: props("loa2", []string{"pwd", "otp"}, "dev")},
	"carol":   {ID: "u-carol", Risk: 5, Clearance: "C", Department: "sec", Props: props("loa3", []string{"pwd", "hwk"}, "dev"), Device: "d-carol", Posture: "compliant"},
	// frank has clearance C and loa3 but a device that is not compliant: C closes (DENY_DEVICE).
	"frank": {ID: "u-frank", Risk: 5, Clearance: "C", Department: "sec", Props: props("loa3", []string{"pwd", "hwk"}, "dev"), Device: "d-frank", Posture: "noncompliant"},
	// gina has clearance C and a compliant device but loa2: the C floor (loa3) asks for step-up.
	"gina": {ID: "u-gina", Risk: 5, Clearance: "C", Department: "sec", Props: props("loa2", []string{"pwd", "otp"}, "dev"), Device: "d-gina", Posture: "compliant"},
	// dave has no risk score (no source / PIP down): C and S resources close (P-4, draft) as an
	// evaluation error (EVAL_ATTRIBUTE_MISSING, policy model v0.2 4.2).
	"dave": {ID: "u-dave", Risk: -1, Clearance: "C", Department: "sec", Props: props("loa3", []string{"pwd", "hwk"}, "dev")},
}

func props(acr string, amr []string, group string) map[string]any {
	a := make([]any, len(amr))
	for i, v := range amr {
		a[i] = v
	}
	return map[string]any{"issuer": Issuer, "acr": acr, "amr": a, "groups": []any{group}}
}

// Resource of the fixture.
type Resource struct {
	Type, ID string
	Props    map[string]any
}

// Resources of the fixture.
var Resources = map[string]Resource{
	"public":  {Type: "web_page", ID: "/demo/public", Props: map[string]any{"n2sf_grade": "O"}},
	"secret":  {Type: "web_page", ID: "/demo/secret", Props: map[string]any{"n2sf_grade": "S", "labels": map[string]any{"min_acr": "loa3"}}},
	"salary":  {Type: "file", ID: "/hr/salary", Props: map[string]any{"n2sf_grade": "C", "owner_org": "org-hr"}},
	"db":      {Type: "server", ID: "/ops/db", Props: map[string]any{"n2sf_grade": "O"}},
	"printer": {Type: "printer", ID: "/floor3/p1"},
}

// Request builds an AuthZEN request. With trusted=false the request comes from UnknownPEP.
func Request(subject, resource, action string, trusted bool) map[string]any {
	s := Subjects[subject]
	r := Resources[resource]
	p := map[string]any{}
	for k, v := range s.Props {
		p[k] = v
	}
	if s.Clearance != "" {
		p["clearance"] = s.Clearance
	}
	if s.Device != "" {
		p["device_id"] = s.Device
	}
	pep := TrustedPEP
	if !trusted {
		pep = UnknownPEP
		// An untrusted PEP claims the highest clearance; the PDP must not use it for C/S.
		p["clearance"] = "C"
	}
	req := map[string]any{
		"subject":  map[string]any{"type": "user", "id": s.ID, "properties": p},
		"resource": map[string]any{"type": r.Type, "id": r.ID},
		"action":   map[string]any{"name": action},
		"context":  map[string]any{"time": "2026-10-18T09:00:00Z", "pep_id": pep, "session_id": "s-" + subject},
	}
	if r.Props != nil {
		req["resource"].(map[string]any)["properties"] = r.Props
	}
	return req
}

// Outcome is the expected decision.
type Outcome struct {
	Allow       bool
	Reason      string // must be in reason_codes
	Obligations []string
}

// Case is one fixture request and its outcome.
type Case struct {
	Name                      string
	Subject, Resource, Action string
	Trusted                   bool
	Want                      Outcome
}

// Expected lists the decisions a conforming PDP gives with the fixture loaded.
var Expected = []Case{
	{"public read", "alice", "public", "read", true, Outcome{true, "ALLOW_POLICY", nil}},
	{"public read low acr", "bob", "public", "read", true, Outcome{true, "ALLOW_POLICY", nil}},
	{"secret read needs loa3", "alice", "secret", "read", true, Outcome{false, "STEP_UP_REQUIRED", []string{"step_up"}}},
	{"secret read with loa3", "carol", "secret", "read", true, Outcome{true, "ALLOW_POLICY", []string{"watermark"}}},
	{"C file, clearance S", "alice", "salary", "read", true, Outcome{false, "DENY_GRADE", nil}},
	{"C file, clearance C", "carol", "salary", "read", true, Outcome{true, "ALLOW_POLICY", nil}},
	{"C file, device not compliant", "frank", "salary", "read", true, Outcome{false, "DENY_DEVICE", nil}},
	{"C file, loa2 below the C floor", "gina", "salary", "read", true, Outcome{false, "STEP_UP_REQUIRED", []string{"step_up"}}},
	{"C file, clearance from untrusted PEP", "alice", "salary", "read", false, Outcome{false, "DENY_GRADE", nil}},
	{"server connect dev", "alice", "db", "connect", true, Outcome{true, "ALLOW_POLICY", []string{"record"}}},
	{"server connect guest", "bob", "db", "connect", true, Outcome{false, "DENY_NO_POLICY", nil}},
	{"risk over threshold", "mallory", "public", "read", true, Outcome{false, "DENY_RISK", nil}},
	{"no policy for type", "alice", "printer", "print", true, Outcome{false, "DENY_NO_POLICY", nil}},
	{"no risk score, S resource closes", "dave", "secret", "read", true, Outcome{false, "EVAL_ATTRIBUTE_MISSING", nil}},
	{"no risk score, O resource follows the policy", "dave", "public", "read", true, Outcome{true, "ALLOW_POLICY", nil}},
}

// Attribute is one PIP seed value (F2 AttributeValue form).
type Attribute struct {
	Entity map[string]string `json:"entity"`
	Name   string            `json:"name"`
	Value  any               `json:"value"`
	Source string            `json:"source"`
}

// Attributes is the PIP seed: risk.score per user, n2sf.clearance (KR-3, draft attribute
// name) and hr.department.
func Attributes() []Attribute {
	var out []Attribute
	for _, k := range []string{"alice", "bob", "carol", "mallory", "dave", "frank", "gina"} {
		s := Subjects[k]
		if s.Device != "" {
			out = append(out, Attribute{map[string]string{"type": "device", "id": s.Device}, "device.posture",
				map[string]any{"device_id": s.Device, "managed": true, "compliance": s.Posture, "source": "edr"}, "pip.seed"})
		}
		ent := map[string]string{"type": "user", "id": s.ID}
		if s.Risk >= 0 {
			out = append(out, Attribute{ent, "risk.score", map[string]any{
				"score": s.Risk, "reasons": []any{}, "source": "rule-engine", "ttl": 300, "model_version": "rules-0.9"},
				"pip.seed"})
		}
		if s.Clearance != "" {
			out = append(out, Attribute{ent, "n2sf.clearance", s.Clearance, "pip.seed"})
		}
		out = append(out, Attribute{ent, "hr.department", s.Department, "pip.seed"})
	}
	return out
}

// Peps is the PEP list with attribute contracts (Pep.spec.attribute_contract form).
func Peps() []map[string]any {
	entry := func(name, src string) map[string]any { return map[string]any{"name": name, "source": src} }
	return []map[string]any{{
		"name": TrustedPEP,
		"attribute_contract": []any{
			entry("subject.properties.issuer", "idp_assertion"),
			entry("subject.properties.acr", "idp_assertion"),
			entry("subject.properties.device_id", "pep"),
			entry("subject.properties.amr", "idp_assertion"),
			entry("subject.properties.groups", "idp_assertion"),
			entry("subject.properties.clearance", "idp_assertion"),
			entry("context.ip", "pep"),
		},
	}}
}

// JSON encodes v with indentation.
func JSON(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

// LDAP view of the fixture (ztop-ldap, D53): one tenant under LDAPBaseDN.
const LDAPBaseDN = "o=default"

// LDAPUserDN is the DN of a fixture user (uid = the fixture name).
func LDAPUserDN(name string) string { return "uid=" + name + ",ou=people," + LDAPBaseDN }

// LDAPGroupDN is the DN of a group.
func LDAPGroupDN(name string) string { return "cn=" + name + ",ou=groups," + LDAPBaseDN }

// LDAPDirectory is the directory snapshot ztop-ldap loads (-directory-file): users and groups
// of each tenant. Passwords are never in it; binds go to the verifier.
func LDAPDirectory() map[string]any {
	names := map[string]string{"alice": "Alice Kim", "bob": "Bob Lee", "carol": "Carol Park", "mallory": "Mallory Choi"}
	groups := map[string][]any{}
	var users []any
	for _, k := range []string{"alice", "bob", "carol", "mallory"} {
		s := Subjects[k]
		g, _ := s.Props["groups"].([]any)
		var gs []any
		for _, x := range g {
			gs = append(gs, x)
			groups[x.(string)] = append(groups[x.(string)], k)
		}
		users = append(users, map[string]any{"uid": k, "cn": names[k], "mail": k + "@example.test", "id": s.ID, "groups": gs})
	}
	var gl []any
	for _, g := range []string{"dev", "guest"} {
		gl = append(gl, map[string]any{"cn": g, "members": groups[g]})
	}
	return map[string]any{"tenants": []any{map[string]any{"tenant": Tenant, "base_dn": LDAPBaseDN, "users": users, "groups": gl}}}
}
