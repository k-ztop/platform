// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Policy bundle content and loading, with the OPA engine shared by the PDP and the policy tool.

// Package policy is the decision core shared by the PDP (F1) and the policy tool (M5
// validation, M6 simulation and replay, M7 bundle build): the bundle content, the OPA engine
// and the fixed Trust Algorithm frame (architecture v0.3 3: ① policy rules ② N2SF grade
// ③ risk threshold ④ obligations). Simulation and the PDP run the same code, so a replay
// gives the decision the PDP gave.
//
// Bundle content is the management server's policy set content (canonical JSON):
//
//	{"policy_set": PolicySet.spec, "policies": {name: {"version": n, "spec": Policy.spec}},
//	 "profiles": {name: Profile.spec},                      // profiles: KR-2 (draft)
//	 "loa_mappings": {name: LoaMapping.spec},               // KR-15 (draft)
//	 "trust_exceptions": {name: TrustException.spec}}       // KR-16 (draft), Published only
//
// Rego decision contract (KR-1, draft): each module defines
//
//	decision := {"allow": bool, "reason_codes": [...], "obligations": [...], "ttl": n}
//
// and leaves it undefined when it does not apply.
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	modelv1 "github.com/k-ztop/spec/gen/go/model/v1"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
)

// Content is the bundle body.
type Content struct {
	PolicySet struct {
		Policies     []string `json:"policies"`
		ProfileChain []string `json:"profile_chain"`
		Combining    string   `json:"combining"`
	} `json:"policy_set"`
	Policies map[string]struct {
		Version *int               `json:"version"`
		Spec    modelv1.PolicySpec `json:"spec"`
	} `json:"policies"`
	Profiles map[string]modelv1.ProfileSpec `json:"profiles"` // decoded strictly (a typo must not drop a threshold)
	// LoaMappings are the tenant's LoaMapping.spec by name (KR-15, draft): the PDP turns the
	// IdP's acr/amr into loa1~loa3 before the policies see them.
	LoaMappings map[string]modelv1.LoaMappingSpec `json:"loa_mappings"`
	// TrustExceptions are the tenant's Published TrustException.spec by name (KR-16, draft).
	TrustExceptions map[string]modelv1.TrustExceptionSpec `json:"trust_exceptions"`

	// Tenant bundle (bundle_content.v1, D127, draft): several policy sets, models and sites; the
	// PDP picks per request. With models present the decision follows the policy model formula.
	PolicySets map[string]struct {
		Policies  []string `json:"policies"`
		Combining string   `json:"combining"`
	} `json:"policy_sets"`
	Models    map[string]Model         `json:"models"`
	Sites     map[string]Site          `json:"sites"`
	Resources map[string]ResourceEntry `json:"resources"`
	// The response engine reads these from the same bundle; the PDP does not.
	DetectionRules map[string]json.RawMessage `json:"detection_rules"`
	ResponseRules  map[string]json.RawMessage `json:"response_rules"`
	Playbooks      map[string]json.RawMessage `json:"playbooks"`
}

// Profile is the merged view of the bundle's profiles (Profile.spec, KR-2, RT-07): each
// threshold and grade rule field from the last profile that sets it.
type Profile struct {
	Thresholds modelv1.ProfileThresholds
	GradeRules map[string]GradeRule
}

// GradeRule is one resolved entry of Profile.grade_rules.
type GradeRule struct {
	MinClearance string
	MinAcr       string
}

// Combining rules (PolicySet.combining, D9).
const (
	DenyOverrides   = "deny-overrides"
	PermitOverrides = "permit-overrides"
	FirstApplicable = "first-applicable"
	AllMustPermit   = "all-must-permit" // policy model allow.combining: every policy applies and permits
	DefaultRiskDeny = 70                // thresholds.risk_deny when the profile does not say (draft)
	DefaultTTL      = 300               // permit ttl in seconds when the policy does not say
)

// Bundle is a loaded, compiled bundle.
type Bundle struct {
	Revision  string
	Combining string
	policies  []compiled
	profile   Profile           // merged profile chain
	loaRules  []modelv1.LoaRule // built-in IdP mapping (idp empty)
	// loaByIdP: the rules of LoaMappings naming an IdP (spec.idp = the name of the issuer entry
	// that verified the subject token, Input.VerifiedIdP); an IdP without any uses loaRules.
	loaByIdP   map[string][]modelv1.LoaRule
	exceptions []exception
	sets       map[string]*policySet // tenant bundle policy sets by name
	models     *models               // nil: legacy bundle (no policy model)
	warnings   []string
}

// policySet is one compiled policy set of a tenant bundle.
type policySet struct {
	combining string
	policies  []compiled
}

type compiled struct {
	name string
	eng  Engine
	// reqs are the attributes the policy reads, per entity view, its required_context
	// (RFC 0001 3.14, design 01 7): the PDP asks the PCH for them besides the fixed stages' names.
	reqs []ContextRequirement
}

// RequiredContext lists the attribute names the bundle's policies read (sorted, no duplicates).
func (b *Bundle) RequiredContext() []string {
	var out []string
	for _, r := range b.RequiredContextItems() {
		if !slices.Contains(out, r.Name) {
			out = append(out, r.Name)
		}
	}
	return out
}

// RequiredContextItems lists what the bundle's policies read, one item per entity view and name
// (required if any policy declares it so, the shortest maximum age), sorted by name.
func (b *Bundle) RequiredContextItems() []ContextRequirement {
	var all policyContext
	add := func(l []compiled) {
		for _, c := range l {
			all.declared = append(all.declared, c.reqs...)
		}
	}
	add(b.policies)
	for _, set := range b.sets {
		add(set.policies)
	}
	return all.requirements()
}

// Warnings are what loading accepted but the bundle build refuses (computed attribute keys of a
// bundle built before the check): the PDP logs them.
func (b *Bundle) Warnings() []string {
	out := slices.Clone(b.warnings)
	slices.Sort(out)
	return slices.Compact(out) // a policy in several sets is compiled once per list
}

// requiredMissing returns the evaluation error code and the PCH reason of the first required
// attribute (declared required by one of the policies about to run) the input does not carry.
// A missing value is never left to Rego as undefined (design 01 7: no false, 0 or normal in its
// place).
func requiredMissing(policies []compiled, in Input) (code, reason string) {
	for _, p := range policies {
		for _, r := range p.reqs {
			if !r.Required {
				continue
			}
			var have bool
			var why string
			switch r.View {
			case ViewAttributes:
				_, have = in.Attributes[r.Name]
				why = in.Missing[r.Name]
			default:
				_, have = in.Entities[r.View][r.Name]
				why = in.EntityMissing[r.View][r.Name]
			}
			if !have {
				return unknown(why), why
			}
		}
	}
	return "", ""
}

// compile builds the engine of one policy: built-in OPA for rego, a plugged-in engine for
// engine external; other engines are not available in 0.9.
func compile(ctx context.Context, name string, spec modelv1.PolicySpec, opt LoadOptions, warn *[]string) (compiled, error) {
	switch {
	case spec.Engine == modelv1.PolicyEngineOpa && spec.Language == "rego":
		if spec.Source.Inline == nil {
			return compiled{}, fmt.Errorf("policy %s: only inline sources are in a bundle", name)
		}
		q, err := prepare(ctx, name, *spec.Source.Inline)
		if err != nil {
			return compiled{}, fmt.Errorf("policy %s: %w", name, err)
		}
		pc, err := regoContext(name, *spec.Source.Inline)
		if err != nil {
			return compiled{}, fmt.Errorf("policy %s: required_context: %w", name, err)
		}
		if len(pc.dynamic) > 0 {
			msg := fmt.Sprintf("policy %s: computed attribute keys; the PDP cannot know what to ask for (read attributes by literal name, or declare METADATA custom.required_context): %s",
				name, strings.Join(pc.dynamic, "; "))
			if opt.StrictContext {
				return compiled{}, errors.New(msg)
			}
			*warn = append(*warn, msg)
		}
		if opt.Catalog != nil {
			if bad := checkCatalog(name, pc, opt.Catalog); len(bad) > 0 {
				return compiled{}, fmt.Errorf("required_context does not match the attribute catalog: %s", strings.Join(bad, "; "))
			}
		}
		return compiled{name: name, eng: regoEngine{c: compiledRego{q}}, reqs: pc.requirements()}, nil
	case spec.Engine == modelv1.PolicyEngineExternal:
		c, err := ParseExternal(spec)
		if err != nil {
			return compiled{}, fmt.Errorf("policy %s: %w", name, err)
		}
		f := opt.External[c.Type]
		if f == nil {
			return compiled{}, fmt.Errorf("policy %s: no %s engine is configured in this PDP", name, c.Type)
		}
		e, err := f(name, c)
		if err != nil {
			return compiled{}, fmt.Errorf("policy %s: %w", name, err)
		}
		return compiled{name: name, eng: e}, nil
	}
	return compiled{}, fmt.Errorf("policy %s: engine %s/%s is not available (OPA rego built in, external engines over the SPI)", name, spec.Engine, spec.Language)
}

// Load parses and compiles bundle content with the built-in engine only.
func Load(ctx context.Context, revision string, content []byte) (*Bundle, error) {
	return LoadWith(ctx, revision, content, LoadOptions{})
}

// LoadWith parses and compiles bundle content; opt adds external policy engines.
func LoadWith(ctx context.Context, revision string, content []byte, opt LoadOptions) (*Bundle, error) {
	var c Content
	dec := json.NewDecoder(strings.NewReader(string(content)))
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("bundle content: %w", err)
	}
	// Profiles again, strictly: an unknown key (a typo) is an error, not a dropped threshold.
	var raw struct {
		Profiles json.RawMessage `json:"profiles"`
	}
	_ = json.Unmarshal(content, &raw)
	if len(raw.Profiles) > 0 && string(raw.Profiles) != "null" {
		pd := json.NewDecoder(strings.NewReader(string(raw.Profiles)))
		pd.DisallowUnknownFields()
		c.Profiles = nil
		if err := pd.Decode(&c.Profiles); err != nil {
			return nil, fmt.Errorf("bundle profiles: %w", err)
		}
	}
	if len(c.PolicySet.Policies) == 0 && len(c.Models) == 0 {
		return nil, errors.New("bundle content: policy_set.policies is empty")
	}
	b := &Bundle{Revision: revision, Combining: c.PolicySet.Combining}
	if b.Combining == "" {
		b.Combining = DenyOverrides
	}
	switch b.Combining {
	case DenyOverrides, PermitOverrides, FirstApplicable, AllMustPermit: // same four as a tenant bundle's sets
	default:
		return nil, fmt.Errorf("combining %q is not supported", b.Combining)
	}
	for _, name := range c.PolicySet.Policies {
		p, ok := c.Policies[name]
		if !ok {
			return nil, fmt.Errorf("policy %s is listed but not in the bundle", name)
		}
		cp, err := compile(ctx, name, p.Spec, opt, &b.warnings)
		if err != nil {
			return nil, err
		}
		b.policies = append(b.policies, cp)
	}
	if err := b.loadSets(ctx, c, opt); err != nil {
		return nil, err
	}
	if len(c.Models) > 0 {
		var err error
		if b.models, err = loadModels(c, b.sets); err != nil {
			return nil, err
		}
	}
	if err := checkProfiles(c.Profiles); err != nil {
		return nil, err
	}
	var err error
	if b.profile, err = mergeProfiles(c); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(c.LoaMappings))
	for n := range c.LoaMappings {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if m := c.LoaMappings[n]; m.Idp == nil || *m.Idp == "" {
			b.loaRules = append(b.loaRules, m.Rules...)
		} else {
			if b.loaByIdP == nil {
				b.loaByIdP = map[string][]modelv1.LoaRule{}
			}
			b.loaByIdP[*m.Idp] = append(b.loaByIdP[*m.Idp], m.Rules...)
		}
	}
	if b.exceptions, err = loadExceptions(c.TrustExceptions); err != nil {
		return nil, err
	}
	return b, nil
}

// loadSets compiles the policy sets of a tenant bundle.
func (b *Bundle) loadSets(ctx context.Context, c Content, opt LoadOptions) error {
	b.sets = map[string]*policySet{}
	done := map[string]compiled{}
	for name, ps := range c.PolicySets {
		set := &policySet{combining: or(ps.Combining, DenyOverrides)}
		switch set.combining {
		case DenyOverrides, PermitOverrides, FirstApplicable, AllMustPermit:
		default:
			return fmt.Errorf("policy set %s: combining %q is not supported", name, ps.Combining)
		}
		if len(ps.Policies) == 0 {
			return fmt.Errorf("policy set %s: no policies", name)
		}
		for _, pn := range ps.Policies {
			cp, ok := done[pn]
			if !ok {
				p, ok := c.Policies[pn]
				if !ok {
					return fmt.Errorf("policy set %s: policy %s is not in the bundle", name, pn)
				}
				var err error
				if cp, err = compile(ctx, pn, p.Spec, opt, &b.warnings); err != nil {
					return err
				}
				done[pn] = cp
			}
			set.policies = append(set.policies, cp)
		}
		b.sets[name] = set
	}
	return nil
}

// prepare compiles one module and its decision query.
func prepare(ctx context.Context, name, src string) (rego.PreparedEvalQuery, error) {
	mod, err := ast.ParseModuleWithOpts(name+".rego", src, ast.ParserOptions{RegoVersion: ast.RegoV1})
	if err != nil {
		return rego.PreparedEvalQuery{}, err
	}
	pkg := mod.Package.Path.String() // data.ztop.conformance
	return rego.New(
		rego.Query(pkg+".decision"),
		rego.Module(name+".rego", src),
		rego.SetRegoVersion(ast.RegoV1),
		rego.StrictBuiltinErrors(true),
	).PrepareForEval(ctx)
}

// mergeProfiles applies profile_chain in order (common → domain → organization → site); later
// profiles override earlier keys. Profiles named by policies are merged after the chain. Each
// profile brings its parent chain first: ancestors, then the profile's own keys. Grade
// rules merge per field, so a child may raise min_acr and keep the parent's min_clearance.
func mergeProfiles(c Content) (Profile, error) {
	out := Profile{GradeRules: map[string]GradeRule{}}
	names := append([]string(nil), c.PolicySet.ProfileChain...)
	extra := map[string]bool{}
	for _, n := range c.PolicySet.Policies {
		if p := c.Policies[n].Spec.Profile; p != nil && *p != "" && !contains(names, *p) {
			extra[*p] = true
		}
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	names = append(names, keys...)
	applied := map[string]bool{}
	var apply func(n string, path []string) error
	apply = func(n string, path []string) error {
		if contains(path, n) {
			return fmt.Errorf("profile parent cycle: %s", strings.Join(append(path, n), " -> "))
		}
		p, ok := c.Profiles[n]
		if !ok || applied[n] {
			return nil
		}
		if p.Parent != nil && *p.Parent != "" {
			if err := apply(*p.Parent, append(path, n)); err != nil {
				return err
			}
		}
		applied[n] = true
		if t := p.Thresholds; t != nil {
			out.Thresholds.RiskDeny = or2(t.RiskDeny, out.Thresholds.RiskDeny)
			out.Thresholds.RiskStepUp = or2(t.RiskStepUp, out.Thresholds.RiskStepUp)
			out.Thresholds.DecisionTTLMax = or2(t.DecisionTTLMax, out.Thresholds.DecisionTTLMax)
			out.Thresholds.RiskUnavailable = or2(t.RiskUnavailable, out.Thresholds.RiskUnavailable)
		}
		for g, r := range p.GradeRules {
			cur := out.GradeRules[g]
			if r.MinClearance != nil && *r.MinClearance != "" {
				cur.MinClearance = string(*r.MinClearance)
			}
			if r.MinAcr != nil && *r.MinAcr != "" {
				cur.MinAcr = string(*r.MinAcr)
			}
			out.GradeRules[g] = cur
		}
		return nil
	}
	for _, n := range names {
		if err := apply(n, nil); err != nil {
			return Profile{}, err
		}
	}
	return out, nil
}

// checkProfiles holds the bundle's profiles to the keys the spec defines: a typo
// must not silently drop a threshold.
func checkProfiles(ps map[string]modelv1.ProfileSpec) error {
	for n, p := range ps {
		if t := p.Thresholds; t != nil {
			for k, v := range map[string]*int{"risk_deny": t.RiskDeny, "risk_step_up": t.RiskStepUp} {
				if v != nil && (*v < 0 || *v > 100) {
					return fmt.Errorf("profile %s: thresholds.%s must be 0..100", n, k)
				}
			}
			if t.DecisionTTLMax != nil && *t.DecisionTTLMax < 1 {
				return fmt.Errorf("profile %s: thresholds.decision_ttl_max must be at least 1", n)
			}
			if u := t.RiskUnavailable; u != nil && *u != modelv1.RiskUnavailableDenyCs && *u != modelv1.RiskUnavailableOpen {
				return fmt.Errorf("profile %s: thresholds.risk_unavailable must be deny_cs or open", n)
			}
		}
		for g, r := range p.GradeRules {
			if _, ok := gradeRank[g]; !ok {
				return fmt.Errorf("profile %s: grade_rules key %q (O, S or C)", n, g)
			}
			if r.MinClearance != nil {
				if _, ok := gradeRank[string(*r.MinClearance)]; !ok {
					return fmt.Errorf("profile %s: grade_rules.%s.min_clearance %q", n, g, *r.MinClearance)
				}
			}
			if r.MinAcr != nil {
				if _, ok := acrRank[string(*r.MinAcr)]; !ok {
					return fmt.Errorf("profile %s: grade_rules.%s.min_acr %q", n, g, *r.MinAcr)
				}
			}
		}
	}
	return nil
}

// or2 returns a when it is set, else b.
func or2[T any](a, b *T) *T {
	if a != nil {
		return a
	}
	return b
}

func contains(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}
