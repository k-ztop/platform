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
	"sort"
	"strings"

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
		Version *int       `json:"version"`
		Spec    PolicySpec `json:"spec"`
	} `json:"policies"`
	Profiles map[string]Profile `json:"profiles"`
	// LoaMappings are the tenant's LoaMapping.spec by name (KR-15, draft): the PDP turns the
	// IdP's acr/amr into loa1~loa3 before the policies see them.
	LoaMappings map[string]LoaMapping `json:"loa_mappings"`
	// TrustExceptions are the tenant's Published TrustException.spec by name (KR-16, draft).
	TrustExceptions map[string]TrustException `json:"trust_exceptions"`
}

// LoaMapping is LoaMapping.spec.
type LoaMapping struct {
	IdP   string    `json:"idp"`
	Rules []LoaRule `json:"rules"`
}

// LoaRule is one rule; the first matching rule wins.
type LoaRule struct {
	Acr    string   `json:"acr"`
	AmrAll []string `json:"amr_all"`
	AmrAny []string `json:"amr_any"`
	Loa    string   `json:"loa"`
}

// PolicySpec is Policy.spec.
type PolicySpec struct {
	Engine   string `json:"engine"`
	Language string `json:"language"`
	Source   struct {
		Inline *string         `json:"inline"`
		Git    json.RawMessage `json:"git"`
	} `json:"source"`
	Profile string `json:"profile"`
}

// Profile is Profile.spec; the PDP reads thresholds and grade_rules.
type Profile struct {
	Domain     string               `json:"domain"`
	Parent     string               `json:"parent"`
	Thresholds map[string]any       `json:"thresholds"`
	GradeRules map[string]GradeRule `json:"grade_rules"`
}

// GradeRule is one entry of Profile.grade_rules (draft keys).
type GradeRule struct {
	MinClearance string `json:"min_clearance"`
	MinAcr       string `json:"min_acr"`
}

// Combining rules (PolicySet.combining, D9).
const (
	DenyOverrides   = "deny-overrides"
	PermitOverrides = "permit-overrides"
	FirstApplicable = "first-applicable"
	DefaultRiskDeny = 70  // thresholds.risk_deny when the profile does not say (draft)
	DefaultTTL      = 300 // permit ttl in seconds when the policy does not say
)

// Bundle is a loaded, compiled bundle.
type Bundle struct {
	Revision   string
	Combining  string
	policies   []compiled
	profile    Profile   // merged profile chain
	loaRules   []LoaRule // built-in IdP mapping (idp empty); other IdPs: 1.0 (draft)
	exceptions []exception
}

type compiled struct {
	name  string
	query rego.PreparedEvalQuery
}

// Load parses and compiles bundle content.
func Load(ctx context.Context, revision string, content []byte) (*Bundle, error) {
	var c Content
	dec := json.NewDecoder(strings.NewReader(string(content)))
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("bundle content: %w", err)
	}
	if len(c.PolicySet.Policies) == 0 {
		return nil, errors.New("bundle content: policy_set.policies is empty")
	}
	b := &Bundle{Revision: revision, Combining: c.PolicySet.Combining}
	if b.Combining == "" {
		b.Combining = DenyOverrides
	}
	switch b.Combining {
	case DenyOverrides, PermitOverrides, FirstApplicable:
	default:
		return nil, fmt.Errorf("combining %q is not supported", b.Combining)
	}
	for _, name := range c.PolicySet.Policies {
		p, ok := c.Policies[name]
		if !ok {
			return nil, fmt.Errorf("policy %s is listed but not in the bundle", name)
		}
		if p.Spec.Engine != "opa" || p.Spec.Language != "rego" {
			return nil, fmt.Errorf("policy %s: engine %s/%s is not built in (OPA rego only)", name, p.Spec.Engine, p.Spec.Language)
		}
		if p.Spec.Source.Inline == nil {
			return nil, fmt.Errorf("policy %s: only inline sources are in a bundle", name)
		}
		q, err := prepare(ctx, name, *p.Spec.Source.Inline)
		if err != nil {
			return nil, fmt.Errorf("policy %s: %w", name, err)
		}
		b.policies = append(b.policies, compiled{name: name, query: q})
	}
	b.profile = mergeProfiles(c)
	names := make([]string, 0, len(c.LoaMappings))
	for n := range c.LoaMappings {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if m := c.LoaMappings[n]; m.IdP == "" {
			b.loaRules = append(b.loaRules, m.Rules...)
		}
	}
	var err error
	if b.exceptions, err = loadExceptions(c.TrustExceptions); err != nil {
		return nil, err
	}
	return b, nil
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
// profiles override earlier keys. Profiles named by policies are merged after the chain.
func mergeProfiles(c Content) Profile {
	out := Profile{Thresholds: map[string]any{}, GradeRules: map[string]GradeRule{}}
	names := append([]string(nil), c.PolicySet.ProfileChain...)
	extra := map[string]bool{}
	for _, n := range c.PolicySet.Policies {
		if p := c.Policies[n].Spec.Profile; p != "" && !contains(names, p) {
			extra[p] = true
		}
	}
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	names = append(names, keys...)
	for _, n := range names {
		p, ok := c.Profiles[n]
		if !ok {
			continue
		}
		for k, v := range p.Thresholds {
			out.Thresholds[k] = v
		}
		for k, v := range p.GradeRules {
			out.GradeRules[k] = v
		}
	}
	return out
}

func contains(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}
