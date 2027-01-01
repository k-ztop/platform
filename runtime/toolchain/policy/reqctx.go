// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: required_context of a policy from its Rego AST and metadata, checked against the attribute catalog.

package policy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
)

// Entity views of the policy input an attribute is read from (PCH-T21, design 01 7).
const (
	ViewAttributes = "attributes" // input.attributes: the subject's values, posture/risk/response combined with its device's
	ViewSubject    = "subject"    // input.entity_attributes.subject
	ViewDevice     = "device"     // input.entity_attributes.device
)

// ContextRequirement is one required_context item (design 01 7: entity selector, attribute,
// maximum age, handling when missing): what the PDP asks the PCH for, per entity.
type ContextRequirement struct {
	View string // ViewAttributes, ViewSubject or ViewDevice
	Name string
	// Required: a missing value (missing, expired, stale, low quality, conflict) is an evaluation
	// error before the policy runs (EVAL_ATTRIBUTE_MISSING / _EXPIRED), never undefined in Rego.
	// Declared in the policy metadata; references alone are not required (DV-RC2).
	Required bool
	// MaxAgeSeconds asked of the PCH (0: the catalog's).
	MaxAgeSeconds int
}

// attrUse is one place a policy reads an attribute, with the value type the use implies.
type attrUse struct {
	view, name string
	typ        string // string, number, bool, list, object, collection (list or object), "" unknown
	line       int
}

// policyContext is what one policy reads: the static uses and the declared items.
type policyContext struct {
	uses     []attrUse
	declared []ContextRequirement
	// dynamic are the computed keys (and whole-map reads) no declaration covers: the PDP could
	// not know which names to ask for (design 01 7).
	dynamic []string
}

var attrName = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)

// regoContext collects the attribute reads of a Rego module from its AST:
// input.attributes["n"], input.entity_attributes.{subject,device}["n"], object.get on those maps
// with a literal key or path, and the items of the metadata annotation
//
//	# METADATA
//	# custom:
//	#   required_context:
//	#     - {name: hr.department, entity: subject, required: true, max_age_seconds: 600}
//
// A computed key (input.attributes[x], a whole map passed on, an import of input) is accepted
// only when the module declares items for that view: the names asked are the declared ones.
func regoContext(name, src string) (policyContext, error) {
	mod, err := ast.ParseModuleWithOpts(name+".rego", src, ast.ParserOptions{RegoVersion: ast.RegoV1, ProcessAnnotation: true})
	if err != nil {
		return policyContext{}, err
	}
	var pc policyContext
	declaredViews := map[string]bool{}
	for _, a := range mod.Annotations {
		items, err := declaredItems(a.Custom)
		if err != nil {
			return policyContext{}, fmt.Errorf("metadata line %d: %w", row(a.Location), err)
		}
		for _, it := range items {
			declaredViews[it.View] = true
		}
		pc.declared = append(pc.declared, items...)
	}
	dynamic := func(view string, loc *ast.Location, what string) {
		if view == "" { // the whole input or every entity
			if len(declaredViews) > 0 {
				return
			}
		} else if declaredViews[view] {
			return
		}
		pc.dynamic = append(pc.dynamic, fmt.Sprintf("line %d: %s", row(loc), what))
	}
	for _, imp := range mod.Imports {
		if r, ok := imp.Path.Value.(ast.Ref); ok && len(r) > 0 && r[0].Value.Compare(ast.InputRootDocument.Value) == 0 {
			v, _, _, ok := classify(r)
			if ok || len(r) == 1 {
				dynamic(v, imp.Location, "import of "+r.String()+" (read attributes by literal name, or declare required_context)")
			}
		}
	}
	consumed := map[*ast.Term]bool{} // whole-map refs read by object.get with a literal key
	var bad []string
	addUse := func(u attrUse) {
		if !attrName.MatchString(u.name) {
			bad = append(bad, fmt.Sprintf("line %d: %q is not an attribute name (area.name)", u.line, u.name))
			return
		}
		pc.uses = append(pc.uses, u)
	}
	// calls first: object.get keys and the types comparisons imply
	ast.WalkTerms(mod, func(t *ast.Term) bool {
		if c, ok := t.Value.(ast.Call); ok {
			callUses(c, t.Location, consumed, addUse)
		}
		return false
	})
	ast.WalkExprs(mod, func(e *ast.Expr) bool {
		if ts, ok := e.Terms.([]*ast.Term); ok && len(ts) > 0 {
			callUses(ast.Call(ts), e.Location, consumed, addUse)
		}
		return false
	})
	ast.WalkTerms(mod, func(t *ast.Term) bool {
		r, ok := t.Value.(ast.Ref)
		if !ok || consumed[t] || len(r) == 0 || r[0].Value.Compare(ast.InputRootDocument.Value) != 0 {
			return false
		}
		if len(r) == 1 {
			dynamic("", t.Location, "the whole input is read")
			return false
		}
		view, key, rest, ok := classify(r)
		switch {
		case !ok && view == "?":
			bad = append(bad, fmt.Sprintf("line %d: %s: entity_attributes has subject and device only", row(t.Location), r))
		case !ok:
		case key == nil:
			dynamic(view, t.Location, r.String()+" is read as a whole (computed key)")
		default:
			s, isStr := key.Value.(ast.String)
			if !isStr {
				dynamic(view, t.Location, r.String()+": computed key")
				return false
			}
			addUse(attrUse{view: view, name: string(s), typ: restType(rest), line: row(t.Location)})
		}
		return false
	})
	if len(bad) > 0 {
		return policyContext{}, errors.New(strings.Join(bad, "; "))
	}
	return pc, nil
}

// classify splits an input ref: view ("" = every entity, "?" = an unknown entity), the key term
// (nil: the map itself is read) and the path below the value. ok is false for input refs that
// are not attribute maps (input.subject ...).
func classify(r ast.Ref) (view string, key *ast.Term, rest ast.Ref, ok bool) {
	if len(r) < 2 {
		return "", nil, nil, false
	}
	at := 2
	switch {
	case r[1].Value.Compare(ast.String("attributes")) == 0:
		view = ViewAttributes
	case r[1].Value.Compare(ast.String("entity_attributes")) != 0:
		return "", nil, nil, false
	default:
		if len(r) == 2 {
			return "", nil, nil, true
		}
		s, isStr := r[2].Value.(ast.String)
		if !isStr {
			return "", nil, nil, true // computed entity: every entity
		}
		if string(s) != ViewSubject && string(s) != ViewDevice {
			return "?", nil, nil, false
		}
		view, at = string(s), 3
	}
	if len(r) == at {
		return view, nil, nil, true
	}
	return view, r[at], r[at+1:], true
}

// restType is the value type a path below the value implies: a field = object, an index = list.
func restType(rest ast.Ref) string {
	if len(rest) == 0 {
		return ""
	}
	switch rest[0].Value.(type) {
	case ast.String:
		return "object"
	case ast.Number:
		return "list"
	}
	return "collection"
}

// comparisons whose operands share a type, and builtins whose argument is a string or a number.
var (
	compareOps = map[string]bool{"equal": true, "neq": true, "lt": true, "lte": true, "gt": true, "gte": true}
	stringOps  = map[string]bool{"startswith": true, "endswith": true, "contains": true, "lower": true, "upper": true,
		"trim_space": true, "regex.match": true, "split": true, "net.cidr_contains": true}
	numberOps = map[string]bool{"plus": true, "minus": true, "mul": true, "div": true, "rem": true, "abs": true, "round": true}
)

// callUses records what one call says about attribute values: object.get with a literal key on
// an attribute map (the map term is then consumed), and the type a comparison or builtin implies
// for an operand that is exactly one attribute value.
func callUses(c ast.Call, loc *ast.Location, consumed map[*ast.Term]bool, add func(attrUse)) {
	op := c[0].String()
	args := c[1:]
	if op == "object.get" && len(args) >= 2 {
		if r, ok := args[0].Value.(ast.Ref); ok && len(r) > 0 && r[0].Value.Compare(ast.InputRootDocument.Value) == 0 {
			if view, key, _, ok := classify(r); ok && view != "" && key == nil {
				name, typ := "", ""
				switch k := args[1].Value.(type) {
				case ast.String:
					name = string(k)
					if len(args) > 2 {
						typ = scalarType(args[2])
					}
				case *ast.Array:
					if k.Len() > 0 {
						if s, ok := k.Elem(0).Value.(ast.String); ok {
							name = string(s)
							typ = restType(ast.Ref(arrayTerms(k)[1:]))
							if k.Len() == 1 && len(args) > 2 {
								typ = scalarType(args[2])
							}
						}
					}
				}
				if name != "" {
					consumed[args[0]] = true
					add(attrUse{view: view, name: name, typ: typ, line: row(loc)})
				}
			}
		}
		return
	}
	value := func(t *ast.Term) (string, string, bool) { // view and name of exactly one attribute value
		r, ok := t.Value.(ast.Ref)
		if !ok || len(r) == 0 || r[0].Value.Compare(ast.InputRootDocument.Value) != 0 {
			return "", "", false
		}
		view, key, rest, ok := classify(r)
		if !ok || key == nil || len(rest) > 0 {
			return "", "", false
		}
		s, ok := key.Value.(ast.String)
		return view, string(s), ok
	}
	switch {
	case compareOps[op] && len(args) == 2:
		for i, j := range []int{1, 0} {
			if v, n, ok := value(args[i]); ok {
				if typ := scalarType(args[j]); typ != "" {
					add(attrUse{view: v, name: n, typ: typ, line: row(loc)})
				}
			}
		}
	case op == "internal.member_2" && len(args) == 2: // x in collection
		if v, n, ok := value(args[0]); ok {
			if typ := elemType(args[1]); typ != "" {
				add(attrUse{view: v, name: n, typ: typ, line: row(loc)})
			}
		}
		if v, n, ok := value(args[1]); ok {
			add(attrUse{view: v, name: n, typ: "collection", line: row(loc)})
		}
	case stringOps[op] && len(args) > 0:
		i := 0
		if op == "regex.match" && len(args) > 1 {
			i = 1
		}
		if v, n, ok := value(args[i]); ok {
			add(attrUse{view: v, name: n, typ: "string", line: row(loc)})
		}
	case numberOps[op]:
		for _, a := range args {
			if v, n, ok := value(a); ok {
				add(attrUse{view: v, name: n, typ: "number", line: row(loc)})
			}
		}
	}
}

func arrayTerms(a *ast.Array) []*ast.Term {
	out := make([]*ast.Term, 0, a.Len())
	a.Foreach(func(t *ast.Term) { out = append(out, t) })
	return out
}

// scalarType is the catalog value type of a literal ("" for anything else).
func scalarType(t *ast.Term) string {
	switch t.Value.(type) {
	case ast.String:
		return "string"
	case ast.Number:
		return "number"
	case ast.Boolean:
		return "bool"
	}
	return ""
}

// elemType is the type shared by every element of a literal set or array ("" when mixed or not literal).
func elemType(t *ast.Term) string {
	var ts []*ast.Term
	switch c := t.Value.(type) {
	case ast.Set:
		ts = c.Slice()
	case *ast.Array:
		ts = arrayTerms(c)
	default:
		return ""
	}
	typ := ""
	for _, e := range ts {
		et := scalarType(e)
		if et == "" || typ != "" && et != typ {
			return ""
		}
		typ = et
	}
	return typ
}

// declaredItems reads custom.required_context of one annotation.
func declaredItems(custom map[string]any) ([]ContextRequirement, error) {
	v, ok := custom["required_context"]
	if !ok {
		return nil, nil
	}
	l, ok := v.([]any)
	if !ok {
		return nil, errors.New("custom.required_context is a list of {name, entity, required, max_age_seconds}")
	}
	out := make([]ContextRequirement, 0, len(l))
	for i, x := range l {
		m, ok := x.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("required_context[%d] is not an object", i)
		}
		it := ContextRequirement{View: ViewAttributes}
		for k, val := range m {
			switch k {
			case "name":
				it.Name, _ = val.(string)
			case "entity":
				s, _ := val.(string)
				if s != ViewAttributes && s != ViewSubject && s != ViewDevice {
					return nil, fmt.Errorf("required_context[%d].entity %v: attributes, subject or device", i, val)
				}
				it.View = s
			case "required":
				b, ok := val.(bool)
				if !ok {
					return nil, fmt.Errorf("required_context[%d].required is not a boolean", i)
				}
				it.Required = b
			case "max_age_seconds":
				n, ok := wholeNumber(val)
				if !ok || n < 0 {
					return nil, fmt.Errorf("required_context[%d].max_age_seconds is not a whole number of seconds", i)
				}
				it.MaxAgeSeconds = n
			default:
				return nil, fmt.Errorf("required_context[%d]: unknown key %q", i, k)
			}
		}
		if !attrName.MatchString(it.Name) {
			return nil, fmt.Errorf("required_context[%d].name %q is not an attribute name (area.name)", i, it.Name)
		}
		out = append(out, it)
	}
	return out, nil
}

func wholeNumber(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case uint64:
		return int(n), true //nolint:gosec // a number of seconds from the policy metadata
	case float64:
		if n == float64(int(n)) {
			return int(n), true
		}
	}
	return 0, false
}

func row(l *ast.Location) int {
	if l == nil {
		return 0
	}
	return l.Row
}

// requirements are the policy's required_context items: every static read and every declared
// item, one per view and name (required if any declaration says so, the shortest max age).
func (pc policyContext) requirements() []ContextRequirement {
	idx := map[[2]string]int{}
	var out []ContextRequirement
	add := func(it ContextRequirement) {
		k := [2]string{it.View, it.Name}
		i, ok := idx[k]
		if !ok {
			idx[k] = len(out)
			out = append(out, it)
			return
		}
		out[i].Required = out[i].Required || it.Required
		if it.MaxAgeSeconds > 0 && (out[i].MaxAgeSeconds == 0 || it.MaxAgeSeconds < out[i].MaxAgeSeconds) {
			out[i].MaxAgeSeconds = it.MaxAgeSeconds
		}
	}
	for _, u := range pc.uses {
		add(ContextRequirement{View: u.view, Name: u.name})
	}
	for _, d := range pc.declared {
		add(d)
	}
	sortRequirements(out)
	return out
}

func sortRequirements(l []ContextRequirement) {
	sort.Slice(l, func(i, j int) bool {
		if l[i].Name != l[j].Name {
			return l[i].Name < l[j].Name
		}
		return l[i].View < l[j].View
	})
}

// CatalogEntry is the part of CatalogEntry.spec the bundle build checks policies against.
type CatalogEntry struct {
	Name               string   `json:"name"`
	EntityType         string   `json:"entity_type"`
	AllowedEntityTypes []string `json:"allowed_entity_types"`
	ValueType          string   `json:"value_type"`
}

// standardCatalog are the attributes of the spec catalog (data-model/catalog/attributes.yaml)
// and the PDP state names: a tenant catalog that does not name them still
// builds policies that read them (DV-RC4). The tenant's own entry wins.
var standardCatalog = map[string]CatalogEntry{
	AttrRisk:              {Name: AttrRisk, EntityType: "user", AllowedEntityTypes: []string{"user", "service", "workload", "device"}, ValueType: "object"},
	AttrPosture:           {Name: AttrPosture, EntityType: "device", ValueType: "object"},
	"device.registration": {Name: "device.registration", EntityType: "device", ValueType: "object"},
	AttrClearance:         {Name: AttrClearance, EntityType: "user", ValueType: "string"},
	"hr.department":       {Name: "hr.department", EntityType: "user", ValueType: "string"},
	"authn.last_login_ip": {Name: "authn.last_login_ip", EntityType: "user", ValueType: "string"},
	"authn.last_acr":      {Name: "authn.last_acr", EntityType: "user", ValueType: "string"},
	AttrActiveSessions:    {Name: AttrActiveSessions, EntityType: "user", AllowedEntityTypes: []string{"user", "service", "workload"}, ValueType: "number"},
	AttrRespStepUp:        {Name: AttrRespStepUp, EntityType: "user", AllowedEntityTypes: []string{"user", "service", "workload", "device"}, ValueType: "object"},
	AttrRespTTL:           {Name: AttrRespTTL, EntityType: "user", AllowedEntityTypes: []string{"user", "service", "workload", "device"}, ValueType: "number"},
	AttrRespReauthAfter:   {Name: AttrRespReauthAfter, EntityType: "user", AllowedEntityTypes: []string{"user", "service", "workload", "device"}, ValueType: "number"},
}

// subject entity types (spec catalog entity_types, kind subject) other than device.
var personTypes = []string{"user", "service", "workload"}

// DeviceCombined reports whether the device's value of name also goes into input.attributes
// (combined with the subject's): posture, risk and the response state. Every other name of the
// device is read from input.entity_attributes.device only.
func DeviceCombined(name string) bool {
	return name == AttrPosture || name == AttrRisk || slices.Contains(ResponseAttributes, name)
}

// checkCatalog holds one policy's reads to the catalog: the name is registered, the entity the
// policy reads it from may carry it, and every use agrees with its value type.
func checkCatalog(policy string, pc policyContext, cat map[string]CatalogEntry) []string {
	var out []string
	types := func(e CatalogEntry) []string {
		return append([]string{e.EntityType}, e.AllowedEntityTypes...)
	}
	check := func(view, name string, line int, typ string) {
		e, ok := cat[name]
		if !ok {
			e, ok = standardCatalog[name]
		}
		where := fmt.Sprintf("policy %s line %d: %s", policy, line, name)
		if !ok {
			out = append(out, where+": not in the attribute catalog")
			return
		}
		ts := types(e)
		person := slices.ContainsFunc(ts, func(t string) bool { return slices.Contains(personTypes, t) })
		switch view {
		case ViewDevice:
			if !slices.Contains(ts, "device") {
				out = append(out, fmt.Sprintf("%s: read from the device, but the catalog allows it on %s only", where, strings.Join(ts, ", ")))
			}
		case ViewSubject:
			if !person && !slices.Contains(ts, "device") {
				out = append(out, fmt.Sprintf("%s: read from the subject, but the catalog allows it on %s only", where, strings.Join(ts, ", ")))
			}
		default:
			if !person && !DeviceCombined(name) {
				out = append(out, fmt.Sprintf("%s: a device attribute is not in input.attributes; read input.entity_attributes.device[%q]", where, name))
			}
		}
		if typ != "" && !typeFits(typ, e.ValueType) {
			out = append(out, fmt.Sprintf("%s: used as %s, the catalog value type is %s", where, typ, e.ValueType))
		}
	}
	for _, u := range pc.uses {
		check(u.view, u.name, u.line, u.typ)
	}
	for _, d := range pc.declared {
		check(d.View, d.Name, 0, "")
	}
	return out
}

func typeFits(use, catalog string) bool {
	if use == "collection" {
		return catalog == "list" || catalog == "object"
	}
	return use == catalog
}
