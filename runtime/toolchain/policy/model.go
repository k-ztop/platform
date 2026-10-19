// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Policy model types and checks: access-condition matrix, allow policies and response rules.

package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
)

// Policy model (D127~D129, spec policy_model.v1): a matrix of minimum access conditions per
// subject class and level, the allow policies and the response rules. The types mirror
// PolicyModel.spec with the JSON names of the spec, so a bundle decodes without the generated
// models (they follow once specgen is synced).

// Model is PolicyModel.spec.
type Model struct {
	Title          map[string]string          `json:"title,omitempty"`
	Framework      string                     `json:"framework"`
	ModelVersion   int                        `json:"model_version"`
	Base           *ModelRef                  `json:"base,omitempty"`
	ReadOnly       bool                       `json:"read_only,omitempty"`
	Levels         []Level                    `json:"levels"`
	SubjectClasses []SubjectClass             `json:"subject_classes"`
	DefaultClass   string                     `json:"default_class,omitempty"`
	Matrix         map[string]map[string]Cell `json:"matrix"`
	Allow          struct {
		PolicySet string `json:"policy_set"`
		Combining string `json:"combining,omitempty"`
	} `json:"allow"`
	Response struct {
		DetectionRules []string `json:"detection_rules,omitempty"`
		ResponseRules  []string `json:"response_rules,omitempty"`
	} `json:"response"`
	DecisionTTLMax int               `json:"decision_ttl_max,omitempty"`
	Mapping        []json.RawMessage `json:"mapping,omitempty"` // standard mapping table, not used by the PDP
}

// ModelRef is PolicyModelRef.
type ModelRef struct {
	Name         string `json:"name"`
	ModelVersion int    `json:"model_version,omitempty"`
}

// Level is one entry of the level axis (highest first).
type Level struct {
	Name       string            `json:"name"`
	Title      map[string]string `json:"title,omitempty"`
	N2SFGrades []string          `json:"n2sf_grades,omitempty"`
}

// SubjectClass is one entry of the subject class axis.
type SubjectClass struct {
	Name  string            `json:"name"`
	Title map[string]string `json:"title,omitempty"`
	Kind  string            `json:"kind"` // human | workload
	Match *struct {
		SubjectTypes []string          `json:"subject_types,omitempty"`
		Groups       []string          `json:"groups,omitempty"`
		Roles        []string          `json:"roles,omitempty"`
		Orgs         []string          `json:"orgs,omitempty"`
		Attributes   map[string]string `json:"attributes,omitempty"`
	} `json:"match,omitempty"`
}

// Cell is MatrixCell: a key left out (nil) sets no condition.
type Cell struct {
	Deny              *bool            `json:"deny,omitempty"`
	MinClearance      string           `json:"min_clearance,omitempty"`
	MinLoa            string           `json:"min_loa,omitempty"`
	PhishingResistant *bool            `json:"phishing_resistant,omitempty"`
	Device            *Device          `json:"device,omitempty"`
	Network           *Network         `json:"network,omitempty"`
	Session           *Session         `json:"session,omitempty"`
	Reauth            *Reauth          `json:"reauth,omitempty"`
	Risk              *RiskBands       `json:"risk,omitempty"`
	RiskUnavailable   string           `json:"risk_unavailable,omitempty"` // deny | open
	MaxSessions       *int             `json:"max_sessions,omitempty"`
	Failsafe          string           `json:"failsafe,omitempty"` // deny | cache | allow
	Obligations       []map[string]any `json:"obligations,omitempty"`
	DecisionTTLMax    *int             `json:"decision_ttl_max,omitempty"`
	Workload          *Workload        `json:"workload,omitempty"`
	Restricted        *Restricted      `json:"restricted,omitempty"`
}

// Restricted is RestrictedAccess (KR-35, NIST SP 1800-35 C-6·H-6): when the device or
// network condition named in When fails, an action in Actions is still allowed with the
// obligations the PEP must carry out (permit_conditional, ALLOW_RESTRICTED); other actions, a
// PEP that cannot carry them out, and evaluation errors keep the deny.
type Restricted struct {
	When        []string         `json:"when"`              // device | network
	Actions     []string         `json:"actions,omitempty"` // default [read]
	Obligations []map[string]any `json:"obligations"`
}

// restrictedFor reports whether a failed condition ("device" or "network") falls back to
// restricted access for the action.
func (c Cell) restrictedFor(cond, action string) bool {
	r := c.Restricted
	if r == nil || len(r.Obligations) == 0 || !slices.Contains(r.When, cond) {
		return false
	}
	acts := r.Actions
	if len(acts) == 0 {
		acts = []string{"read"}
	}
	return slices.Contains(acts, action)
}

// Device is DeviceRequirement.
type Device struct {
	Trust           string `json:"trust"` // none | registered | managed | compliant
	MaxPatchAgeDays *int   `json:"max_patch_age_days,omitempty"`
	Antivirus       *bool  `json:"antivirus,omitempty"`
	DiskEncryption  *bool  `json:"disk_encryption,omitempty"`
}

// Network is NetworkRequirement.
type Network struct {
	Zones  []string `json:"zones,omitempty"`
	Remote string   `json:"remote,omitempty"` // allow | deny
}

// Session is SessionLimits (seconds).
type Session struct {
	Max  *int `json:"max,omitempty"`
	Idle *int `json:"idle,omitempty"`
}

// Reauth is ReauthRule.
type Reauth struct {
	Period    *int     `json:"period,omitempty"`
	OnActions []string `json:"on_actions,omitempty"`
}

// RiskBands are the risk step-up and deny thresholds.
type RiskBands struct {
	StepUp *int `json:"step_up,omitempty"`
	Deny   *int `json:"deny,omitempty"`
}

// Workload is WorkloadRequirement: every listed identity proof is required (mtls, workload_token).
type Workload struct {
	Identity    []string `json:"identity"`
	TokenTTLMax *int     `json:"token_ttl_max,omitempty"`
	Paths       []string `json:"paths,omitempty"`
}

var deviceRank = map[string]int{"none": 0, "registered": 1, "managed": 2, "compliant": 3}

var failsafeRank = map[string]int{"allow": 0, "cache": 1, "deny": 2}

// levelRank returns the position of a level from the lowest (0) up; -1 when unknown.
func (m *Model) levelRank(name string) int {
	for i, l := range m.Levels {
		if l.Name == name {
			return len(m.Levels) - 1 - i
		}
	}
	return -1
}

// LevelOf returns the model level of a resource: its own level, else the level listing its
// n2sf_grade, else the lowest level.
func (m *Model) LevelOf(level, grade string) string {
	if level != "" && m.levelRank(level) >= 0 {
		return level
	}
	for _, l := range m.Levels {
		if slices.Contains(l.N2SFGrades, grade) {
			return l.Name
		}
	}
	return m.Levels[len(m.Levels)-1].Name
}

// Check validates a model on its own: axes, a complete matrix, cell values and the hierarchy
// rule (a higher level asks at least what a lower one asks, for every class). It returns the
// problems found.
func (m *Model) Check() []string {
	var p []string
	add := func(f string, a ...any) { p = append(p, fmt.Sprintf(f, a...)) }
	if len(m.Levels) == 0 || len(m.SubjectClasses) == 0 {
		return []string{"levels and subject_classes must not be empty"}
	}
	if m.ModelVersion < 1 {
		add("model_version must be at least 1")
	}
	if m.Allow.PolicySet == "" {
		add("allow.policy_set is required")
	}
	switch m.Allow.Combining {
	case "", DenyOverrides, FirstApplicable, AllMustPermit:
	default:
		add("allow.combining %q", m.Allow.Combining)
	}
	seen := map[string]bool{}
	for _, l := range m.Levels {
		if seen["l/"+l.Name] {
			add("level %s twice", l.Name)
		}
		seen["l/"+l.Name] = true
	}
	kinds := map[string]string{}
	for _, c := range m.SubjectClasses {
		if kinds[c.Name] != "" {
			add("subject class %s twice", c.Name)
		}
		kinds[c.Name] = c.Kind
	}
	if m.DefaultClass != "" && kinds[m.DefaultClass] == "" {
		add("default_class %s is not a subject class", m.DefaultClass)
	}
	for class := range m.Matrix {
		if kinds[class] == "" {
			add("matrix row %s is not a subject class", class)
		}
	}
	for _, c := range m.SubjectClasses {
		row := m.Matrix[c.Name]
		for name := range row {
			if m.levelRank(name) < 0 {
				add("matrix.%s.%s: %s is not a level", c.Name, name, name)
			}
		}
		for i, l := range m.Levels {
			cell, ok := row[l.Name]
			if !ok {
				add("matrix.%s.%s missing", c.Name, l.Name)
				continue
			}
			for _, e := range m.checkCell(cell, c.Kind, i) {
				add("matrix.%s.%s: %s", c.Name, l.Name, e)
			}
			if i+1 < len(m.Levels) {
				if lower, ok := row[m.Levels[i+1].Name]; ok {
					for _, k := range m.Relaxed(lower, cell) {
						add("matrix.%s.%s asks less than %s for %s (a higher level must contain the lower requirements)", c.Name, l.Name, m.Levels[i+1].Name, k)
					}
				}
			}
		}
	}
	sort.Strings(p)
	return p
}

// checkCell validates one cell; idx is the level position (0 = highest).
func (m *Model) checkCell(c Cell, kind string, idx int) []string {
	var p []string
	if c.MinClearance != "" && m.levelRank(c.MinClearance) < 0 {
		p = append(p, "min_clearance "+c.MinClearance+" is not a level")
	}
	if c.MinLoa != "" && acrRank[c.MinLoa] == 0 {
		p = append(p, "min_loa "+c.MinLoa)
	}
	if c.Device != nil {
		if _, ok := deviceRank[c.Device.Trust]; !ok {
			p = append(p, "device.trust "+c.Device.Trust)
		}
	}
	if c.Failsafe != "" {
		if _, ok := failsafeRank[c.Failsafe]; !ok {
			p = append(p, "failsafe "+c.Failsafe)
		} else if c.Failsafe == "allow" && idx < 2 && len(m.Levels) > 1 {
			p = append(p, "failsafe allow is not allowed for the two highest levels")
		}
	}
	if c.Risk != nil && c.Risk.StepUp != nil && c.Risk.Deny != nil && *c.Risk.StepUp >= *c.Risk.Deny {
		p = append(p, "risk.step_up must be below risk.deny")
	}
	if kind == "workload" && (c.MinLoa != "" || c.PhishingResistant != nil) {
		p = append(p, "a workload class uses workload, not min_loa or phishing_resistant")
	}
	if kind == "human" && c.Workload != nil {
		p = append(p, "a human class does not use workload")
	}
	for _, o := range c.Obligations {
		if t, _ := o["type"].(string); t == "" {
			p = append(p, "obligation without type")
		}
	}
	if r := c.Restricted; r != nil {
		if len(r.When) == 0 || len(r.Obligations) == 0 {
			p = append(p, "restricted needs when and obligations")
		}
		for _, w := range r.When {
			switch {
			case w != "device" && w != "network":
				p = append(p, "restricted.when "+w+": device or network")
			case w == "device" && (c.Device == nil || c.Device.Trust == "none"), w == "network" && c.Network == nil:
				p = append(p, "restricted.when "+w+" without a "+w+" condition")
			}
		}
		for _, o := range r.Obligations {
			if t, _ := o["type"].(string); t == "" {
				p = append(p, "restricted obligation without type")
			}
		}
	}
	return p
}

// Relaxed lists the keys where cell c asks less than base (meta-policy "stricter only": a
// site override, a tenant copy and a higher level may only tighten). Empty = c is at least as
// strict as base.
func (m *Model) Relaxed(base, c Cell) []string {
	var out []string
	add := func(k string) { out = append(out, k) }
	if isTrue(base.Deny) && !isTrue(c.Deny) {
		add("deny")
	}
	if isTrue(c.Deny) {
		return out // no access is the strictest cell
	}
	if base.MinClearance != "" && m.levelRank(c.MinClearance) < m.levelRank(base.MinClearance) {
		add("min_clearance")
	}
	if acrRank[c.MinLoa] < acrRank[base.MinLoa] {
		add("min_loa")
	}
	if isTrue(base.PhishingResistant) && !isTrue(c.PhishingResistant) {
		add("phishing_resistant")
	}
	if base.Device != nil {
		switch {
		case c.Device == nil || deviceRank[c.Device.Trust] < deviceRank[base.Device.Trust]:
			add("device.trust")
		default:
			if looser(base.Device.MaxPatchAgeDays, c.Device.MaxPatchAgeDays) {
				add("device.max_patch_age_days")
			}
			if isTrue(base.Device.Antivirus) && !isTrue(c.Device.Antivirus) {
				add("device.antivirus")
			}
			if isTrue(base.Device.DiskEncryption) && !isTrue(c.Device.DiskEncryption) {
				add("device.disk_encryption")
			}
		}
	}
	if base.Network != nil {
		cn := c.Network
		if cn == nil {
			cn = &Network{}
		}
		if len(base.Network.Zones) > 0 && (len(cn.Zones) == 0 || !subset(cn.Zones, base.Network.Zones)) {
			add("network.zones")
		}
		if base.Network.Remote == "deny" && cn.Remote != "deny" {
			add("network.remote")
		}
	}
	// Restricted access lets a failed device or network condition through: it relaxes a cell
	// that has that condition unless the base falls back the same way, for the same actions,
	// with at least the same obligations.
	if r := c.Restricted; r != nil {
		for _, w := range r.When {
			has := w == "device" && base.Device != nil && base.Device.Trust != "none" || w == "network" && base.Network != nil
			if !has {
				continue
			}
			br := base.Restricted
			switch {
			case br == nil || !slices.Contains(br.When, w):
				add("restricted.when")
			case !subset(orRead(r.Actions), orRead(br.Actions)):
				add("restricted.actions")
			case !subset(obligationTypes(br.Obligations), obligationTypes(r.Obligations)):
				add("restricted.obligations")
			}
		}
	}
	if base.Session != nil {
		cs := c.Session
		if cs == nil {
			cs = &Session{}
		}
		if looser(base.Session.Max, cs.Max) {
			add("session.max")
		}
		if looser(base.Session.Idle, cs.Idle) {
			add("session.idle")
		}
	}
	if base.Reauth != nil {
		cr := c.Reauth
		if cr == nil {
			cr = &Reauth{}
		}
		if looser(base.Reauth.Period, cr.Period) {
			add("reauth.period")
		}
		if !subset(base.Reauth.OnActions, cr.OnActions) {
			add("reauth.on_actions")
		}
	}
	if base.Risk != nil {
		cr := c.Risk
		if cr == nil {
			cr = &RiskBands{}
		}
		if looser(base.Risk.StepUp, cr.StepUp) {
			add("risk.step_up")
		}
		if looser(base.Risk.Deny, cr.Deny) {
			add("risk.deny")
		}
	}
	if base.RiskUnavailable == "deny" && c.RiskUnavailable != "deny" {
		add("risk_unavailable")
	}
	if looser(base.MaxSessions, c.MaxSessions) {
		add("max_sessions")
	}
	if base.Failsafe != "" && failsafeRank[or(c.Failsafe, "allow")] < failsafeRank[base.Failsafe] {
		add("failsafe")
	}
	if !subset(obligationTypes(base.Obligations), obligationTypes(c.Obligations)) {
		add("obligations")
	}
	if looser(base.DecisionTTLMax, c.DecisionTTLMax) {
		add("decision_ttl_max")
	}
	if base.Workload != nil {
		cw := c.Workload
		if cw == nil || !subset(base.Workload.Identity, cw.Identity) {
			add("workload.identity")
		} else {
			if looser(base.Workload.TokenTTLMax, cw.TokenTTLMax) {
				add("workload.token_ttl_max")
			}
			if len(base.Workload.Paths) > 0 && (len(cw.Paths) == 0 || !subset(cw.Paths, base.Workload.Paths)) {
				add("workload.paths")
			}
		}
	}
	return out
}

// Merge combines cells of several subject classes to the strictest value per key (policy
// model v0.2 4.1: min_* highest, conditions ANDed, times lowest).
func (m *Model) Merge(cells ...Cell) Cell {
	if len(cells) == 0 {
		return Cell{}
	}
	out := cells[0]
	for _, c := range cells[1:] {
		out = m.merge2(out, c)
	}
	return out
}

func (m *Model) merge2(a, b Cell) Cell {
	o := a
	if isTrue(b.Deny) {
		o.Deny = b.Deny
	}
	if m.levelRank(b.MinClearance) > m.levelRank(a.MinClearance) {
		o.MinClearance = b.MinClearance
	}
	if acrRank[b.MinLoa] > acrRank[a.MinLoa] {
		o.MinLoa = b.MinLoa
	}
	if isTrue(b.PhishingResistant) {
		o.PhishingResistant = b.PhishingResistant
	}
	if b.Device != nil {
		if a.Device == nil {
			o.Device = b.Device
		} else {
			d := *a.Device
			if deviceRank[b.Device.Trust] > deviceRank[d.Trust] {
				d.Trust = b.Device.Trust
			}
			d.MaxPatchAgeDays = minPtr(d.MaxPatchAgeDays, b.Device.MaxPatchAgeDays)
			d.Antivirus = orTrue(d.Antivirus, b.Device.Antivirus)
			d.DiskEncryption = orTrue(d.DiskEncryption, b.Device.DiskEncryption)
			o.Device = &d
		}
	}
	if b.Network != nil {
		if a.Network == nil {
			o.Network = b.Network
		} else {
			n := Network{Zones: a.Network.Zones, Remote: a.Network.Remote}
			switch {
			case len(n.Zones) == 0:
				n.Zones = b.Network.Zones
			case len(b.Network.Zones) > 0:
				n.Zones = intersect(n.Zones, b.Network.Zones)
				if len(n.Zones) == 0 {
					n.Zones = []string{"-"} // no zone satisfies both: nothing passes
				}
			}
			if b.Network.Remote == "deny" {
				n.Remote = "deny"
			}
			o.Network = &n
		}
	}
	if b.Session != nil {
		s := Session{}
		if a.Session != nil {
			s = *a.Session
		}
		s.Max, s.Idle = minPtr(s.Max, b.Session.Max), minPtr(s.Idle, b.Session.Idle)
		o.Session = &s
	}
	if b.Reauth != nil {
		r := Reauth{}
		if a.Reauth != nil {
			r = *a.Reauth
		}
		r.Period = minPtr(r.Period, b.Reauth.Period)
		r.OnActions = unionStr(r.OnActions, b.Reauth.OnActions)
		o.Reauth = &r
	}
	if b.Risk != nil {
		r := RiskBands{}
		if a.Risk != nil {
			r = *a.Risk
		}
		r.StepUp, r.Deny = minPtr(r.StepUp, b.Risk.StepUp), minPtr(r.Deny, b.Risk.Deny)
		o.Risk = &r
	}
	if b.RiskUnavailable == "deny" {
		o.RiskUnavailable = "deny"
	}
	o.MaxSessions = minPtr(a.MaxSessions, b.MaxSessions)
	if b.Failsafe != "" && (a.Failsafe == "" || failsafeRank[b.Failsafe] > failsafeRank[a.Failsafe]) {
		o.Failsafe = b.Failsafe
	}
	o.Obligations = mergeObligations(a.Obligations, b.Obligations)
	o.DecisionTTLMax = minPtr(a.DecisionTTLMax, b.DecisionTTLMax)
	// restricted access only where both classes allow it: the conditions and actions both name,
	// with the obligations of both
	if a.Restricted == nil || b.Restricted == nil {
		o.Restricted = nil
	} else {
		r := Restricted{When: intersect(a.Restricted.When, b.Restricted.When), Actions: intersect(orRead(a.Restricted.Actions), orRead(b.Restricted.Actions)),
			Obligations: mergeObligations(a.Restricted.Obligations, b.Restricted.Obligations)}
		o.Restricted = &r
		if len(r.When) == 0 || len(r.Actions) == 0 {
			o.Restricted = nil
		}
	}
	if b.Workload != nil {
		if a.Workload == nil {
			o.Workload = b.Workload
		} else {
			w := *a.Workload
			w.Identity = unionStr(w.Identity, b.Workload.Identity) // every listed proof is required
			w.TokenTTLMax = minPtr(w.TokenTTLMax, b.Workload.TokenTTLMax)
			if len(w.Paths) == 0 {
				w.Paths = b.Workload.Paths
			} else if len(b.Workload.Paths) > 0 {
				w.Paths = intersect(w.Paths, b.Workload.Paths)
			}
			o.Workload = &w
		}
	}
	return o
}

// Overlay applies a site override cell on top of the model cell: every key the override sets
// replaces the model's (the caller has checked with Relaxed that it only tightens).
func Overlay(base, over Cell) Cell {
	o := base
	if over.Deny != nil {
		o.Deny = over.Deny
	}
	if over.MinClearance != "" {
		o.MinClearance = over.MinClearance
	}
	if over.MinLoa != "" {
		o.MinLoa = over.MinLoa
	}
	if over.PhishingResistant != nil {
		o.PhishingResistant = over.PhishingResistant
	}
	if over.Device != nil {
		o.Device = over.Device
	}
	if over.Network != nil {
		o.Network = over.Network
	}
	if over.Session != nil {
		o.Session = over.Session
	}
	if over.Reauth != nil {
		o.Reauth = over.Reauth
	}
	if over.Risk != nil {
		o.Risk = over.Risk
	}
	if over.RiskUnavailable != "" {
		o.RiskUnavailable = over.RiskUnavailable
	}
	if over.MaxSessions != nil {
		o.MaxSessions = over.MaxSessions
	}
	if over.Failsafe != "" {
		o.Failsafe = over.Failsafe
	}
	if over.Obligations != nil {
		o.Obligations = mergeObligations(base.Obligations, over.Obligations)
	}
	if over.DecisionTTLMax != nil {
		o.DecisionTTLMax = over.DecisionTTLMax
	}
	if over.Workload != nil {
		o.Workload = over.Workload
	}
	if over.Restricted != nil {
		o.Restricted = over.Restricted
	}
	return o
}

// orRead is the restricted actions with the default.
func orRead(acts []string) []string {
	if len(acts) == 0 {
		return []string{"read"}
	}
	return acts
}

// RelaxedModel lists where model c asks less than base (a tenant copy of a platform model, or
// a new edition): same axes, and every cell at least as strict.
func RelaxedModel(base, c *Model) []string {
	var out []string
	for _, cl := range base.SubjectClasses {
		for _, l := range base.Levels {
			bc := base.Matrix[cl.Name][l.Name]
			cc, ok := c.Matrix[cl.Name][l.Name]
			if !ok {
				out = append(out, fmt.Sprintf("matrix.%s.%s missing", cl.Name, l.Name))
				continue
			}
			for _, k := range base.Relaxed(bc, cc) {
				out = append(out, fmt.Sprintf("matrix.%s.%s.%s", cl.Name, l.Name, k))
			}
		}
	}
	return out
}

func isTrue(b *bool) bool { return b != nil && *b }

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// looser: a limit (smaller = stricter) is relaxed when base sets it and c does not, or c's is
// larger.
func looser(base, c *int) bool { return base != nil && (c == nil || *c > *base) }

func minPtr(a, b *int) *int {
	switch {
	case a == nil:
		return b
	case b == nil || *a <= *b:
		return a
	}
	return b
}

func orTrue(a, b *bool) *bool {
	if isTrue(b) {
		return b
	}
	return a
}

func subset(a, b []string) bool {
	for _, x := range a {
		if !slices.Contains(b, x) {
			return false
		}
	}
	return true
}

func intersect(a, b []string) []string {
	var out []string
	for _, x := range a {
		if slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

func unionStr(a, b []string) []string { return union(a, b) }

func obligationTypes(l []map[string]any) []string {
	out := make([]string, 0, len(l))
	for _, o := range l {
		if t, _ := o["type"].(string); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// mergeObligations keeps a's obligations and adds b's types a does not have.
func mergeObligations(a, b []map[string]any) []map[string]any {
	have := obligationTypes(a)
	out := append([]map[string]any(nil), a...)
	for _, o := range b {
		if t, _ := o["type"].(string); t != "" && !slices.Contains(have, t) {
			out = append(out, o)
			have = append(have, t)
		}
	}
	return out
}
