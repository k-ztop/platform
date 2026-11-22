// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Site specification type and handling: resources, PEPs, model and stricter overrides.

package policy

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// Site is Site.spec: resources, PEPs, model, allow policy set and stricter overrides.
type Site struct {
	Default   bool `json:"default,omitempty"`
	Resources struct {
		Refs []struct {
			Type string `json:"type"`
			ID   string `json:"id"`
		} `json:"refs,omitempty"`
		Selector *struct {
			Types      []string          `json:"types,omitempty"`
			IDPrefixes []string          `json:"id_prefixes,omitempty"`
			Labels     map[string]string `json:"labels,omitempty"`
		} `json:"selector,omitempty"`
	} `json:"resources"`
	Peps      []string                   `json:"peps,omitempty"`
	ModelRef  *ModelRef                  `json:"model_ref,omitempty"`
	PolicySet string                     `json:"policy_set,omitempty"`
	Combining string                     `json:"combining,omitempty"`
	Overrides map[string]map[string]Cell `json:"overrides,omitempty"`
}

// ResourceEntry is the part of Resource.spec the PDP reads.
type ResourceEntry struct {
	Type      string            `json:"type"`
	ID        string            `json:"id"`
	N2SFGrade string            `json:"n2sf_grade,omitempty"`
	SiteRef   string            `json:"site_ref,omitempty"`
	Level     string            `json:"level,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
}

// Resolved is where a request lands: site, model, level, subject classes and the merged cell.
type Resolved struct {
	Site      string
	ModelName string
	Model     *Model
	PolicySet string
	Combining string
	Level     string
	Classes   []string
	Cell      Cell
}

// models holds the model part of a tenant bundle (bundle_content.v1).
type models struct {
	models      map[string]*Model
	sites       map[string]*Site
	siteOrder   []string // sorted names, for a stable selector order
	defaultSite string
	resources   map[string]ResourceEntry // type + "\x00" + id
}

// loadModels checks the models, sites and resources of a bundle (Load calls it only when the
// bundle has models).
func loadModels(c Content, sets map[string]*policySet) (*models, error) {
	m := &models{models: map[string]*Model{}, sites: map[string]*Site{}, resources: map[string]ResourceEntry{}}
	for name, md := range c.Models {
		md := md
		if p := md.Check(); len(p) > 0 {
			return nil, fmt.Errorf("model %s: %s", name, strings.Join(p, "; "))
		}
		if _, ok := sets[md.Allow.PolicySet]; !ok {
			return nil, fmt.Errorf("model %s: allow.policy_set %s is not in the bundle", name, md.Allow.PolicySet)
		}
		m.models[name] = &md
	}
	for name, s := range c.Sites {
		s := s
		if s.Default {
			if m.defaultSite != "" {
				return nil, fmt.Errorf("sites %s and %s are both default", m.defaultSite, name)
			}
			m.defaultSite = name
		}
		m.sites[name] = &s
		m.siteOrder = append(m.siteOrder, name)
	}
	sort.Strings(m.siteOrder)
	if m.defaultSite == "" {
		return nil, errors.New("bundle has models but no default site")
	}
	if m.sites[m.defaultSite].ModelRef == nil {
		return nil, fmt.Errorf("default site %s has no model_ref", m.defaultSite)
	}
	for _, name := range m.siteOrder {
		s := m.sites[name]
		md, mname, err := m.modelOf(s)
		if err != nil {
			return nil, fmt.Errorf("site %s: %w", name, err)
		}
		if s.PolicySet != "" {
			if _, ok := sets[s.PolicySet]; !ok {
				return nil, fmt.Errorf("site %s: policy_set %s is not in the bundle", name, s.PolicySet)
			}
		}
		switch s.Combining {
		case "", DenyOverrides, FirstApplicable, AllMustPermit:
		default:
			return nil, fmt.Errorf("site %s: combining %q", name, s.Combining)
		}
		// Overrides only tighten (meta-policy, D127); relaxing goes through an exception.
		for class, row := range s.Overrides {
			for level, over := range row {
				base, ok := md.Matrix[class][level]
				if !ok {
					return nil, fmt.Errorf("site %s: override %s.%s is not a cell of model %s", name, class, level, mname)
				}
				if r := md.Relaxed(base, Overlay(base, over)); len(r) > 0 {
					return nil, fmt.Errorf("site %s: override %s.%s relaxes %s (only stricter values; use an exception)", name, class, level, strings.Join(r, ", "))
				}
			}
		}
	}
	for _, r := range c.Resources {
		if r.SiteRef != "" && m.sites[r.SiteRef] == nil {
			return nil, fmt.Errorf("resource %s %s: site %s is not in the bundle", r.Type, r.ID, r.SiteRef)
		}
		m.resources[r.Type+"\x00"+r.ID] = r
	}
	return m, nil
}

// modelOf returns the model of a site (the default site's when the site names none).
func (m *models) modelOf(s *Site) (*Model, string, error) {
	ref := s.ModelRef
	if ref == nil {
		ref = m.sites[m.defaultSite].ModelRef
	}
	md, ok := m.models[ref.Name]
	if !ok {
		return nil, "", fmt.Errorf("model %s is not in the bundle", ref.Name)
	}
	if ref.ModelVersion != 0 && ref.ModelVersion != md.ModelVersion {
		return nil, "", fmt.Errorf("model %s edition %d is not in the bundle (bundle has %d)", ref.Name, ref.ModelVersion, md.ModelVersion)
	}
	return md, ref.Name, nil
}

// resolveResource finds site, model, policy set and level of a request's resource (policy
// model v0.2 6.1: resource -> site -> site model or tenant model).
func (m *models) resolveResource(req map[string]any) Resolved {
	rt, rid := str(path(req, "resource", "type")), str(path(req, "resource", "id"))
	grade := str(path(req, "resource", "properties", "n2sf_grade"))
	level := str(path(req, "resource", "properties", "level"))
	entry, known := m.resources[rt+"\x00"+rid]
	if known {
		// The registered resource is the trusted source of grade, level and site.
		if entry.N2SFGrade != "" {
			grade = entry.N2SFGrade
		}
		if entry.Level != "" {
			level = entry.Level
		}
	}
	site := ""
	switch {
	case known && entry.SiteRef != "":
		site = entry.SiteRef
	default:
		site = m.siteFor(rt, rid, entry.Labels)
	}
	s := m.sites[site]
	md, mname, _ := m.modelOf(s) // checked at load
	r := Resolved{Site: site, ModelName: mname, Model: md, PolicySet: s.PolicySet, Combining: s.Combining}
	if r.PolicySet == "" {
		r.PolicySet = md.Allow.PolicySet
	}
	if r.Combining == "" {
		r.Combining = or(md.Allow.Combining, DenyOverrides)
	}
	r.Level = md.LevelOf(level, or(grade, "O"))
	return r
}

// cell sets the subject classes and the merged cell (site overrides applied per class).
func (m *models) cell(r *Resolved, req map[string]any, attrs map[string]any) {
	md, s := r.Model, m.sites[r.Site]
	r.Classes = md.classes(req, attrs)
	cells := make([]Cell, 0, len(r.Classes))
	for _, c := range r.Classes {
		cell := md.Matrix[c][r.Level]
		if over, ok := s.Overrides[c][r.Level]; ok {
			cell = Overlay(cell, over)
		}
		cells = append(cells, cell)
	}
	r.Cell = md.Merge(cells...)
}

// siteFor picks the site whose refs list the resource, else the first (by name) whose selector
// matches, else the default site.
func (m *models) siteFor(rt, rid string, labels map[string]string) string {
	for _, n := range m.siteOrder {
		for _, ref := range m.sites[n].Resources.Refs {
			if ref.Type == rt && ref.ID == rid {
				return n
			}
		}
	}
	for _, n := range m.siteOrder {
		sel := m.sites[n].Resources.Selector
		if sel == nil {
			continue
		}
		if len(sel.Types) > 0 && !slices.Contains(sel.Types, rt) {
			continue
		}
		if len(sel.IDPrefixes) > 0 && !slices.ContainsFunc(sel.IDPrefixes, func(p string) bool { return strings.HasPrefix(rid, p) }) {
			continue
		}
		ok := true
		for k, v := range sel.Labels {
			ok = ok && labels[k] == v
		}
		if ok && (len(sel.Types) > 0 || len(sel.IDPrefixes) > 0 || len(sel.Labels) > 0) {
			return n
		}
	}
	return m.defaultSite
}

// classes returns the subject classes a request's subject belongs to (all that match), or the
// default class.
func (md *Model) classes(req map[string]any, attrs map[string]any) []string {
	st := str(path(req, "subject", "type"))
	props, _ := path(req, "subject", "properties").(map[string]any)
	groups, roles := strList(props["groups"]), strList(props["roles"])
	org := str(props["org"])
	var out []string
	for _, c := range md.SubjectClasses {
		if c.Match == nil {
			continue
		}
		mt := c.Match
		if len(mt.SubjectTypes)+len(mt.Groups)+len(mt.Roles)+len(mt.Orgs)+len(mt.Attributes) == 0 {
			continue
		}
		ok := (len(mt.SubjectTypes) == 0 || slices.Contains(mt.SubjectTypes, st)) &&
			(len(mt.Groups) == 0 || len(intersect(mt.Groups, groups)) > 0) &&
			(len(mt.Roles) == 0 || len(intersect(mt.Roles, roles)) > 0) &&
			(len(mt.Orgs) == 0 || slices.Contains(mt.Orgs, org))
		for k, v := range mt.Attributes {
			ok = ok && fmt.Sprint(attrs[k]) == v
		}
		if ok {
			out = append(out, c.Name)
		}
	}
	if len(out) > 0 {
		return out
	}
	if md.DefaultClass != "" {
		return []string{md.DefaultClass}
	}
	for _, c := range md.SubjectClasses {
		if c.Kind == "human" {
			return []string{c.Name}
		}
	}
	return []string{md.SubjectClasses[0].Name}
}

func strList(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
