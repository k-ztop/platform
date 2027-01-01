// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Policy tool commands (digest, validate, simulate, build, model-check, version) over JSON documents.

// Package policytool is the Go policy tool the management server runs as a process (MS-6,
// KR-7 draft): one JSON document on stdin, one on stdout.
//
//	digest    any JSON                         -> {canonical, digest}
//	validate  {resource, base}                 -> {issues: [ValidationIssue]}
//	simulate  {revision, content, requests,    -> {decisions: [Decision]}  (no decision tokens)
//	           attributes?, peps?}
//	build     {revision, engine, content,      -> {bundle: Bundle, content: canonical JSON}
//	           catalog?, unsigned?}            (computed attribute keys refused; with catalog, every
//	                                           attribute a policy reads checked against it;
//	                                           unsigned: signatures empty, the caller signs)
//	model-check {kind: PolicyModel|Site, resource, base?, model?} -> {issues: [ValidationIssue]}
//	          (meta-policy of policy models and sites, D127: invalid, hierarchy, relaxed, not_relaxable)
//	version                                    -> {version, engine}
//
// Exit code 0 also when validation finds issues; 2 usage or bad input; 1 internal error.
package policytool

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	modelv1 "github.com/k-ztop/spec/gen/go/model/v1"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
)

// Version of the tool, shown in replay evidence (PolicyTool.version()).
const Version = "ztop-policytool/0.9.0-dev opa-v1.21"

// Options for the build command.
type Options struct {
	Signer *policy.Signer // nil: build runs only with unsigned
	Now    func() time.Time
}

// ErrUsage is a usage or input error (exit 2).
var ErrUsage = errors.New("usage")

// Run executes one command.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout io.Writer, opt Options) error {
	if len(args) != 1 {
		return fmt.Errorf("%w: ztop-policytool digest|validate|simulate|build|model-check|version", ErrUsage)
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if args[0] == "version" {
		return emit(stdout, map[string]any{"version": Version, "engine": "opa"})
	}
	in, err := io.ReadAll(io.LimitReader(stdin, 64<<20))
	if err != nil {
		return err
	}
	switch args[0] {
	case "digest":
		c, err := policy.Canonical(in)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrUsage, err)
		}
		return emit(stdout, map[string]any{"canonical": c, "digest": policy.Digest(c)})
	case "validate":
		var req struct {
			Resource struct {
				Kind string          `json:"kind"`
				Spec json.RawMessage `json:"spec"`
			} `json:"resource"`
			Base string `json:"base"`
		}
		if err := json.Unmarshal(in, &req); err != nil {
			return fmt.Errorf("%w: %w", ErrUsage, err)
		}
		issues := []policy.Issue{}
		if req.Resource.Kind == "Policy" {
			var spec modelv1.PolicySpec
			if err := json.Unmarshal(req.Resource.Spec, &spec); err != nil {
				// Not a Policy.spec at all (wrong member types); the schema itself is checked by
				// the management server (M5) before the tool is asked.
				issues = append(issues, policy.Issue{Path: req.Base + "/spec", Code: "schema", Message: err.Error(), Severity: "error"})
			} else {
				issues = append(issues, policy.ValidatePolicy(spec, req.Base)...)
			}
		}
		return emit(stdout, map[string]any{"issues": issues})
	case "model-check":
		var req struct {
			Kind     string          `json:"kind"`
			Resource json.RawMessage `json:"resource"`
			Base     json.RawMessage `json:"base"`
			Model    json.RawMessage `json:"model"`
		}
		if err := json.Unmarshal(in, &req); err != nil {
			return fmt.Errorf("%w: %w", ErrUsage, err)
		}
		issues, err := policy.CheckModelResource(req.Kind, req.Resource, req.Base, req.Model)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrUsage, err)
		}
		return emit(stdout, map[string]any{"issues": issues})
	case "simulate":
		return simulate(ctx, in, stdout)
	case "build":
		return build(in, stdout, opt)
	}
	return fmt.Errorf("%w: unknown command %q", ErrUsage, args[0])
}

func simulate(ctx context.Context, in []byte, stdout io.Writer) error {
	var req struct {
		Revision   string           `json:"revision"`
		Content    json.RawMessage  `json:"content"`
		Requests   []map[string]any `json:"requests"`
		Attributes []struct {
			Entity struct{ Type, ID string } `json:"entity"`
			Name   string                    `json:"name"`
			Value  any                       `json:"value"`
		} `json:"attributes"`
		Peps []struct {
			Name     string `json:"name"`
			Contract []struct {
				Name string `json:"name"`
			} `json:"attribute_contract"`
			Capabilities *[]string `json:"capabilities"` // obligation types it carries out; absent = not checked
		} `json:"peps"`
	}
	if err := json.Unmarshal(in, &req); err != nil {
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}
	b, err := policy.Load(ctx, req.Revision, req.Content)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}
	attrs := map[string]map[string]any{}
	for _, a := range req.Attributes {
		k := a.Entity.Type + "/" + a.Entity.ID
		if attrs[k] == nil {
			attrs[k] = map[string]any{}
		}
		attrs[k][a.Name] = a.Value
	}
	contracts := map[string][]string{}
	caps := map[string][]string{}
	for _, p := range req.Peps {
		for _, c := range p.Contract {
			contracts[p.Name] = append(contracts[p.Name], c.Name)
		}
		if p.Capabilities != nil {
			caps[p.Name] = append([]string{}, *p.Capabilities...)
		}
	}
	out := make([]any, 0, len(req.Requests))
	for _, r := range req.Requests {
		sub, _ := r["subject"].(map[string]any)
		st, _ := sub["type"].(string)
		sid, _ := sub["id"].(string)
		cx, _ := r["context"].(map[string]any)
		pep, _ := cx["pep_id"].(string)
		// the subject's attributes plus its device's posture, as the PDP reads them (the device ID
		// counts for C and S only inside the PEP's contract)
		in := map[string]any{}
		for k, v := range attrs[st+"/"+sid] {
			in[k] = v
		}
		props, _ := sub["properties"].(map[string]any)
		dev, _ := props["device_id"].(string)
		res0, _ := r["resource"].(map[string]any)
		rp, _ := res0["properties"].(map[string]any)
		if g, _ := rp["n2sf_grade"].(string); (g == "C" || g == "S") && !slices.Contains(contracts[pep], "subject.properties.device_id") {
			dev = ""
		}
		if st == "device" {
			dev = sid
		}
		if p, ok := attrs["device/"+dev][policy.AttrPosture]; ok && dev != "" {
			in[policy.AttrPosture] = p
		}
		ents := map[string]map[string]any{"subject": maps.Clone(attrs[st+"/"+sid])} // input.entity_attributes
		if ents["subject"] == nil {
			ents["subject"] = map[string]any{}
		}
		if dev != "" && attrs["device/"+dev] != nil {
			ents["device"] = attrs["device/"+dev]
		}
		res, err := b.Decide(ctx, policy.Input{Request: r, Attributes: in, Entities: ents, Contract: contracts[pep], Capabilities: caps[pep]})
		if err != nil {
			return err
		}
		out = append(out, res.Decision(newID(), req.Revision, ""))
	}
	return emit(stdout, map[string]any{"decisions": out})
}

func build(in []byte, stdout io.Writer, opt Options) error {
	var req struct {
		Revision string          `json:"revision"`
		Engine   string          `json:"engine"`
		Content  json.RawMessage `json:"content"`
		// Catalog is the tenant's attribute catalog (CatalogEntry.spec, or whole resources with
		// spec): the policies' required_context is checked against it before the bundle is signed.
		Catalog []json.RawMessage `json:"catalog"`
		// Unsigned: the caller signs the returned content itself (the management server through
		// ztop-crypto); signatures comes back empty.
		Unsigned bool `json:"unsigned"`
	}
	if err := json.Unmarshal(in, &req); err != nil {
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}
	if opt.Signer == nil && !req.Unsigned {
		return errors.New("no bundle signing key (ZTOP_BUNDLE_SIGNING_KEY)")
	}
	lo := policy.LoadOptions{StrictContext: true}
	if req.Catalog != nil {
		lo.Catalog = map[string]policy.CatalogEntry{}
		for i, raw := range req.Catalog {
			var e struct {
				Spec *policy.CatalogEntry `json:"spec"`
				policy.CatalogEntry
			}
			if err := json.Unmarshal(raw, &e); err != nil {
				return fmt.Errorf("%w: catalog[%d]: %w", ErrUsage, i, err)
			}
			if e.Spec != nil {
				e.CatalogEntry = *e.Spec
			}
			if e.Name == "" {
				return fmt.Errorf("%w: catalog[%d] has no name", ErrUsage, i)
			}
			lo.Catalog[e.Name] = e.CatalogEntry
		}
	}
	if _, err := policy.LoadWith(context.Background(), req.Revision, req.Content, lo); err != nil {
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}
	c, err := policy.Canonical(req.Content)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUsage, err)
	}
	sigs := []policy.Signature{}
	if !req.Unsigned {
		sig, err := opt.Signer.Sign([]byte(c))
		if err != nil {
			return err
		}
		sigs = append(sigs, sig)
	}
	var content policy.Content
	_ = json.Unmarshal(req.Content, &content)
	versions := map[string]int{}
	for name, p := range content.Policies {
		if p.Version != nil {
			versions[name] = *p.Version
		}
	}
	bundle := map[string]any{
		"revision": req.Revision, "engine": req.Engine, "digest": policy.Digest(c),
		"signatures": sigs, "created_at": opt.Now().UTC().Format(time.RFC3339),
		"source_versions": versions,
	}
	return emit(stdout, map[string]any{"bundle": bundle, "content": c})
}

func emit(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// newID returns a UUIDv7.
func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	ms := uint64(time.Now().UnixMilli())
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], ms)
	copy(b[:6], t[2:])
	b[6] = b[6]&0x0f | 0x70
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
