// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Client that reads and watches tenant resources from the management API for runtime components.

// Package mgmt reads the tenant's declarative resources from the management API for runtime
// components (M2 GET /mgmt/v1/{kind}, runtime role, KR-4): RADIUS clients, token issuers,
// SIEM and provisioning targets, information sources, response rules. A Watch rereads the
// kinds every interval and hands the whole set to the component when it changed; a failed read
// keeps the last set (the component goes on with what it had, B8). Files stay for development.
package mgmt

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Resource is one envelope (apiVersion kr.ztop/v1, D33); spec is left to the component.
type Resource struct {
	Kind     string          `json:"kind"`
	Metadata Meta            `json:"metadata"`
	Spec     json.RawMessage `json:"spec"`
}

// Meta is the part of metadata the runtime uses.
type Meta struct {
	Name    string            `json:"name"`
	UID     string            `json:"uid,omitempty"`
	Version int64             `json:"version,omitempty"`
	Labels  map[string]string `json:"labels,omitempty"`
}

// Client lists resources.
type Client struct {
	Base  string // management server base URL (tenant admin host)
	HTTP  *http.Client
	Token func(ctx context.Context) (string, error) // runtime role token; nil = mTLS only
	// Forget drops a cached token after a 401 or 403 (nil = none)
	Forget func()
}

// Plural is the path name of a kind (kebab-case plural, SP-16).
func Plural(kind string) string {
	var b strings.Builder
	for i, r := range kind {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				b.WriteByte('-')
			}
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	s := b.String()
	switch {
	case strings.HasSuffix(s, "y") && !strings.HasSuffix(s, "ay") && !strings.HasSuffix(s, "ey"):
		return s[:len(s)-1] + "ies"
	case strings.HasSuffix(s, "s"), strings.HasSuffix(s, "x"), strings.HasSuffix(s, "ch"):
		return s + "es"
	}
	return s + "s"
}

// List reads every page of one kind (sorted by name).
func (c *Client) List(ctx context.Context, kind string) ([]Resource, error) {
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	var out []Resource
	token := ""
	for page := 0; ; page++ {
		if page == 100 {
			return nil, fmt.Errorf("%s: more than 100 pages", kind)
		}
		u := strings.TrimRight(c.Base, "/") + "/mgmt/v1/" + Plural(kind) + "?page_size=200"
		if token != "" {
			u += "&page_token=" + url.QueryEscape(token)
		}
		var list struct {
			Items []Resource `json:"items"`
			Next  string     `json:"next_page_token"`
		}
		if err := c.get(ctx, hc, u, &list); err != nil {
			return nil, fmt.Errorf("%s: %w", kind, err)
		}
		out = append(out, list.Items...)
		if token = list.Next; token == "" {
			break
		}
	}
	slices.SortFunc(out, func(a, b Resource) int { return strings.Compare(a.Metadata.Name, b.Metadata.Name) })
	return out, nil
}

func (c *Client) get(ctx context.Context, hc *http.Client, u string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	if c.Token != nil {
		t, err := c.Token(ctx)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+t)
	}
	res, err := hc.Do(req) //nolint:gosec // the management URL is the operator's configuration
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if (res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden) && c.Forget != nil {
		c.Forget() // a fresh token on the next round
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("management server answered %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 32<<20)).Decode(out)
}

// Set is the resources of the watched kinds, by kind.
type Set map[string][]Resource

// Watch rereads kinds every Interval and calls Apply when the set changed.
type Watch struct {
	Client   *Client
	Kinds    []string
	Interval time.Duration // default 30 s
	Log      *slog.Logger
	// Apply installs a new set; an error keeps the previous one (and is retried next read).
	Apply func(Set) error

	digest  [32]byte
	failing bool
}

// Run reads until ctx ends.
func (w *Watch) Run(ctx context.Context) {
	if w.Interval == 0 {
		w.Interval = 30 * time.Second
	}
	if w.Log == nil {
		w.Log = slog.Default()
	}
	for {
		_, err := w.Once(ctx)
		switch {
		case err != nil && !w.failing:
			w.Log.Warn("management resources not read, keeping the last set", "kinds", w.Kinds, "err", err)
			w.failing = true
		case err == nil && w.failing:
			w.Log.Info("management resources read again", "kinds", w.Kinds)
			w.failing = false
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(w.Interval):
		}
	}
}

// Once reads every kind and applies the set if it changed; it reports whether it applied.
func (w *Watch) Once(ctx context.Context) (bool, error) {
	set := Set{}
	for _, k := range w.Kinds {
		l, err := w.Client.List(ctx, k)
		if err != nil {
			return false, err
		}
		set[k] = l
	}
	b, _ := json.Marshal(set)
	d := sha256.Sum256(b)
	if d == w.digest {
		return false, nil
	}
	if err := w.Apply(set); err != nil {
		return false, err
	}
	w.digest = d
	return true, nil
}

// Specs decodes the specs of one kind into T, with the resource name in Name; a resource
// whose spec does not decode is skipped and reported.
func Specs[T any](rs []Resource, name func(*T, string)) ([]T, []error) {
	var out []T
	var errs []error
	for _, r := range rs {
		var v T
		if err := json.Unmarshal(r.Spec, &v); err != nil {
			errs = append(errs, fmt.Errorf("%s %s: %w", r.Kind, r.Metadata.Name, err))
			continue
		}
		name(&v, r.Metadata.Name)
		out = append(out, v)
	}
	return out, errs
}

var refName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

// SecretFile finds the local file of a Secret reference (KR-33 (안)): Secret values are
// write-only in the management API, so a component reads <dir>/<ref>, placed by the operator
// (ztopctl) or the installer. It fails when the name is not a plain file name or the file is
// missing.
func SecretFile(dir, ref string) (string, error) {
	if !refName.MatchString(ref) {
		return "", fmt.Errorf("secret_ref %q is not a plain name", ref)
	}
	if dir == "" {
		return "", errors.New("no secrets directory for secret_ref " + ref)
	}
	p := filepath.Join(dir, ref)
	if _, err := os.Stat(p); err != nil {
		return "", fmt.Errorf("secret_ref %s: %w", ref, err)
	}
	return p, nil
}
