// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Pseudonymizes personal data in events with a keyed HMAC.

// Package masking pseudonymises personal data in events (RT-15, D80, basic design 5.5):
// hmac-sha256:<kid>:<base64url> with the tenant's masking subkey from ztop-crypto. The same
// value masks to the same string in every component (correlation), nobody without the key can
// reverse it; values with few possibilities can still be guessed by the key holder, so masked
// data is pseudonymised data, not anonymous data.
package masking

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Prefix starts every masked value.
const Prefix = "hmac-sha256:"

// Redacted replaces a personal value when no masking key is available: the event is kept,
// the value is not (no correlation, nothing to reverse).
const Redacted = "redacted"

// DefaultKeys are the property names whose string values are personal data wherever they appear
// in an event's data (KR-22, draft): OIDC standard claims, contact data, network addresses and
// the catalog attributes marked pii (data-model/catalog/attributes.yaml, e.g. hr.department).
// "name" and "address" are left out: events use them for resource names and network endpoints
// (change, sync); a tenant adds them when it needs to.
var DefaultKeys = []string{
	"email", "phone", "phone_number", "given_name", "family_name", "middle_name", "nickname",
	"display_name", "full_name", "preferred_username", "username", "birthdate",
	"ip", "ip_address", "client_ip", "source_ip", "remote_addr",
	"hr.department", "department",
}

// Key is a masking subkey.
type Key struct {
	Kid string
	Raw []byte
}

// Mask returns the masked form of v.
func (k Key) Mask(v string) string {
	m := hmac.New(sha256.New, k.Raw)
	m.Write([]byte(v))
	return Prefix + k.Kid + ":" + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Source gives the current masking key.
type Source interface {
	Key(ctx context.Context) (Key, error)
}

// Masker masks the configured property names in JSON documents.
type Masker struct {
	src  Source
	keys map[string]bool
	log  *slog.Logger
}

// New builds a masker; keys nil means DefaultKeys.
func New(src Source, keys []string, log *slog.Logger) *Masker {
	if keys == nil {
		keys = DefaultKeys
	}
	if log == nil {
		log = slog.Default()
	}
	m := &Masker{src: src, keys: map[string]bool{}, log: log}
	for _, k := range keys {
		m.keys[strings.ToLower(k)] = true
	}
	return m
}

// Value walks v and masks the string values (and string array items) of the personal keys,
// leaving values that are already masked. It reports whether anything changed.
func (m *Masker) Value(ctx context.Context, v any) bool {
	var key *Key
	var keyErr error
	loaded := false
	get := func() (*Key, error) {
		if !loaded {
			loaded = true
			if m.src != nil {
				k, err := m.src.Key(ctx)
				if err == nil {
					key = &k
				}
				keyErr = err
			} else {
				keyErr = errors.New("no masking key source")
			}
		}
		return key, keyErr
	}
	mask := func(s string) string {
		if strings.HasPrefix(s, Prefix) || s == Redacted || s == "" {
			return s
		}
		k, err := get()
		if err != nil {
			return Redacted
		}
		return k.Mask(s)
	}
	changed := false
	var walk func(any, bool) any
	walk = func(x any, personal bool) any {
		switch t := x.(type) {
		case map[string]any:
			for k, c := range t {
				t[k] = walk(c, m.keys[strings.ToLower(k)])
			}
		case []any:
			for i, c := range t {
				t[i] = walk(c, personal)
			}
		case string:
			if personal {
				if n := mask(t); n != t {
					changed = true
					return n
				}
			}
		}
		return x
	}
	walk(v, false)
	if keyErr != nil && changed {
		m.log.Warn("masking key unavailable: personal values redacted", "err", keyErr)
	}
	return changed
}

// Event masks the data of one CloudEvent (JSON) and returns the document to keep. Documents
// that are not JSON objects or have nothing to mask are returned as they are.
func (m *Masker) Event(ctx context.Context, doc []byte) []byte {
	if m == nil {
		return doc
	}
	var ev map[string]any
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	if dec.Decode(&ev) != nil {
		return doc
	}
	data, ok := ev["data"]
	if !ok || !m.Value(ctx, data) {
		return doc
	}
	out, err := json.Marshal(ev)
	if err != nil {
		return doc
	}
	return out
}

// CryptoSource reads the newest active masking key of the tenant from ztop-crypto and derives
// its subkey (POST /crypto/v1/keys/{kid}:derive), refreshing it every Refresh. On a failed
// refresh the previous key stays in use.
type CryptoSource struct {
	URL     string       // ztop-crypto base URL
	HTTP    *http.Client // with the component's client certificate
	Refresh time.Duration

	mu      sync.Mutex
	key     Key
	fetched time.Time
}

// Key implements Source.
func (c *CryptoSource) Key(ctx context.Context) (Key, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	refresh := c.Refresh
	if refresh == 0 {
		refresh = 10 * time.Minute
	}
	if c.key.Kid != "" && time.Since(c.fetched) < refresh {
		return c.key, nil
	}
	k, err := c.fetch(ctx)
	if err != nil {
		if c.key.Kid != "" {
			return c.key, nil
		}
		return Key{}, err
	}
	c.key, c.fetched = k, time.Now()
	return k, nil
}

func (c *CryptoSource) fetch(ctx context.Context) (Key, error) {
	var list struct {
		Keys []struct {
			Kid       string    `json:"kid"`
			Purpose   string    `json:"purpose"`
			Algorithm string    `json:"algorithm"`
			Status    string    `json:"status"`
			CreatedAt time.Time `json:"created_at"`
		} `json:"keys"`
	}
	if err := c.call(ctx, http.MethodGet, "/crypto/v1/keys", nil, &list); err != nil {
		return Key{}, err
	}
	kid := ""
	var newest time.Time
	for _, k := range list.Keys {
		if k.Purpose == "masking" && k.Status == "active" && k.Algorithm == "HS256" && !k.CreatedAt.Before(newest) {
			kid, newest = k.Kid, k.CreatedAt
		}
	}
	if kid == "" {
		return Key{}, errors.New("ztop-crypto has no active masking key")
	}
	var d struct {
		Kid string `json:"kid"`
		Key string `json:"key"`
	}
	if err := c.call(ctx, http.MethodPost, "/crypto/v1/keys/"+kid+":derive", map[string]any{"algorithm": "HS256"}, &d); err != nil {
		return Key{}, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(d.Key)
	if err != nil || len(raw) != 32 {
		return Key{}, errors.New("bad masking subkey")
	}
	return Key{Kid: d.Kid, Raw: raw}, nil
}

func (c *CryptoSource) call(ctx context.Context, method, path string, body, out any) error {
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	//nolint:gosec // the crypto URL is the operator's configuration
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.URL, "/")+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := c.HTTP.Do(req) //nolint:gosec // see above
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("ztop-crypto %s: status %d", path, res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out)
}
