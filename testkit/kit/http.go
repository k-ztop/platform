// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: HTTP client helpers and response types for the testkit.

package kit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
)

// Resp is an HTTP response with its body read.
type Resp struct {
	Status int
	Header http.Header
	Body   []byte
	TLS    *tls.ConnectionState // nil over plain HTTP
}

// JSON decodes the body into v and fails the case when it is not JSON.
func (r *Resp) JSON(t *T, v any) {
	if err := json.Unmarshal(r.Body, v); err != nil {
		t.Fatalf("response is not JSON (%v): %s", err, clip(r.Body))
	}
}

// Map decodes the body as a JSON object.
func (r *Resp) Map(t *T) map[string]any {
	var m map[string]any
	r.JSON(t, &m)
	return m
}

// Req describes one request.
type Req struct {
	Method      string
	Path        string // path and query, appended to the target base URL
	Body        any    // []byte, string or a value encoded as JSON; nil = no body
	ContentType string // default application/json when Body is set
	Header      http.Header
	// PEP selects Env.PEPClients[PEP] when present.
	PEP string
	// Raw keeps 404/405/501 as normal responses. Without it they mean "endpoint not
	// implemented" and stop the case as NOTIMPL.
	Raw bool
}

// Do sends a request to a target. A target that does not answer stops the case as NOTIMPL.
func (t *T) Do(target string, r Req) *Resp {
	base := t.env.URL(target)
	if base == "" {
		t.Skipf("target %s is not configured", target)
	}
	return t.DoURL(base+r.Path, target, r)
}

// DoURL sends a request to an absolute URL; target selects the extra headers.
func (t *T) DoURL(url, target string, r Req) *Resp {
	var body io.Reader
	ct := r.ContentType
	switch b := r.Body.(type) {
	case nil:
	case []byte:
		body = bytes.NewReader(t.env.withPepID(target, b))
	case string:
		body = strings.NewReader(b)
	default:
		enc, err := json.Marshal(b)
		if err != nil {
			t.Fatalf("encode request: %v", err)
		}
		body = bytes.NewReader(t.env.withPepID(target, enc))
	}
	if body != nil && ct == "" {
		ct = "application/json"
	}
	method := r.Method
	if method == "" {
		method = http.MethodGet
		if body != nil {
			method = http.MethodPost
		}
	}
	req, err := http.NewRequestWithContext(context.Background(), method, url, body)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	for k, vs := range t.env.Headers[target] {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	for k, vs := range r.Header {
		req.Header[k] = vs
	}
	client := t.env.HTTP
	if c, ok := t.env.PEPClients[r.PEP]; ok && r.PEP != "" {
		client = c
	}
	res, err := client.Do(req)
	if err != nil {
		if unreachable(err) {
			t.NotImplf("%s %s: target does not answer (%v)", method, url, err)
		}
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	out := &Resp{Status: res.StatusCode, Header: res.Header, Body: b, TLS: res.TLS}
	if !r.Raw && (res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusMethodNotAllowed ||
		res.StatusCode == http.StatusNotImplemented) {
		t.NotImplf("%s %s: %d (endpoint not implemented)", method, r.Path, res.StatusCode)
	}
	return out
}

// Post sends JSON to a target path.
func (t *T) Post(target, path string, body any, hdr ...string) *Resp {
	return t.Do(target, Req{Method: http.MethodPost, Path: path, Body: body, Header: headers(hdr)})
}

// Get reads a target path.
func (t *T) Get(target, path string, hdr ...string) *Resp {
	return t.Do(target, Req{Method: http.MethodGet, Path: path, Header: headers(hdr)})
}

// headers turns "Name", "value" pairs into a header.
func headers(kv []string) http.Header {
	if len(kv) == 0 {
		return nil
	}
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Set(kv[i], kv[i+1])
	}
	return h
}

// NewRequestID returns a fresh X-Request-ID value.
func NewRequestID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "tk-" + hex.EncodeToString(b[:])
}

func unreachable(err error) bool {
	var op *net.OpError
	return errors.Is(err, syscall.ECONNREFUSED) || errors.As(err, &op) && op.Op == "dial"
}

func clip(b []byte) string {
	if len(b) > 300 {
		return string(b[:300]) + "…"
	}
	return string(b)
}

// ExpectStatus fails the case when the status differs.
func (t *T) ExpectStatus(r *Resp, want int) {
	if r.Status != want {
		t.Fatalf("status %d, want %d: %s", r.Status, want, clip(r.Body))
	}
}

// ExpectProblem checks an RFC 9457 error: status, content type, type URL with the code.
func (t *T) ExpectProblem(r *Resp, status int, code string) {
	t.ExpectStatus(r, status)
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Errorf("content type %q, want application/problem+json", ct)
	}
	t.ValidateJSON("api/common/schemas/problem.v1.schema.json", r.Body)
	var p struct {
		Type   string `json:"type"`
		Status int    `json:"status"`
	}
	if json.Unmarshal(r.Body, &p) != nil {
		t.Fatalf("problem body is not JSON: %s", clip(r.Body))
	}
	if code != "" && !strings.HasSuffix(p.Type, "/problems/"+code+".md") {
		t.Errorf("problem type %q, want …/problems/%s.md", p.Type, code)
	}
	if p.Status != status {
		t.Errorf("problem status %d, want %d", p.Status, status)
	}
}

// DefaultPEP is the PEP ID the cases use for the main client (fixtures.TrustedPEP).
const DefaultPEP = "pep-testkit"

// withPepID puts the certificate's PEP ID in place of DefaultPEP in a PDP request body (live
// runs, Env.PepID set). JSON from encoding/json has no spaces, so the plain replacement is exact.
func (e *Env) withPepID(target string, b []byte) []byte {
	if e.PepID == "" || target != TargetPDP {
		return b
	}
	return bytes.ReplaceAll(b, []byte(`"pep_id":"`+DefaultPEP+`"`), []byte(`"pep_id":"`+e.PepID+`"`))
}
