// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: HTTP handlers of the fake platform: PEP Agent windows and PIP intake endpoints.

package fake

import (
	"bufio"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
)

// Bulk limits (DS-9 I3).
const (
	BulkMaxBytes = 10 << 20
	BulkMaxLines = 10000
)

// Handler serves the PEP Agent windows and the PIP intake on one address.
func (p *Platform) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /access/v1/evaluation", p.evaluation)
	mux.HandleFunc("POST /tenants/{tenant}/access/v1/evaluation", p.evaluation)
	mux.HandleFunc("POST /v1/data/{path...}", p.opaData)
	mux.HandleFunc("GET /auth_request", p.authRequest)
	mux.HandleFunc("POST /pip/v1/ingest", p.ingest)
	mux.HandleFunc("POST /pip/v1/sources/{source}/events", p.sourceEvents)
	mux.HandleFunc("POST /pip/v1/sources/{source}/bulk", p.bulk)
	mux.HandleFunc("POST /context/v1/sources/{source}/records", p.sourceEvents) // the same feeds in the new contract
	mux.HandleFunc("POST /context/v1/sources/{source}/records:bulk", p.bulk)
	mux.HandleFunc("GET /fake/token", func(w http.ResponseWriter, r *http.Request) {
		acr := r.URL.Query().Get("acr")
		if acr == "" {
			acr = "loa2"
		}
		writeJSON(w, 200, map[string]any{"id_token": Token(r.URL.Query().Get("sub"), acr)})
	})
	mux.HandleFunc("POST /fake/reset", func(w http.ResponseWriter, _ *http.Request) { p.Reset(); w.WriteHeader(204) })
	mux.HandleFunc("GET /fake/events", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, p.Events()) })
	p.F5.routes(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "status": status, "code": code, "detail": detail})
}

// P1: AuthZEN REST.
func (p *Platform) evaluation(w http.ResponseWriter, r *http.Request) {
	var req Request
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || req.Resource.ID == "" {
		problem(w, 400, "invalid_request", "AuthZEN request with subject, resource and action")
		return
	}
	writeJSON(w, 200, p.Decide(req))
}

// identity from the gateway headers: x-jwt-payload (verified claims) or Authorization: Bearer <ID token>.
func headerSubject(h func(string) string) Entity {
	s := Entity{Type: "user", Properties: map[string]any{}}
	if c := h("x-jwt-payload"); c != "" {
		if b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(c, "=")); err == nil {
			var m map[string]any
			if json.Unmarshal(b, &m) == nil {
				s.ID, _ = m["sub"].(string)
				s.Properties["acr"], _ = m["acr"].(string)
			}
		}
		return s
	}
	if a := h("authorization"); strings.HasPrefix(strings.ToLower(a), "bearer ") {
		s.Properties["id_token"] = strings.TrimSpace(a[7:])
	}
	return s
}

func httpRequest(method, path string, subject Entity) Request {
	act := "read"
	switch strings.ToUpper(method) {
	case "POST", "PUT", "PATCH":
		act = "write"
	case "DELETE":
		act = "delete"
	}
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	return Request{Subject: subject, Resource: Entity{Type: "web_page", ID: path}, Action: Action{Name: act}}
}

// P3: OPA Data API compatible. Input is AuthZEN or an HTTP request (Envoy OPA plugin, request.http, flat).
func (p *Platform) opaData(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Input map[string]any `json:"input"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || body.Input == nil {
		writeJSON(w, 400, map[string]any{"code": "invalid_parameter", "message": "body must be {\"input\": …}"})
		return
	}
	req, isHTTP, err := opaInput(body.Input)
	if err != nil {
		writeJSON(w, 400, map[string]any{"code": "invalid_parameter", "message": err.Error()})
		return
	}
	d := p.Decide(req)
	path := r.PathValue("path")
	if strings.HasSuffix(path, "/allow") || strings.HasSuffix(path, "/allowed") || path == "allow" || path == "allowed" {
		writeJSON(w, 200, map[string]any{"result": d.Decision, "decision_id": d.Context.DecisionID})
		return
	}
	res := map[string]any{"allow": d.Decision, "allowed": d.Decision, "result": d.Context.Result, "reason_codes": d.Context.ReasonCodes,
		"obligations": d.Context.Obligations, "decision_id": d.Context.DecisionID, "ttl": d.Context.TTL}
	if isHTTP {
		h, status := gatewayHeaders(d)
		res["http_status"], res["headers"] = status, h
	}
	writeJSON(w, 200, map[string]any{"result": res, "decision_id": d.Context.DecisionID})
}

func opaInput(in map[string]any) (Request, bool, error) {
	if _, ok := in["subject"]; ok {
		b, _ := json.Marshal(in)
		var req Request
		if err := json.Unmarshal(b, &req); err != nil || req.Resource.ID == "" {
			return req, false, fmt.Errorf("AuthZEN input needs subject, resource and action")
		}
		return req, false, nil
	}
	h := pick(in, "attributes", "request", "http")
	if h == nil {
		h = pick(in, "request", "http")
	}
	if h == nil {
		h = in
	}
	method, _ := h["method"].(string)
	path, _ := h["path"].(string)
	if path == "" {
		return Request{}, false, fmt.Errorf("input needs subject/resource/action or an HTTP request with path")
	}
	hdr, _ := h["headers"].(map[string]any)
	get := func(k string) string {
		for name, v := range hdr {
			if strings.EqualFold(name, k) {
				s, _ := v.(string)
				return s
			}
		}
		return ""
	}
	return httpRequest(method, path, headerSubject(get)), true, nil
}

func pick(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		n, _ := m[k].(map[string]any)
		if n == nil {
			return nil
		}
		m = n
	}
	return m
}

// gatewayHeaders are the KR-24 headers a gateway passes on: allow → upstream, deny/step-up → client.
func gatewayHeaders(d Decision) (map[string]string, int) {
	h := map[string]string{"x-ztop-decision-id": d.Context.DecisionID}
	if d.Decision {
		var types []string
		for _, o := range d.Context.Obligations {
			types = append(types, o.Type)
		}
		if len(types) > 0 {
			h["x-ztop-obligations"] = strings.Join(types, ",")
		}
		return h, 200
	}
	if acr, maxAge, ok := d.StepUp(); ok {
		h["x-ztop-step-up"] = fmt.Sprintf("acr_values=%s; max_age=%d", acr, maxAge)
		h["www-authenticate"] = fmt.Sprintf(`Bearer error="insufficient_user_authentication", acr_values="%s", max_age=%d`, acr, maxAge)
		return h, 401
	}
	h["x-ztop-reason"] = strings.Join(d.Context.ReasonCodes, ",")
	return h, 403
}

// P6: NGINX auth_request. 2xx pass, 401 step-up (RFC 9470), 403 deny.
func (p *Platform) authRequest(w http.ResponseWriter, r *http.Request) {
	uri := r.Header.Get("X-Original-URI")
	if uri == "" {
		problem(w, 400, "invalid_request", "X-Original-URI missing")
		return
	}
	d := p.Decide(httpRequest(r.Header.Get("X-Original-Method"), uri, headerSubject(r.Header.Get)))
	h, status := gatewayHeaders(d)
	for k, v := range h {
		w.Header().Set(k, v)
	}
	if status == 200 {
		status = 204
	}
	w.WriteHeader(status)
}

// Internal ingest: JSON array of CloudEvents.
func (p *Platform) ingest(w http.ResponseWriter, r *http.Request) {
	var evs []Event
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&evs); err != nil {
		problem(w, 400, "invalid_request", "JSON array of CloudEvents")
		return
	}
	n := 0
	for _, e := range evs {
		if p.Accept(e) == nil {
			n++
		}
	}
	writeJSON(w, 202, map[string]any{"accepted": n, "dropped": len(evs) - n})
}

// I2: REST events - JSON array of SIEM records or CloudEvents, or one object.
func (p *Platform) sourceEvents(w http.ResponseWriter, r *http.Request) {
	src := "sources/" + r.PathValue("source")
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		problem(w, 400, "invalid_request", "body")
		return
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		items = []json.RawMessage{raw}
	}
	stored, dup := 0, 0
	for _, it := range items {
		e, err := ParseBody(src, it)
		if err == nil {
			err = p.Accept(e)
		}
		switch {
		case err == nil:
			stored++
		case Reason(err) == "duplicate":
			dup++
		}
	}
	// same answer shape as the PIP (I2): accepted = taken in, stored = changed attributes
	writeJSON(w, 202, map[string]any{"accepted": len(items), "stored": stored, "duplicate": dup, "dropped": len(items) - stored - dup})
}

var (
	batchesMu sync.Mutex
	batches   = map[string]map[string]any{}
)

// I3: bulk NDJSON (gzip allowed), per-line results, batch id makes a resend idempotent.
func (p *Platform) bulk(w http.ResponseWriter, r *http.Request) {
	src := "sources/" + r.PathValue("source")
	id := r.Header.Get("Idempotency-Key")
	if id != "" {
		batchesMu.Lock()
		prev := batches[src+"|"+id]
		batchesMu.Unlock()
		if prev != nil {
			w.Header().Set("Idempotent-Replayed", "true")
			writeJSON(w, 200, prev)
			return
		}
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, BulkMaxBytes)
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		zr, err := gzip.NewReader(body)
		if err != nil {
			problem(w, 400, "invalid_request", "gzip")
			return
		}
		body = io.LimitReader(zr, BulkMaxBytes)
	}
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var results []map[string]any
	counts := map[string]int{"stored": 0, "dropped": 0, "duplicate": 0, "invalid": 0}
	n := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		n++
		if n > BulkMaxLines {
			problem(w, 413, "too_many_lines", fmt.Sprintf("at most %d lines", BulkMaxLines))
			return
		}
		e, err := ParseBody(src, json.RawMessage(line))
		if err == nil {
			e.ID = fmt.Sprintf("%s:%d", firstNonEmpty(id, e.ID), n) // batch id + line number dedupes resends
			err = p.Accept(e)
		}
		status := "stored"
		switch r := Reason(err); {
		case err == nil:
		case r == "duplicate":
			status = "duplicate"
		case strings.HasPrefix(r, "bad_"):
			status = "invalid"
		default:
			status = "dropped"
		}
		counts[status]++
		lr := map[string]any{"line": n, "status": status}
		if err != nil {
			lr["reason"] = Reason(err)
		}
		results = append(results, lr)
	}
	if err := sc.Err(); err != nil {
		problem(w, 413, "too_large", err.Error())
		return
	}
	// same answer shape as the PIP (I3)
	res := map[string]any{"batch_id": id, "lines": n, "counts": counts, "results": results}
	if id != "" {
		batchesMu.Lock()
		batches[src+"|"+id] = res
		batchesMu.Unlock()
	}
	writeJSON(w, 200, res)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
