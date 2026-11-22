// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Writes RFC 9457 Problem Details responses for K-ZTOP REST APIs.

// Package problem writes RFC 9457 Problem Details for the K-ZTOP-defined REST APIs (D35).
// type = https://github.com/k-ztop/spec/blob/main/problems/<code>.md (D113).
package problem

import (
	"encoding/json"
	"net/http"
)

// TypeBase is the prefix of problem type URLs.
const TypeBase = "https://github.com/k-ztop/spec/blob/main/problems/"

// FieldError is one errors[] entry.
type FieldError struct {
	Path    string `json:"path"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message"`
}

var titles = map[string]string{
	"invalid_request": "Bad Request", "validation_failed": "Validation Failed", "unauthenticated": "Unauthenticated",
	"forbidden": "Forbidden", "tenant_mismatch": "Tenant Mismatch", "not_found": "Not Found",
	"version_conflict": "Version Conflict", "rate_limited": "Too Many Requests",
	"unsupported_function": "Unsupported Function", "unavailable": "Service Unavailable", "internal_error": "Internal Error",
}

// Doc builds a problem document.
func Doc(status int, code, detail, instance, requestID string, errs ...FieldError) map[string]any {
	t := titles[code]
	if t == "" {
		t = http.StatusText(status)
	}
	p := map[string]any{"type": TypeBase + code + ".md", "title": t, "status": status}
	if detail != "" {
		p["detail"] = detail
	}
	if instance != "" {
		p["instance"] = instance
	}
	if requestID != "" {
		p["request_id"] = requestID
	}
	if len(errs) > 0 {
		p["errors"] = errs
	}
	return p
}

// Write sends a problem response for request r.
func Write(w http.ResponseWriter, r *http.Request, status int, code, detail string, errs ...FieldError) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Doc(status, code, detail, r.URL.Path, r.Header.Get("X-Request-ID"), errs...))
}
