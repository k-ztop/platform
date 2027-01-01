// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Mutual TLS helpers for server and client between K-ZTOP components.

// Package mtls is the mutual TLS between K-ZTOP components (RT-27, KR-18 draft): servers that
// only K-ZTOP components may call (F2 PIP, F3 events, ztop-crypto) ask for a client certificate
// issued by the installer's CA, and components call them with their own certificate.
package mtls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/k-ztop/platform/runtime/internal/problem"
)

// PEPPrefix starts the URI SAN of a PEP certificate (F5 enrollment, KR-12).
const PEPPrefix = "urn:ztop:pep:"

// ServerTLS returns the server side: TLS 1.3 asking for a client certificate from caFile
// (VerifyClientCertIfGiven, so /healthz stays open for probes; Require enforces the rest).
func ServerTLS(caFile string) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS13}
	if caFile == "" {
		return c, nil
	}
	pool, err := pool(caFile)
	if err != nil {
		return nil, err
	}
	c.ClientCAs, c.ClientAuth = pool, tls.VerifyClientCertIfGiven
	return c, nil
}

// Policy says which requests need a verified client certificate.
type Policy struct {
	AllowPEP bool     // PEP certificates (urn:ztop:pep:) too, e.g. F3 for PEP Agent events
	Paths    []string // path prefixes that need a certificate; empty = every path but GET /healthz
	Except   []string // path prefixes inside Paths that check their callers themselves (PIP feeds)
	// CheckPEP, with AllowPEP, says whether a PEP certificate (direct or forwarded) is taken; its
	// error is told to the caller with 403. Component certificates are not asked. nil = every
	// certificate that verifies.
	CheckPEP func(r *http.Request, c *x509.Certificate) error
	// Forwarded takes a client certificate a trusted TLS-terminating proxy forwarded (Traefik
	// passTLSClientCert, IN-01) when the caller shows none of its own: trusted by the address of
	// the direct peer only, never by X-Forwarded-For; nil = direct mTLS only.
	Forwarded *Forwarded
}

type certKey struct{}

// ClientCert is the request's client certificate as Require took it (the direct TLS peer
// certificate or the one a trusted proxy forwarded), else the TLS peer certificate; nil when
// there is none.
func ClientCert(r *http.Request) *x509.Certificate {
	if c, ok := r.Context().Value(certKey{}).(*x509.Certificate); ok {
		return c
	}
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 { // the TLS layer verified it (ServerTLS)
		return r.TLS.PeerCertificates[0]
	}
	return nil
}

// Require answers 401 (RFC 9457) to a request without a verified client certificate and 403
// to a PEP certificate when the policy does not take one.
func Require(next http.Handler, p Policy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !p.protects(r) {
			next.ServeHTTP(w, r)
			return
		}
		var c *x509.Certificate
		switch {
		case r.TLS != nil && len(r.TLS.VerifiedChains) > 0:
			c = r.TLS.PeerCertificates[0]
		case p.Forwarded != nil && (r.TLS == nil || len(r.TLS.PeerCertificates) == 0):
			c = p.Forwarded.Cert(r) // nil for a header from an untrusted address or a certificate that does not verify
		}
		if c == nil {
			problem.Write(w, r, http.StatusUnauthorized, "unauthenticated", "client certificate required")
			return
		}
		if !p.AllowPEP && IsPEP(c) {
			problem.Write(w, r, http.StatusForbidden, "forbidden", "PEP certificates may not call this service")
			return
		}
		if p.CheckPEP != nil && IsPEP(c) {
			if err := p.CheckPEP(r, c); err != nil {
				problem.Write(w, r, http.StatusForbidden, "forbidden", err.Error())
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), certKey{}, c)))
	})
}

func (p Policy) protects(r *http.Request) bool {
	for _, pre := range p.Except {
		if strings.HasPrefix(r.URL.Path, pre) {
			return false
		}
	}
	if len(p.Paths) == 0 {
		return r.Method != http.MethodGet || r.URL.Path != "/healthz"
	}
	for _, pre := range p.Paths {
		if strings.HasPrefix(r.URL.Path, pre) {
			return true
		}
	}
	return false
}

// IsPEP reports a PEP certificate.
func IsPEP(c *x509.Certificate) bool {
	_, ok := PEPID(c)
	return ok
}

// PEPID is the PEP a certificate names (its first URI SAN urn:ztop:pep:<id>); false for a
// certificate that is not a PEP's.
func PEPID(c *x509.Certificate) (string, bool) {
	for _, u := range c.URIs {
		if id, ok := strings.CutPrefix(u.String(), PEPPrefix); ok {
			return id, true
		}
	}
	return "", false
}

// Client returns an HTTP client presenting certFile/keyFile and trusting caFile (empty: system
// roots). With no certificate it is a plain TLS client.
func Client(certFile, keyFile, caFile string, timeout time.Duration) (*http.Client, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS13}
	if certFile != "" {
		kp, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		c.Certificates = []tls.Certificate{kp}
	}
	if caFile != "" {
		p, err := pool(caFile)
		if err != nil {
			return nil, err
		}
		c.RootCAs = p
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = c
	return &http.Client{Timeout: timeout, Transport: tr}, nil
}

// DialVia returns a copy of hc that opens every connection to addr (host:port) while TLS
// server name and Host stay those of the request URL: a component on the server reaches the
// tenant host through the local reverse proxy (e.g. 127.0.0.1:443) when the tenant name does
// not resolve there. Empty addr returns hc.
func DialVia(hc *http.Client, addr string) *http.Client {
	if addr == "" {
		return hc
	}
	base, ok := hc.Transport.(*http.Transport)
	if !ok {
		base = http.DefaultTransport.(*http.Transport)
	}
	tr := base.Clone()
	d := &net.Dialer{Timeout: 10 * time.Second}
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return d.DialContext(ctx, network, addr)
	}
	c := *hc
	c.Transport = tr
	return &c
}

// Pool reads the PEM certificates of file into a pool (e.g. the roots of Forwarded).
func Pool(file string) (*x509.CertPool, error) { return pool(file) }

func pool(file string) (*x509.CertPool, error) {
	b, err := os.ReadFile(file) //nolint:gosec // operator's configuration
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, errors.New(file + " has no certificate")
	}
	return p, nil
}
