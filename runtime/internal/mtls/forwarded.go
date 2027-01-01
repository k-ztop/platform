// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Reads a client certificate forwarded by a trusted TLS-terminating proxy.

package mtls

import (
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// ForwardedHeader carries the client certificate a TLS-terminating proxy saw (Traefik
// passTLSClientCert with pem: true): the DER base64 as it is (Traefik 3.7), or URL-escaped PEM
// with or without the BEGIN/END lines; the first of a comma-separated list (IN-01, same as the management server's PepIdentity).
const ForwardedHeader = "X-Forwarded-Tls-Client-Cert"

// Forwarded reads the client certificate from ForwardedHeader, only for requests whose peer
// address is a trusted proxy, and only when it verifies against Roots (validity included).
// A direct mTLS certificate always wins. A certificate Revoked lists counts as none.
//
// A certificate that verified is remembered by its header value for Remember (PF-3: parsing and
// verifying it on every request was about 7% of the PDP's CPU), never past the end of validity
// of any certificate in its chain. Revoked is asked on every request, remembered or not.
type Forwarded struct {
	Trusted []string // proxy IP addresses (e.g. 127.0.0.1) or networks (CIDR, the cluster's pod network)
	Roots   *x509.CertPool
	Revoked *Revoked // nil = no revocation list
	// Remember is how long a verified certificate is remembered; 0 = DefaultRemember, < 0 = not.
	Remember time.Duration

	mu   sync.Mutex
	seen map[string]verified
}

// DefaultRemember is Forwarded.Remember when it is 0.
const DefaultRemember = 5 * time.Minute

// rememberMax bounds the remembered certificates (PEPs of one tenant); a full set starts again.
const rememberMax = 4096

type verified struct {
	c     *x509.Certificate
	until time.Time
}

// pemLines matches the BEGIN/END lines, also with the space escaped as '+' (form encoding).
var pemLines = regexp.MustCompile(`-----(BEGIN|END)[ +]CERTIFICATE-----`)

// forwardedDER decodes one header value. Traefik sends the DER base64 as it is ('+' and '/'
// not escaped), so the value is percent-decoded only when it has '%', and never as a form
// ('+' stays '+'); BEGIN/END lines and whitespace are dropped before the base64 decoding.
func forwardedDER(v string) ([]byte, error) {
	if strings.Contains(v, "%") {
		dec, err := url.PathUnescape(v)
		if err != nil {
			return nil, err
		}
		v = dec
	}
	return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(pemLines.ReplaceAllString(v, "")), ""))
}

// Cert returns the caller's verified client certificate: the TLS peer certificate, else a
// trusted proxy's forwarded one; nil when there is none.
func (f *Forwarded) Cert(r *http.Request) *x509.Certificate {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		if f != nil && f.Revoked.Has(r.TLS.PeerCertificates[0]) {
			return nil
		}
		return r.TLS.PeerCertificates[0]
	}
	if f == nil || f.Roots == nil || len(f.Trusted) == 0 {
		return nil
	}
	h := r.Header.Get(ForwardedHeader)
	if h == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip == nil || !slices.ContainsFunc(f.Trusted, func(t string) bool {
		t = strings.TrimSpace(t)
		if _, n, err := net.ParseCIDR(t); err == nil {
			return n.Contains(ip)
		}
		tip := net.ParseIP(t)
		return tip != nil && tip.Equal(ip)
	}) {
		return nil // the header of an untrusted address is ignored
	}
	first, _, _ := strings.Cut(h, ",")
	now := time.Now()
	c := f.remembered(first, now)
	if c == nil {
		if c = f.verify(first, now); c == nil {
			return nil
		}
	}
	if f.Revoked.Has(c) {
		return nil
	}
	return c
}

// Relayed verifies a certificate that a trusted platform component relays for its caller (a
// gateway relaying the PEP it authenticated): the same checks as a forwarded certificate
// (Roots, client authentication, validity now, revocation). Who may relay is the caller's rule,
// not this method's. nil = not valid, or no Roots configured.
func (f *Forwarded) Relayed(v string) *x509.Certificate {
	if f == nil || f.Roots == nil || v == "" {
		return nil
	}
	first, _, _ := strings.Cut(v, ",")
	now := time.Now()
	c := f.remembered(first, now)
	if c == nil {
		if c = f.verify(first, now); c == nil {
			return nil
		}
	}
	if f.Revoked.Has(c) {
		return nil
	}
	return c
}

func (f *Forwarded) remembered(v string, now time.Time) *x509.Certificate {
	if f.Remember < 0 {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.seen[v]
	if !ok {
		return nil
	}
	if !now.Before(e.until) {
		delete(f.seen, v)
		return nil
	}
	return e.c
}

// verify decodes, parses and verifies one header value and remembers the certificate.
func (f *Forwarded) verify(v string, now time.Time) *x509.Certificate {
	der, err := forwardedDER(v)
	if err != nil {
		return nil
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	chains, err := c.Verify(x509.VerifyOptions{Roots: f.Roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return nil
	}
	if f.Remember < 0 {
		return c
	}
	keep := f.Remember
	if keep == 0 {
		keep = DefaultRemember
	}
	until := now.Add(keep)
	for _, chain := range chains {
		for _, cc := range chain {
			if cc.NotAfter.Before(until) {
				until = cc.NotAfter
			}
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seen == nil || len(f.seen) >= rememberMax {
		f.seen = map[string]verified{}
	}
	f.seen[v] = verified{c: c, until: until}
	return c
}
