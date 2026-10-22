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
)

// ForwardedHeader carries the client certificate a TLS-terminating proxy saw (Traefik
// passTLSClientCert with pem: true): the DER base64 as it is (Traefik 3.7), or URL-escaped PEM
// with or without the BEGIN/END lines; the first of a comma-separated list (IN-01, same as the management server's PepIdentity).
const ForwardedHeader = "X-Forwarded-Tls-Client-Cert"

// Forwarded reads the client certificate from ForwardedHeader, only for requests whose peer
// address is a trusted proxy, and only when it verifies against Roots (validity included).
// A direct mTLS certificate always wins. A certificate Revoked lists counts as none.
type Forwarded struct {
	Trusted []string // proxy IP addresses (e.g. 127.0.0.1) or networks (CIDR, the cluster's pod network)
	Roots   *x509.CertPool
	Revoked *Revoked // nil = no revocation list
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
	der, err := forwardedDER(first)
	if err != nil {
		return nil
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	if _, err := c.Verify(x509.VerifyOptions{Roots: f.Roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil
	}
	if f.Revoked.Has(c) {
		return nil
	}
	return c
}
