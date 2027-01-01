// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2027-01-01
// Purpose: Who may read /metrics: this server's own collector, never a request through an entry point.

package metrics

import (
	"net"
	"net/http"
	"strings"

	"github.com/k-ztop/platform/runtime/internal/problem"
)

// pepURN starts the URI SAN of a PEP certificate (mtls.PEPPrefix).
const pepURN = "urn:ztop:pep:"

// LocalOnly lets a request through only when this server's own collector sent it; everything else
// gets 403. /metrics shares its port with the component's API, so an entry point route that takes a
// prefix off (/pdp) reaches it: the component itself has to tell the two apart. All of these hold:
//
//   - the connection comes from loopback;
//   - it carries no forwarding header, which every entry point adds (the same test as the management
//     server's /actuator/prometheus, here for any such header, whatever it names);
//   - over TLS, the connection itself shows a verified component certificate (Prometheus has its
//     own), not a PEP's. Entry points connect without one, and a certificate they pass on in a
//     header does not count. Nothing a caller sends or leaves out changes this, so a proxy that
//     loses its forwarding headers does not open /metrics. noCert leaves this one out, for a TLS
//     listener without a client CA, where nobody can show a certificate.
func LocalOnly(next http.Handler, noCert bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !local(r, noCert) {
			problem.Write(w, r, http.StatusForbidden, "forbidden", "metrics are for the collector on this server only")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func local(r *http.Request, noCert bool) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return false
	}
	for h := range r.Header {
		if strings.HasPrefix(h, "X-Forwarded-") || h == "Forwarded" || h == "X-Real-Ip" || h == "Via" {
			return false
		}
	}
	if r.TLS == nil || noCert {
		return true
	}
	if len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	for _, u := range r.TLS.PeerCertificates[0].URIs {
		if strings.HasPrefix(u.String(), pepURN) {
			return false
		}
	}
	return true
}
