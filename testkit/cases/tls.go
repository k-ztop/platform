// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-30
// Purpose: Conformance case for the TLS key exchange of each HTTPS target (ML-KEM hybrid).

package cases

import (
	"crypto/tls"
	"strings"

	"github.com/k-ztop/platform/testkit/kit"
)

// NF-SEC-01, T-SEC-01: a TLS 1.3 connection takes the ML-KEM hybrid key exchange
// X25519MLKEM768 when the client offers it (the Go client offers it first). The entry
// point (Traefik) and the internal mTLS services both leave the group list at Go's
// default, which puts the hybrid first; the cryptoProfile fips keeps it (Go FIPS mode
// drops classic X25519 only). The case looks at every configured target over HTTPS
// (target "tls" has no URL of its own) and skips when there is none.
func tlsCases() []kit.Case {
	return []kit.Case{
		{ID: "T-TLS-01", Title: "HTTPS 대상마다 TLS 1.3 키 교환이 X25519MLKEM768 하이브리드", Target: kit.TargetTLS,
			Refs: []string{"NF-SEC-01", "T-SEC-01", "#74"}, Run: func(t *kit.T) {
				seen := 0
				for _, tg := range kit.TargetOrder {
					if !strings.HasPrefix(t.Env().URL(tg), "https://") {
						continue
					}
					seen++
					r := t.Do(tg, kit.Req{Path: "/", Raw: true})
					if !t.Check(r.TLS != nil, "%s: no TLS connection state", tg) {
						continue
					}
					t.Check(r.TLS.Version == tls.VersionTLS13, "%s: TLS version %s, want TLS 1.3", tg, tls.VersionName(r.TLS.Version))
					t.Check(r.TLS.CurveID == tls.X25519MLKEM768, "%s: key exchange %s, want X25519MLKEM768", tg, r.TLS.CurveID)
				}
				if seen == 0 {
					t.Skipf("no target over HTTPS")
				}
			}},
	}
}
