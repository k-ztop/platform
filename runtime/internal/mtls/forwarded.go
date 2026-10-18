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
// passTLSClientCert with pem: true): URL-escaped PEM, possibly without the BEGIN/END lines,
// the first of a comma-separated list (IN-01, same as the management server's PepIdentity).
const ForwardedHeader = "X-Forwarded-Tls-Client-Cert"

// Forwarded reads the client certificate from ForwardedHeader, only for requests whose peer
// address is a trusted proxy, and only when it verifies against Roots (validity included).
// A direct mTLS certificate always wins.
type Forwarded struct {
	Trusted []string // proxy IP addresses (e.g. 127.0.0.1)
	Roots   *x509.CertPool
}

var pemLines = regexp.MustCompile(`-----(BEGIN|END) CERTIFICATE-----`)

// Cert returns the caller's verified client certificate: the TLS peer certificate, else a
// trusted proxy's forwarded one; nil when there is none.
func (f *Forwarded) Cert(r *http.Request) *x509.Certificate {
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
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
		tip := net.ParseIP(strings.TrimSpace(t))
		return tip != nil && tip.Equal(ip)
	}) {
		return nil // the header of an untrusted address is ignored
	}
	first, _, _ := strings.Cut(h, ",")
	dec, err := url.QueryUnescape(first)
	if err != nil {
		return nil
	}
	b64 := strings.Join(strings.Fields(pemLines.ReplaceAllString(dec, "")), "")
	der, err := base64.StdEncoding.DecodeString(b64)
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
	return c
}
