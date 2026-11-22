// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Tests for the provider framework using a throwaway CA and mTLS gRPC connections.

package providerkit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	spiv1 "github.com/k-ztop/spec/gen/go/ztop/spi/v1"
)

type ca struct {
	dir  string
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	n    int64
}

func newCA(t *testing.T, dir string) *ca {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	c, _ := x509.ParseCertificate(der)
	_ = os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	return &ca{dir: dir, cert: c, key: k, n: 1}
}

func (c *ca) issue(t *testing.T, name string) TLS {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c.n++
	tpl := &x509.Certificate{SerialNumber: big.NewInt(c.n), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, &k.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	cf, kf := filepath.Join(c.dir, name+".pem"), filepath.Join(c.dir, name+".key")
	_ = os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600)
	return TLS{CertFile: cf, KeyFile: kf, CAFile: filepath.Join(c.dir, "ca.pem")}
}

func freePort(t *testing.T) string {
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return "127.0.0.1:" + strconv.Itoa(p)
}

// waitListen waits until the provider started in a goroutine accepts connections: a gRPC
// dial before that backs off for a second and the checks below ran out (flaky under -race).
func waitListen(t *testing.T, addr string) {
	d := net.Dialer{Timeout: time.Second}
	for i := 0; ; i++ {
		c, err := d.DialContext(t.Context(), "tcp", addr)
		if err == nil {
			_ = c.Close()
			return
		}
		if i >= 250 {
			t.Fatalf("provider not listening on %s: %v", addr, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// RT-20: a provider serves Describe/Configure/Health over mTLS; Configure checks the config
// schema of the manifest first; a caller without a certificate of the CA cannot talk to it.
func TestProvider(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "provider.yaml"), []byte(`apiVersion: kr.ztop/provider/v1
kind: Provider
metadata: {name: test-source, version: 0.1.0, vendor: K-ZTOP}
spec:
  slot: source.generic
  compat: ">=0.9 <2.0"
  capabilities: [collect, health]
  configSchema: ./config.schema.json
  image: localhost/k-ztop/test-source:dev
`), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "config.schema.json"), []byte(`{"type":"object","required":["url"],
	  "properties":{"url":{"type":"string","pattern":"^https://"},"interval":{"type":"integer","minimum":10}},"additionalProperties":false}`), 0o600)
	m, err := LoadManifest(filepath.Join(dir, "provider.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	c := newCA(t, dir)
	server, core := c.issue(t, "provider.test"), c.issue(t, "core")
	addr := freePort(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var got map[string]any
	go func() {
		_ = Serve(ctx, addr, server, m, Hooks{
			Configure: func(_ context.Context, tenant string, cfg map[string]any) []string {
				got = cfg
				if tenant != "default" {
					return []string{"unknown tenant"}
				}
				return nil
			},
			Health: func(context.Context) (spiv1.HealthState, string) {
				return spiv1.HealthState_HEALTH_STATE_DEGRADED, "source slow"
			},
		})
	}()
	core.ServerName = "provider.test"
	waitListen(t, addr)
	conn, err := Dial(addr, core)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var d *spiv1.DescribeResponse
	var h *spiv1.HealthResponse
	for i := 0; i < 50; i++ {
		if d, h, err = Check(context.Background(), conn); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if d.GetName() != "test-source" || d.GetSlot() != "source.generic" || d.GetConfigSchema() == "" ||
		h.GetState() != spiv1.HealthState_HEALTH_STATE_DEGRADED {
		t.Errorf("describe %v health %v", d, h)
	}
	pc := spiv1.NewProviderServiceClient(conn)
	good, _ := Config(map[string]any{"url": "https://src.example.test", "interval": 30})
	if r, err := pc.Configure(context.Background(), &spiv1.ConfigureRequest{Config: good, TenantId: "default"}); err != nil || !r.GetAccepted() || got["url"] != "https://src.example.test" {
		t.Errorf("valid config: %v %v", r, err)
	}
	bad, _ := Config(map[string]any{"url": "http://plain.example.test"})
	if r, _ := pc.Configure(context.Background(), &spiv1.ConfigureRequest{Config: bad, TenantId: "default"}); r.GetAccepted() || len(r.GetErrors()) == 0 {
		t.Errorf("schema violation accepted: %v", r)
	}
	if r, _ := pc.Configure(context.Background(), &spiv1.ConfigureRequest{Config: good, TenantId: "t2"}); r.GetAccepted() {
		t.Error("provider refusal ignored")
	}
	// A caller with a certificate of another CA is refused at the TLS handshake.
	other := newCA(t, t.TempDir()).issue(t, "intruder")
	other.CAFile, other.ServerName = server.CAFile, "provider.test"
	ic, err := Dial(addr, other)
	if err != nil {
		t.Fatal(err)
	}
	defer ic.Close()
	if _, _, err := Check(context.Background(), ic); err == nil {
		t.Error("a certificate from another CA was accepted")
	}
}

func TestManifestChecks(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "provider.yaml")
	_ = os.WriteFile(p, []byte("apiVersion: kr.ztop/provider/v1\nkind: Provider\nmetadata: {name: Bad Name, version: 1.0.0}\nspec: {slot: x, compat: '>=1', capabilities: [a], image: i}\n"), 0o600)
	if _, err := LoadManifest(p); err == nil {
		t.Error("bad manifest accepted")
	}
}
