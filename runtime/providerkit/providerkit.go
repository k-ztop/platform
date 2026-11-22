// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Minimal provider framework: gRPC over mTLS Serve, Dial and Check for plug-in providers, plus the manifest type.

// Package providerkit is the minimal provider framework (RT-20, basic design 3.4): a provider
// (plug-in) is its own process - a container, or in host mode its own systemd service - that
// serves gRPC over mTLS with the core: the common ztop.spi.v1.ProviderService (Describe,
// Configure, Health) plus the service of its slot (slots/slots.yaml).
//
// A provider author writes the slot service and calls Serve; the core uses Dial and Check.
// Unlike runtime/internal this package is importable by providers outside runtime/.
package providerkit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	spiv1 "github.com/k-ztop/spec/gen/go/ztop/spi/v1"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"go.yaml.in/yaml/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/structpb"
)

// Manifest is provider.yaml (slots/provider_manifest.v1.schema.json).
type Manifest struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name    string `yaml:"name"`
		Version string `yaml:"version"`
		Vendor  string `yaml:"vendor"`
	} `yaml:"metadata"`
	Spec struct {
		Slot         string   `yaml:"slot"`
		Compat       string   `yaml:"compat"`
		Capabilities []string `yaml:"capabilities"`
		ConfigSchema string   `yaml:"configSchema"`
		Image        string   `yaml:"image"`
	} `yaml:"spec"`

	schemaText string // the config schema file, read relative to the manifest
}

var (
	nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$`)
	slotRe = regexp.MustCompile(`^[a-z]+\.[a-z0-9_]+$`)
)

// LoadManifest reads and checks provider.yaml and its config schema.
func LoadManifest(file string) (*Manifest, error) {
	b, err := os.ReadFile(file) //nolint:gosec // the provider's own manifest
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := yaml.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	switch {
	case m.APIVersion != "kr.ztop/provider/v1" || m.Kind != "Provider":
		return nil, errors.New("manifest: apiVersion kr.ztop/provider/v1, kind Provider")
	case !nameRe.MatchString(m.Metadata.Name) || m.Metadata.Version == "":
		return nil, errors.New("manifest: metadata.name and metadata.version are required")
	case !slotRe.MatchString(m.Spec.Slot) || m.Spec.Compat == "" || len(m.Spec.Capabilities) == 0:
		return nil, errors.New("manifest: spec.slot, spec.compat and spec.capabilities are required")
	}
	if m.Spec.ConfigSchema != "" {
		p := m.Spec.ConfigSchema
		if !filepath.IsAbs(p) {
			p = filepath.Join(filepath.Dir(file), p)
		}
		s, err := os.ReadFile(p) //nolint:gosec // the provider's own schema
		if err != nil {
			return nil, fmt.Errorf("config schema: %w", err)
		}
		m.schemaText = string(s)
	}
	return &m, nil
}

// Hooks is what the provider author supplies.
type Hooks struct {
	// Configure applies a configuration that already passed the config schema. Secrets arrive
	// as references only (ConfigureRequest). Return problems to refuse it.
	Configure func(ctx context.Context, tenant string, config map[string]any) []string
	// Health reports readiness; nil = serving.
	Health func(ctx context.Context) (spiv1.HealthState, string)
	// Register adds the slot service, e.g. sourcev1.RegisterSourceServiceServer(s, impl).
	Register func(s *grpc.Server)
}

// TLS is the mTLS material: the provider's certificate and the CA of the core's certificates
// (and, on the client side, of the provider's).
type TLS struct {
	CertFile, KeyFile, CAFile string
	ServerName                string // client side: name in the provider certificate
}

// Serve runs the provider until ctx ends. Every connection must present a client certificate
// from the CA (RequireAndVerifyClientCert): only the core may call a provider.
func Serve(ctx context.Context, listen string, t TLS, m *Manifest, h Hooks) error {
	creds, err := serverCreds(t)
	if err != nil {
		return err
	}
	ps, err := newProviderServer(m, h)
	if err != nil {
		return err
	}
	s := grpc.NewServer(grpc.Creds(creds))
	spiv1.RegisterProviderServiceServer(s, ps)
	if h.Register != nil {
		h.Register(s)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		s.GracefulStop()
	}()
	return s.Serve(ln)
}

func serverCreds(t TLS) (credentials.TransportCredentials, error) {
	kp, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
	if err != nil {
		return nil, err
	}
	pool, err := certPool(t.CAFile)
	if err != nil {
		return nil, err
	}
	return credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{kp},
		ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert}), nil
}

// Dial connects the core to a provider with the core's certificate.
func Dial(addr string, t TLS) (*grpc.ClientConn, error) {
	kp, err := tls.LoadX509KeyPair(t.CertFile, t.KeyFile)
	if err != nil {
		return nil, err
	}
	pool, err := certPool(t.CAFile)
	if err != nil {
		return nil, err
	}
	return grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{kp}, RootCAs: pool, ServerName: t.ServerName})))
}

// Check asks a provider who it is and whether it serves (Provider:test, M5 connection test).
func Check(ctx context.Context, conn *grpc.ClientConn) (*spiv1.DescribeResponse, *spiv1.HealthResponse, error) {
	c := spiv1.NewProviderServiceClient(conn)
	d, err := c.Describe(ctx, &spiv1.DescribeRequest{})
	if err != nil {
		return nil, nil, err
	}
	h, err := c.Health(ctx, &spiv1.HealthRequest{})
	return d, h, err
}

func certPool(file string) (*x509.CertPool, error) {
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

type providerServer struct {
	spiv1.UnimplementedProviderServiceServer
	m      *Manifest
	h      Hooks
	schema *jsonschema.Schema
	mu     sync.Mutex
}

func newProviderServer(m *Manifest, h Hooks) (*providerServer, error) {
	ps := &providerServer{m: m, h: h}
	if m.schemaText != "" {
		doc, err := jsonschema.UnmarshalJSON(strings.NewReader(m.schemaText))
		if err != nil {
			return nil, fmt.Errorf("config schema: %w", err)
		}
		c := jsonschema.NewCompiler()
		if err := c.AddResource("config.schema.json", doc); err != nil {
			return nil, err
		}
		if ps.schema, err = c.Compile("config.schema.json"); err != nil {
			return nil, fmt.Errorf("config schema: %w", err)
		}
	}
	return ps, nil
}

func (p *providerServer) Describe(context.Context, *spiv1.DescribeRequest) (*spiv1.DescribeResponse, error) {
	return &spiv1.DescribeResponse{Name: p.m.Metadata.Name, Version: p.m.Metadata.Version, Vendor: p.m.Metadata.Vendor,
		Slot: p.m.Spec.Slot, Compat: p.m.Spec.Compat, Capabilities: p.m.Spec.Capabilities, ConfigSchema: p.m.schemaText}, nil
}

func (p *providerServer) Configure(ctx context.Context, in *spiv1.ConfigureRequest) (*spiv1.ConfigureResponse, error) {
	cfg := in.GetConfig().AsMap()
	if p.schema != nil {
		// Round trip through JSON: the validator wants plain JSON values.
		b, _ := json.Marshal(cfg)
		v, err := jsonschema.UnmarshalJSON(strings.NewReader(string(b)))
		if err == nil {
			err = p.schema.Validate(v)
		}
		if err != nil {
			return &spiv1.ConfigureResponse{Accepted: false, Errors: []string{err.Error()}}, nil
		}
	}
	if p.h.Configure == nil {
		return &spiv1.ConfigureResponse{Accepted: true}, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if errs := p.h.Configure(ctx, in.GetTenantId(), cfg); len(errs) > 0 {
		return &spiv1.ConfigureResponse{Accepted: false, Errors: errs}, nil
	}
	return &spiv1.ConfigureResponse{Accepted: true}, nil
}

func (p *providerServer) Health(ctx context.Context, _ *spiv1.HealthRequest) (*spiv1.HealthResponse, error) {
	if p.h.Health == nil {
		return &spiv1.HealthResponse{State: spiv1.HealthState_HEALTH_STATE_SERVING}, nil
	}
	s, d := p.h.Health(ctx)
	return &spiv1.HealthResponse{State: s, Detail: d}, nil
}

// Config converts a configuration for ConfigureRequest.
func Config(m map[string]any) (*structpb.Struct, error) { return structpb.NewStruct(m) }
