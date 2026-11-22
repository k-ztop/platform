// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-17
// Purpose: Entry point of the tenant PDP service with flags and environment configuration.

// Command ztop-pdp is the tenant PDP: F1 AuthZEN 1.0 endpoints, decision tokens (D21) and
// decision events (F3).
//
//	ztop-pdp -listen 127.0.0.1:8181 -tenant default -public-base https://default.<server> \
//	         -bundle-file bundle.json [-pip-url URL] [-events-url URL] [-peps-file peps.json] \
//	         [-tls-cert c.pem -tls-key k.pem -client-ca ca.pem] [-insecure]
//
// Every flag also reads an environment variable ZTOP_PDP_<FLAG> (e.g. ZTOP_PDP_LISTEN) so a
// systemd EnvironmentFile can configure it. Without a listen address the binary keeps the
// shell behaviour of runtime/internal/shell (no port, -healthcheck succeeds) so an installer
// that does not configure the PDP yet still starts it.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/k-ztop/platform/runtime/providerkit"

	"github.com/k-ztop/platform/runtime/internal/buildinfo"
	"github.com/k-ztop/platform/runtime/internal/cloudevents"
	"github.com/k-ztop/platform/runtime/internal/db"
	"github.com/k-ztop/platform/runtime/internal/idtoken"
	"github.com/k-ztop/platform/runtime/internal/metrics"
	"github.com/k-ztop/platform/runtime/internal/mgmt"
	"github.com/k-ztop/platform/runtime/internal/mtls"
	"github.com/k-ztop/platform/runtime/internal/oauth"
	"github.com/k-ztop/platform/runtime/internal/shell"
	"github.com/k-ztop/platform/runtime/pdp/server"
	"github.com/k-ztop/platform/runtime/toolchain/policy"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}

func run(args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet("ztop-pdp", flag.ContinueOnError)
	fs.SetOutput(stdout)
	version := fs.Bool("version", false, "print version and exit")
	health := fs.Bool("healthcheck", false, "exit 0 if healthy (Quadlet HealthCmd)")
	listen := fs.String("listen", env("LISTEN", ""), "listen address, e.g. 127.0.0.1:8181 (empty = shell mode)")
	tenant := fs.String("tenant", env("TENANT", "default"), "tenant ID")
	base := fs.String("public-base", env("PUBLIC_BASE", "https://default.ztop.local"), "tenant host URL (token iss = <base>/pdp)")
	instance := fs.String("instance", env("INSTANCE", "pdp-0"), "instance name (event source)")
	bundleFile := fs.String("bundle-file", env("BUNDLE_FILE", ""), "bundle file {revision, engine, content}; reloaded when it changes")
	bundleURL := fs.String("bundle-url", env("BUNDLE_URL", ""), "management server base URL: poll GET /bundles/v1/{set}/latest")
	policySet := fs.String("policy-set", env("POLICY_SET", ""), "policy set to fetch from -bundle-url")
	bundleToken := fs.String("bundle-token-file", env("BUNDLE_TOKEN_FILE", ""), "file holding a runtime-role bearer token for -bundle-url (alternative to -token-url)")
	tokenURL := fs.String("token-url", env("TOKEN_URL", ""), "IdP token endpoint for the runtime ApiClient (client_credentials)")
	clientID := fs.String("client-id", env("CLIENT_ID", ""), "runtime ApiClient client_id")
	idpAud := fs.String("idp-audiences", env("IDP_AUDIENCES", ""), "accepted aud values of subject tokens from the management server's IdentityProviders (comma-separated; empty = not checked)")
	mgmtEvery := fs.Duration("mgmt-interval", envDur("MGMT_INTERVAL", 30*time.Second), "how often the management resources (IdentityProvider, ClaimMapping) are read again")
	idpFile := fs.String("idp-file", env("IDP_FILE", ""), "trusted token issuers [{name, issuer, jwks_uri, audiences, claim_mappings}] for subject.properties.id_token (RT-25)")
	revDSN := fs.String("revocation-dsn-file", env("REVOCATION_DSN_FILE", ""), "file holding the PostgreSQL DSN of the tenant schema (token_revocations); empty = in memory")
	clientSecret := fs.String("client-secret-file", env("CLIENT_SECRET_FILE", ""), "file holding the runtime ApiClient secret")
	bundleKeys := fs.String("bundle-keys", env("BUNDLE_KEYS", ""), "PEM public keys trusted for bundle signatures")
	allowStub := fs.Bool("bundle-allow-stub", env("BUNDLE_ALLOW_STUB", "") == "true", "development only: accept the management server's stub-hs256 signature")
	pipURL := fs.String("pip-url", env("PIP_URL", ""), "ztop-pip base URL (F2)")
	actionCallers := fs.String("action-callers", env("ACTION_CALLERS", ""), "comma-separated certificate names that may ask POST /context/v1/action-decisions (the management server); empty = any K-ZTOP component, never a PEP")
	maxLease := fs.Duration("action-max-lease", envDur("ACTION_MAX_LEASE", 24*time.Hour), "longest block or restriction approved without an operator (RFC 0001 3.8)")
	contextAPI := fs.Bool("pip-context-api", env("PIP_CONTEXT_API", "") == "true", "read attributes with the PCH policy context query (/context/v1/query, RFC 0001) instead of F2: quality and validity are kept")
	unknownQuality := fs.String("pip-context-unknown-quality", env("PIP_CONTEXT_UNKNOWN_QUALITY", "missing"), "with -pip-context-api, a value without quality evidence (quality unknown: written by the older /pip/v1 paths, feeds, the response engine): missing = not used (QUALITY_INSUFFICIENT), use = used as F2 does")
	staleMissing := fs.Bool("stale-as-missing", env("STALE_AS_MISSING", "true") != "false", "F2 values marked stale count as missing (STALE), not as current (D140)")
	eventsURL := fs.String("events-url", env("EVENTS_URL", ""), "ztop-events base URL (F3); empty = no events")
	// EV-1 (안): repeated plain permits summed per window; all = every decision one by one
	decisionEvents := fs.String("decision-events", env("DECISION_EVENTS", "aggregate"), "decision events: aggregate (repeated plain permits per window) or all")
	decisionWindow := fs.Duration("decision-window", envDur("DECISION_WINDOW", time.Minute), "decision events: aggregation window")
	eventSenders := fs.Int("event-senders", envInt("EVENT_SENDERS", 4), "decision event batches sent to ztop-events at the same time (PF-3)")
	pepsFile := fs.String("peps-file", env("PEPS_FILE", ""), "PEP attribute contracts [{name, attribute_contract}] (development; with -bundle-url they come from GET /mgmt/v1/peps)")
	cert := fs.String("tls-cert", env("TLS_CERT", ""), "server certificate (PEM)")
	key := fs.String("tls-key", env("TLS_KEY", ""), "server key (PEM)")
	clientCA := fs.String("client-ca", env("CLIENT_CA", ""), "CA for PEP client certificates (mTLS)")
	trusted := fs.String("trusted-proxies", env("TRUSTED_PROXIES", ""), "comma-separated proxy addresses whose X-Forwarded-Tls-Client-Cert is read (IN-01, Traefik passTLSClientCert); the certificate must verify against -client-ca")
	mtlsCert := fs.String("mtls-cert", env("MTLS_CERT", ""), "this component's client certificate for F2/F3 calls (RT-27)")
	mtlsKey := fs.String("mtls-key", env("MTLS_KEY", ""), "its key (PEM)")
	engines := fs.String("engines", env("ENGINES", ""), "external policy engines bundles may use (RT-21): authzen (external AuthZEN PDP over HTTPS), provider (engine provider over the SPI, -mtls-* certificate); comma-separated, empty = OPA only")
	mtlsCA := fs.String("mtls-ca", env("MTLS_CA", ""), "CA of the F2/F3 server certificates (PEM)")
	metricsOn := fs.Bool("metrics", env("METRICS", "") == "true", "serve GET /metrics in the Prometheus text format (RT-28, optional profile)")
	insecure := fs.Bool("insecure", env("INSECURE", "") == "true", "development only: no client certificate, trust context.pep_id")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *unknownQuality != "missing" && *unknownQuality != "use" {
		fmt.Fprintln(os.Stderr, "-pip-context-unknown-quality: missing or use")
		return 2
	}
	switch {
	case *version:
		fmt.Fprintln(stdout, buildinfo.String("ztop-pdp"))
		return 0
	case *health:
		if *listen == "" {
			return 0
		}
		return shell.Probe(*listen, *cert != "")
	case *listen == "":
		return shell.Main("ztop-pdp", nil, stdout)
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	signer, err := server.NewTokenSigner()
	if err != nil {
		log.Error("token key", "err", err)
		return 1
	}
	cfg := server.Config{Tenant: *tenant, PublicBase: *base, Instance: *instance, Insecure: *insecure,
		Signer: signer, Peps: server.NewPepRegistry(), Log: log}
	cfg.ActionPolicy = server.ActionPolicy{MaxLease: *maxLease}
	for _, c := range strings.Split(*actionCallers, ",") {
		if c = strings.TrimSpace(c); c != "" {
			cfg.ActionCallers = append(cfg.ActionCallers, c)
		}
	}
	// F2/F3 with this PDP's client certificate (RT-27).
	pipHTTP, err := mtls.Client(*mtlsCert, *mtlsKey, *mtlsCA, 2*time.Second)
	if err != nil {
		log.Error("client certificate", "err", err)
		return 1
	}
	if *pipURL != "" {
		if *contextAPI {
			cfg.PIP = &server.ContextClient{URL: *pipURL, Tenant: *tenant, HTTP: pipHTTP, UseUnknownQuality: *unknownQuality == "use"}
		} else {
			cfg.PIP = &server.PIPClient{URL: *pipURL, HTTP: pipHTTP, StaleAsMissing: *staleMissing}
		}
	}
	if *eventsURL != "" {
		evHTTP, _ := mtls.Client(*mtlsCert, *mtlsKey, *mtlsCA, 5*time.Second)
		cfg.Events = &server.Publisher{Publisher: cloudevents.New(*eventsURL, *tenant, "pdp", *instance, evHTTP, log)}
		cfg.Events.SetSenders(*eventSenders)
		switch *decisionEvents {
		case "aggregate":
			if *decisionWindow < time.Second || *decisionWindow > time.Hour {
				log.Error("decision window from 1s to 1h", "window", *decisionWindow)
				return 2
			}
			cfg.Events.Aggregate = *decisionWindow
		case "all":
		default:
			log.Error("decision events: aggregate or all", "value", *decisionEvents)
			return 2
		}
	}
	if *pepsFile != "" {
		if err := cfg.Peps.LoadFile(*pepsFile); err != nil {
			log.Error("peps file", "err", err)
			return 1
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *idpFile != "" {
		iss, err := idtoken.LoadIssuers(*idpFile)
		if err == nil {
			cfg.IDTokens, err = idtoken.New(iss, &http.Client{Timeout: 10 * time.Second})
		}
		if err != nil {
			log.Error("idp file", "err", err)
			return 2
		}
	} else if *bundleURL != "" {
		// trusted issuers come from the management server (IdentityProvider + ClaimMapping)
		cfg.IDTokens, _ = idtoken.New(nil, &http.Client{Timeout: 10 * time.Second})
	}
	cfg.Revocations = &server.MemoryRevocations{}
	if *revDSN != "" {
		b, err := os.ReadFile(*revDSN)
		if err != nil {
			log.Error("revocation dsn file", "err", err)
			return 1
		}
		d, err := db.Open(ctx, strings.TrimSpace(string(b)))
		if err != nil {
			log.Error("revocation database", "err", err)
			return 1
		}
		defer d.Close()
		cfg.Revocations = &server.SQLRevocations{DB: d}
	}
	if *metricsOn {
		cfg.Metrics = metrics.New()
	}
	if *trusted != "" {
		if *clientCA == "" {
			log.Error("trusted-proxies needs -client-ca (forwarded certificates are verified against it)")
			return 2
		}
		pem, err := os.ReadFile(*clientCA)
		if err != nil {
			log.Error("client CA", "err", err)
			return 1
		}
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(pem)
		cfg.Forwarded = &mtls.Forwarded{Trusted: strings.Split(*trusted, ","), Roots: roots}
	}
	cfg.Engines = policy.LoadOptions{External: map[string]policy.EngineFactory{}}
	for _, e := range strings.Split(*engines, ",") {
		switch strings.TrimSpace(e) {
		case "":
		case "authzen":
			cfg.Engines.External["authzen"] = policy.AuthZENFactory(&http.Client{Timeout: 5 * time.Second})
		case "provider":
			cfg.Engines.External["provider"] = server.SPIFactory(providerkit.TLS{CertFile: *mtlsCert, KeyFile: *mtlsKey, CAFile: *mtlsCA})
		default:
			log.Error("engines: authzen or provider", "got", e)
			return 2
		}
	}
	srv := server.New(cfg)
	go srv.RunRevocations(ctx)
	if *bundleFile != "" {
		if err := loadBundle(ctx, srv, *bundleFile); err != nil {
			log.Error("bundle", "err", err)
			return 1
		}
		go watchBundle(ctx, srv, *bundleFile, log)
	} else if *bundleURL == "" {
		log.Warn("no bundle: every request is denied with DENY_NO_POLICY")
	}
	if *bundleURL != "" {
		if *policySet == "" {
			log.Error("-bundle-url needs -policy-set")
			return 2
		}
		f := &server.BundleFetcher{Base: *bundleURL, PolicySet: *policySet, AllowStub: *allowStub, Log: log,
			HTTP: &http.Client{Timeout: 20 * time.Second}}
		if *bundleKeys != "" {
			keys, err := server.LoadTrustedKeys(*bundleKeys)
			if err != nil {
				log.Error("bundle keys", "err", err)
				return 1
			}
			f.Trusted = keys
		} else if !*allowStub {
			log.Error("-bundle-url needs -bundle-keys (or -bundle-allow-stub in development)")
			return 2
		}
		if *tokenURL != "" {
			cc := &oauth.ClientCredentials{TokenURL: *tokenURL, ClientID: *clientID, SecretFile: *clientSecret,
				HTTP: &http.Client{Timeout: 10 * time.Second}}
			f.Token, f.Forget = cc.Token, cc.Forget
		} else if *bundleToken != "" {
			tf := *bundleToken
			f.Token = func(context.Context) (string, error) {
				b, err := os.ReadFile(tf) //nolint:gosec // operator's configuration
				return strings.TrimSpace(string(b)), err
			}
		}
		go f.Run(ctx, srv)
		if *pepsFile == "" {
			// PEP attribute contracts from the management API with the same token (KR-4, RT-04).
			pf := &server.PepFetcher{Base: *bundleURL, HTTP: &http.Client{Timeout: 20 * time.Second}, Token: f.Token, Log: log}
			go pf.Run(ctx, cfg.Peps)
		}
		if *idpFile == "" {
			var aud []string
			for _, a := range strings.Split(*idpAud, ",") {
				if a = strings.TrimSpace(a); a != "" {
					aud = append(aud, a)
				}
			}
			w := &mgmt.Watch{Client: &mgmt.Client{Base: *bundleURL, HTTP: &http.Client{Timeout: 20 * time.Second}, Token: f.Token},
				Kinds: []string{"IdentityProvider", "ClaimMapping"}, Interval: *mgmtEvery, Log: log,
				Apply: func(set mgmt.Set) error {
					iss, errs := idtoken.FromManagement(set["IdentityProvider"], set["ClaimMapping"], aud)
					for _, err := range errs {
						log.Warn("token issuer skipped", "err", err)
					}
					if err := cfg.IDTokens.SetIssuers(iss); err != nil {
						return err
					}
					log.Info("token issuers from the management server", "issuers", len(iss))
					return nil
				}}
			go w.Run(ctx)
		}
	}

	hs := &http.Server{Addr: *listen, Handler: srv, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	tlsOn := *cert != ""
	if tlsOn {
		tc := &tls.Config{MinVersion: tls.VersionTLS13}
		if *clientCA != "" {
			pem, err := os.ReadFile(*clientCA)
			if err != nil {
				log.Error("client CA", "err", err)
				return 1
			}
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(pem)
			tc.ClientCAs = pool
			tc.ClientAuth = tls.VerifyClientCertIfGiven
		}
		hs.TLSConfig = tc
	} else if !*insecure {
		log.Error("plain HTTP needs -insecure (development only); give -tls-cert/-tls-key")
		return 2
	}
	ln, err := shell.Listen(ctx, *listen)
	if err != nil {
		log.Error("listen", "err", err)
		return 1
	}
	log.Info("ztop-pdp started", "version", buildinfo.String("ztop-pdp"), "listen", ln.Addr().String(), "tls", tlsOn)
	go func() {
		var err error
		if tlsOn {
			err = hs.ServeTLS(ln, *cert, *key)
		} else {
			err = hs.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("serve", "err", err)
			stop()
		}
	}()
	<-ctx.Done()
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = hs.Shutdown(sctx)
	srv.Shutdown(sctx)
	return 0
}

// bundleFile is the file format (testkit fixture `bundle`).
type bundleFile struct {
	Revision string          `json:"revision"`
	Engine   string          `json:"engine"`
	Content  json.RawMessage `json:"content"`
}

func loadBundle(ctx context.Context, srv *server.Server, file string) error {
	b, err := os.ReadFile(file) //nolint:gosec // operator's configuration
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil // empty file: no bundle yet (installer placeholder); requests get DENY_NO_POLICY
	}
	var f bundleFile
	if err := json.Unmarshal(b, &f); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	bundle, err := policy.LoadWith(ctx, f.Revision, f.Content, srv.Engines())
	if err != nil {
		return err
	}
	srv.SetBundle(bundle)
	return nil
}

func watchBundle(ctx context.Context, srv *server.Server, file string, log *slog.Logger) {
	var last time.Time
	if st, err := os.Stat(file); err == nil {
		last = st.ModTime()
	}
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			st, err := os.Stat(file)
			if err != nil || !st.ModTime().After(last) {
				continue
			}
			last = st.ModTime()
			if err := loadBundle(ctx, srv, file); err != nil {
				log.Error("bundle reload failed, keeping the previous bundle", "err", err)
				continue
			}
			if b := srv.Bundle(); b != nil {
				log.Info("bundle reloaded", "revision", b.Revision)
			}
		}
	}
}

// env reads ZTOP_PDP_<name>.
func envDur(name string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(env(name, "")); err == nil {
		return d
	}
	return def
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(env(name, "")); err == nil {
		return n
	}
	return def
}

func env(name, def string) string {
	if v, ok := os.LookupEnv("ZTOP_PDP_" + name); ok {
		return v
	}
	return def
}
