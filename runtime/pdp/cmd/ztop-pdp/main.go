// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-17
// Purpose: Entry point of the tenant PDP service with flags and environment configuration.

// Command ztop-pdp is the tenant PDP: F1 AuthZEN 1.0 endpoints, decision tokens and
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
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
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
	bundleFile := fs.String("bundle-file", env("BUNDLE_FILE", ""), "signed bundle file {format, manifest, signatures, content} (server.FileBundleFormat), checked with -bundle-keys; reloaded when it changes")
	bundleURL := fs.String("bundle-url", env("BUNDLE_URL", ""), "management server base URL: poll GET /bundles/v1/{set}/latest")
	policySet := fs.String("policy-set", env("POLICY_SET", ""), "policy set to fetch from -bundle-url")
	bundleToken := fs.String("bundle-token-file", env("BUNDLE_TOKEN_FILE", ""), "file holding a runtime-role bearer token for -bundle-url (alternative to -token-url)")
	tokenURL := fs.String("token-url", env("TOKEN_URL", ""), "IdP token endpoint for the runtime ApiClient (client_credentials)")
	clientID := fs.String("client-id", env("CLIENT_ID", ""), "runtime ApiClient client_id")
	idpAud := fs.String("idp-audiences", env("IDP_AUDIENCES", ""), "accepted aud values of subject tokens from the management server's IdentityProviders (comma-separated; empty = not checked)")
	mgmtEvery := fs.Duration("mgmt-interval", envDur("MGMT_INTERVAL", 30*time.Second), "how often the management resources (IdentityProvider, ClaimMapping) are read again")
	idpFile := fs.String("idp-file", env("IDP_FILE", ""), "trusted token issuers [{name, issuer, jwks_uri, audiences, claim_mappings}] for subject.properties.id_token")
	revDSN := fs.String("revocation-dsn-file", env("REVOCATION_DSN_FILE", ""), "file holding the PostgreSQL DSN of the tenant schema (token_revocations); empty = in memory")
	clientSecret := fs.String("client-secret-file", env("CLIENT_SECRET_FILE", ""), "file holding the runtime ApiClient secret")
	bundleKeys := fs.String("bundle-keys", env("BUNDLE_KEYS", ""), "PEM public keys trusted for bundle signatures")
	allowStub := fs.Bool("bundle-allow-stub", env("BUNDLE_ALLOW_STUB", "") == "true", "development only: accept bundles nobody can verify (the management server's stub-hs256 signature, an unsigned -bundle-file {revision, engine, content})")
	expiryGrace := fs.Duration("bundle-expiry-grace", envDur("BUNDLE_EXPIRY_GRACE", server.DefaultExpiryGrace), "how long a bundle is still used after its signed not_after; after that every request is denied until a newer bundle is installed")
	disconnectAfter := fs.Duration("central-disconnect-after", envDur("CENTRAL_DISCONNECT_AFTER", server.DefaultDisconnectAfter), "with -bundle-url: the PDP counts as cut off from the centre after this long without a successful bundle poll; N2SF C and S resources are then denied (DENY_GRADE_DISCONNECTED) and grade O is decided on the installed bundle. 0 = not checked. Without -bundle-url (a bundle file, -no-central-link) the default does not apply")
	noCentral := fs.Bool("no-central-link", env("NO_CENTRAL_LINK", "") == "true", "this PDP has no link to the centre (a local PDP of a separated zone fed with signed bundle files): it decides grade O only and always denies N2SF C and S (DENY_GRADE_DISCONNECTED)")
	stateFile := fs.String("bundle-state-file", env("BUNDLE_STATE_FILE", ""), "file that keeps the highest bundle revision installed, so an older bundle is refused after a restart too (empty = only until the restart)")
	pipURL := fs.String("pip-url", env("PIP_URL", ""), "ztop-pip base URL (F2)")
	sessionToPIP := fs.Bool("session-revoked-to-pip", env("SESSION_REVOKED_TO_PIP", "") == "true", "tell -pip-url of every approved revoke_session (PA) so its SSF transmitter sends session-revoked to the receivers")
	actionCallers := fs.String("action-callers", env("ACTION_CALLERS", ""), "comma-separated certificate names that may ask POST /context/v1/action-decisions (the management server); empty = any K-ZTOP component, never a PEP")
	maxLease := fs.Duration("action-max-lease", envDur("ACTION_MAX_LEASE", 24*time.Hour), "longest block or restriction approved without an operator (RFC 0001 3.8)")
	contextAPI := fs.Bool("pip-context-api", env("PIP_CONTEXT_API", "") == "true", "read attributes with the PCH policy context query (/context/v1/query, RFC 0001) instead of F2: quality and validity are kept")
	unknownQuality := fs.String("pip-context-unknown-quality", env("PIP_CONTEXT_UNKNOWN_QUALITY", "missing"), "with -pip-context-api, a value without quality evidence (quality unknown: written by the older /pip/v1 paths, feeds, the response engine): missing = not used (QUALITY_INSUFFICIENT), use = used as F2 does")
	staleMissing := fs.Bool("stale-as-missing", env("STALE_AS_MISSING", "true") != "false", "F2 values marked stale count as missing (STALE), not as current (D140)")
	eventsURL := fs.String("events-url", env("EVENTS_URL", ""), "ztop-events base URL (F3); empty = no events")
	// EV-1: repeated plain permits summed per window; all = every decision one by one
	decisionEvents := fs.String("decision-events", env("DECISION_EVENTS", "aggregate"), "decision events: aggregate (repeated plain permits per window) or all")
	decisionWindow := fs.Duration("decision-window", envDur("DECISION_WINDOW", time.Minute), "decision events: aggregation window")
	eventSenders := fs.Int("event-senders", envInt("EVENT_SENDERS", 4), "decision event batches sent to ztop-events at the same time")
	pepsFile := fs.String("peps-file", env("PEPS_FILE", ""), "PEP attribute contracts [{name, attribute_contract}] (development; with -bundle-url they come from GET /mgmt/v1/peps)")
	cert := fs.String("tls-cert", env("TLS_CERT", ""), "server certificate (PEM)")
	key := fs.String("tls-key", env("TLS_KEY", ""), "server key (PEM)")
	clientCA := fs.String("client-ca", env("CLIENT_CA", ""), "CA for PEP client certificates (mTLS)")
	onBehalf := fs.String("on-behalf-of", env("ON_BEHALF_OF", ""), "comma-separated component certificate names that may call for a PEP they authenticated, relaying its certificate in X-Ztop-On-Behalf-Of-Cert; the relayed certificate must verify against -client-ca")
	trusted := fs.String("trusted-proxies", env("TRUSTED_PROXIES", ""), "comma-separated proxy addresses whose X-Forwarded-Tls-Client-Cert is read (IN-01, Traefik passTLSClientCert); the certificate must verify against -client-ca")
	mtlsCert := fs.String("mtls-cert", env("MTLS_CERT", ""), "this component's client certificate for F2/F3 calls")
	mtlsKey := fs.String("mtls-key", env("MTLS_KEY", ""), "its key (PEM)")
	engines := fs.String("engines", env("ENGINES", ""), "external policy engines bundles may use: authzen (external AuthZEN PDP over HTTPS), provider (engine provider over the SPI, -mtls-* certificate); comma-separated, empty = OPA only")
	mtlsCA := fs.String("mtls-ca", env("MTLS_CA", ""), "CA of the F2/F3 server certificates (PEM)")
	metricsOn := fs.Bool("metrics", env("METRICS", "") == "true", "serve GET /metrics in the Prometheus text format (optional profile)")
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
	// F2/F3 with this PDP's client certificate.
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
		if *sessionToPIP {
			cfg.SessionRevoked = server.SessionRevokedToPIP(*pipURL, pipHTTP, log)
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
		if err == nil && len(iss) > 0 {
			// the installer writes the tenant realm first, external issuers after it
			cfg.RealmIdP = iss[0].Name
		}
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
	revStore, revClose, err := openRevocations(ctx, *revDSN, log)
	if err != nil {
		log.Error("revocation store", "err", err)
		return 1
	}
	if revClose != nil {
		defer func() { _ = revClose() }()
	}
	cfg.Revocations = revStore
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
	if *onBehalf != "" {
		if *clientCA == "" {
			log.Error("on-behalf-of needs -client-ca (relayed PEP certificates are verified against it)")
			return 2
		}
		if cfg.Forwarded == nil { // direct mTLS only, but relayed certificates still need the roots
			pem, err := os.ReadFile(*clientCA)
			if err != nil {
				log.Error("client CA", "err", err)
				return 1
			}
			roots := x509.NewCertPool()
			roots.AppendCertsFromPEM(pem)
			cfg.Forwarded = &mtls.Forwarded{Roots: roots}
		}
		for _, n := range strings.Split(*onBehalf, ",") {
			if n = strings.TrimSpace(n); n != "" {
				cfg.OnBehalfOf = append(cfg.OnBehalfOf, n)
			}
		}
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
	switch {
	case *disconnectAfter < 0:
		log.Error("-central-disconnect-after must not be negative")
		return 2
	case *noCentral && *bundleURL != "":
		log.Error("-no-central-link and -bundle-url do not go together: a PDP that polls the centre has a link to it")
		return 2
	case *noCentral:
		cfg.CentralLink = &server.CentralLink{Never: true, Log: log}
	case *bundleURL == "":
		// no bundle poll, so no contact with the centre to watch (a bundle file, a development
		// run): the default does not apply; asking for it by flag or environment is a mistake
		if _, inEnv := os.LookupEnv("ZTOP_PDP_CENTRAL_DISCONNECT_AFTER"); *disconnectAfter > 0 && (inEnv || flagGiven(fs, "central-disconnect-after")) {
			log.Error("-central-disconnect-after needs -bundle-url (the bundle poll is the contact with the centre)")
			return 2
		}
	case *disconnectAfter > 0:
		cfg.CentralLink = &server.CentralLink{After: *disconnectAfter, Log: log}
	}
	srv := server.New(cfg)
	go srv.RunRevocations(ctx)
	guard := &server.BundleGuard{AllowStub: *allowStub, Grace: *expiryGrace, StateFile: *stateFile, Log: log}
	if *bundleFile != "" || *bundleURL != "" {
		if *expiryGrace < 0 {
			log.Error("-bundle-expiry-grace must not be negative")
			return 2
		}
		if *bundleKeys != "" {
			keys, err := server.LoadTrustedKeys(*bundleKeys)
			if err != nil {
				log.Error("bundle keys", "err", err)
				return 1
			}
			guard.Trusted = keys
		} else if !*allowStub {
			log.Error("-bundle-file and -bundle-url need -bundle-keys (or -bundle-allow-stub in development)")
			return 2
		}
		if err := guard.LoadState(); err != nil {
			log.Error("bundle state file", "err", err)
			return 1
		}
		if *stateFile == "" {
			log.Warn("no -bundle-state-file: an older bundle revision is refused only until this process restarts")
		}
	}
	if *bundleFile != "" {
		// A file that cannot be read is a configuration error. A bundle that is refused (not
		// signed, changed, older, expired) is not: the PDP starts without it and denies every
		// request (DENY_NO_POLICY), which a PEP cannot take for an unreachable PDP.
		if err := startBundleFile(ctx, srv, guard, *bundleFile, log); err != nil {
			if _, serr := os.Stat(*bundleFile); serr != nil {
				log.Error("bundle", "err", err)
				return 1
			}
			log.Error("bundle refused at start: every request is denied with DENY_NO_POLICY until a valid bundle file arrives", "err", err)
		}
	} else if *bundleURL == "" {
		log.Warn("no bundle: every request is denied with DENY_NO_POLICY")
	}
	if *bundleURL != "" {
		if *policySet == "" {
			log.Error("-bundle-url needs -policy-set")
			return 2
		}
		f := &server.BundleFetcher{Base: *bundleURL, PolicySet: *policySet, AllowStub: *allowStub, Log: log,
			Trusted: guard.Trusted, Guard: guard, Link: cfg.CentralLink, HTTP: &http.Client{Timeout: 20 * time.Second}}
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
			// PEP attribute contracts from the management API with the same token.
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

// startBundleFile installs the bundle file and keeps watching it until ctx ends, also when the
// first bundle is refused (the returned error).
func startBundleFile(ctx context.Context, srv *server.Server, guard *server.BundleGuard, file string, log *slog.Logger) error {
	// looked at before the file is read: a change during or after the read is then seen as a change
	seen := stampOf(file)
	err := loadBundle(ctx, srv, guard, file, log)
	go watchBundle(ctx, srv, guard, file, seen, log)
	return err
}

// loadBundle reads the bundle file and installs it after the guard's checks (signature, digest,
// revision order, validity period). On an error the server keeps the bundle it has.
func loadBundle(ctx context.Context, srv *server.Server, guard *server.BundleGuard, file string, log *slog.Logger) error {
	b, err := os.ReadFile(file) //nolint:gosec // operator's configuration
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil // empty file: no bundle yet (installer placeholder); requests get DENY_NO_POLICY
	}
	rev, err := guard.InstallFile(ctx, srv, b)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	log.Info("bundle installed from the file", "revision", rev)
	return nil
}

// fileStamp tells whether a file changed; the zero value is a file that could not be looked at.
type fileStamp struct {
	mod  time.Time
	size int64
}

func stampOf(file string) fileStamp {
	st, err := os.Stat(file)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{st.ModTime(), st.Size()}
}

// watchBundle reads the file again whenever it is no longer as last was.
func watchBundle(ctx context.Context, srv *server.Server, guard *server.BundleGuard, file string, last fileStamp, log *slog.Logger) {
	t := time.NewTicker(bundleWatchEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := stampOf(file)
			if now == (fileStamp{}) || now.mod.Equal(last.mod) && now.size == last.size {
				continue
			}
			last = now
			if err := loadBundle(ctx, srv, guard, file, log); err != nil {
				log.Error("bundle reload failed, keeping the previous bundle", "err", err)
			}
		}
	}
}

// bundleWatchEvery is how often the bundle file is looked at (tests shorten it).
var bundleWatchEvery = 5 * time.Second

// env reads ZTOP_PDP_<name>.
// flagGiven: the flag was on the command line (not its default).
func flagGiven(fs *flag.FlagSet, name string) bool {
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == name })
	return given
}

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

// openRevocations: the store of revoked decision tokens. Without a DSN file, memory (one
// instance, development). With one, the tenant schema's token_revocations, which the management
// server's PEP command feed reads. A database that does not answer at start does not stop the
// PDP (decisions do not need it; it may start before PostgreSQL or before the management server
// has granted its account the table): the pool connects again on every use, the generation is
// read again every few seconds, and a revocation meanwhile answers 503 instead of being kept
// only here, where no PEP would learn of it. A missing file or a malformed DSN stops it.
func openRevocations(ctx context.Context, file string, log *slog.Logger) (server.RevocationStore, func() error, error) {
	if file == "" {
		return &server.MemoryRevocations{}, nil, nil
	}
	b, err := os.ReadFile(file) //nolint:gosec // operator's configuration (the installer's credential path)
	if err != nil {
		return nil, nil, fmt.Errorf("revocation dsn file: %w", err)
	}
	dsn := strings.TrimSpace(string(b))
	if dsn == "" {
		return nil, nil, errors.New("revocation dsn file is empty")
	}
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		// a URL that does not parse would fail on every use: stop instead (never print it)
		if _, err := url.Parse(dsn); err != nil {
			return nil, nil, errors.New("revocation dsn: not a valid postgres URL")
		}
	}
	d, err := db.Open(ctx, dsn)
	if err != nil {
		// the error names the host and the cause, never the DSN (it holds the password)
		log.Error("revocation database not reachable at start; retried on use, revocations answer 503 until it is", "err", err)
		if d, err = sql.Open("pgx", dsn); err != nil {
			return nil, nil, errors.New("revocation dsn: not a PostgreSQL connection string")
		}
		d.SetMaxOpenConns(db.MaxOpen)
		d.SetMaxIdleConns(db.MaxOpen)
		d.SetConnMaxIdleTime(5 * time.Minute)
		d.SetConnMaxLifetime(30 * time.Minute)
	}
	return &server.SQLRevocations{DB: d}, d.Close, nil
}
