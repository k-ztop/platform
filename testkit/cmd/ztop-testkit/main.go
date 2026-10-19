// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Main entry of the ztop-testkit command that runs, lists and generates conformance cases and fixtures.

// Command ztop-testkit runs the K-ZTOP conformance cases against running components.
//
//	ztop-testkit run  -pdp URL -pip URL -events URL -adapter URL -mgmt URL [-fixture] [-only T-AZN,T-TOK] …
//	ztop-testkit list [-md]
//	ztop-testkit fixture bundle|attributes|peps|ldap|rego
//	ztop-testkit fake-mfa -listen 127.0.0.1:18480 [-answer approved -amr hwk -user name=status:amr] (KC-04)
//
// Exit code: 0 no failures, 1 failures (or NOTIMPL with -strict), 2 usage.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/k-ztop/platform/testkit/cases"
	"github.com/k-ztop/platform/testkit/fixtures"
	"github.com/k-ztop/platform/testkit/kit"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ztop-testkit run|list|fixture|fake-mfa …")
		return 2
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("list", flag.ContinueOnError)
		md := fs.Bool("md", false, "Markdown table")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		all := cases.All()
		if p := kit.Validate(all); len(p) > 0 {
			fmt.Fprintln(stderr, strings.Join(p, "\n"))
			return 1
		}
		if *md {
			kit.WriteCatalog(stdout, all)
			return 0
		}
		for _, c := range kit.Sorted(all) {
			fmt.Fprintf(stdout, "%-10s %-9s %s\n", c.ID, c.Target, c.Title)
		}
		return 0
	case "fixture":
		if len(args) != 2 {
			fmt.Fprintln(stderr, "usage: ztop-testkit fixture bundle|attributes|peps|ldap|rego")
			return 2
		}
		switch args[1] {
		case "bundle":
			_, _ = stdout.Write(fixtures.JSON(fixtures.BundleFile()))
		case "attributes":
			_, _ = stdout.Write(fixtures.JSON(fixtures.Attributes()))
		case "peps":
			_, _ = stdout.Write(fixtures.JSON(fixtures.Peps()))
		case "ldap":
			_, _ = stdout.Write(fixtures.JSON(fixtures.LDAPDirectory()))
		case "rego":
			fmt.Fprint(stdout, fixtures.Rego())
		default:
			fmt.Fprintln(stderr, "unknown fixture", args[1])
			return 2
		}
		return 0
	case "run":
		return runCases(args[1:], stdout, stderr)
	case "fake-mfa":
		return fakeMFA(args[1:], stdout, stderr)
	}
	fmt.Fprintln(stderr, "unknown command", args[0])
	return 2
}

func runCases(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targets := map[string]*string{}
	for _, tg := range []string{kit.TargetPDP, kit.TargetPIP, kit.TargetEvents, kit.TargetAdapter, kit.TargetMgmt, kit.TargetCrypto, kit.TargetLDAP} {
		targets[tg] = fs.String(tg, "", "base URL of the "+tg+" target")
	}
	specDir := fs.String("spec", "", "k-ztop/spec checkout (default $ZTOP_SPEC_DIR or the sibling checkout)")
	fixture := fs.Bool("fixture", false, "the conformance fixture is loaded in the targets")
	only := fs.String("only", "", "comma-separated case ID prefixes, e.g. T-AZN,T-TOK-03")
	ref := fs.String("ref", "", "comma-separated references, e.g. UT-02,IT-05")
	format := fs.String("format", "text", "text | json | md")
	out := fs.String("out", "", "write the report to this file instead of stdout")
	strict := fs.Bool("strict", false, "NOTIMPL counts as failure")
	verbose := fs.Bool("v", false, "print messages of every case")
	tokenEnv := fs.String("mgmt-token-env", "", "environment variable holding a bearer token for mgmt (never printed)")
	pepAgent := fs.String("pepagent", "", "PEP Agent binary for the disconnect scenarios")
	policyTool := fs.String("policytool", "", "Go policy tool binary for the Java-Go contract cases")
	cert := fs.String("cert", "", "client certificate (PEM) presented to the targets")
	key := fs.String("key", "", "client key (PEM)")
	ca := fs.String("ca", "", "CA bundle (PEM) for the targets' server certificates")
	pepID := fs.String("pep-id", "", "PEP ID sent as context.pep_id with the main client certificate (default: its URI SAN urn:ztop:pep:<id>, if any)")
	providers := fs.String("provider", "", "comma-separated provider.yaml files for T-PRV")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	env := &kit.Env{Targets: map[string]string{}, Tenant: fixtures.Tenant, Fixture: *fixture,
		Headers: map[string]http.Header{}, Spec: kit.FindSpec(*specDir)}
	for tg, v := range targets {
		if *v != "" {
			env.Targets[tg] = *v
		}
	}
	client, thumb, err := httpClient(*cert, *key, *ca)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	env.HTTP, env.CertThumb = client, thumb
	env.PepID = *pepID
	if env.PepID == "" && *cert != "" {
		env.PepID = certPepID(*cert)
	}
	if *tokenEnv != "" {
		if v := os.Getenv(*tokenEnv); v != "" {
			env.Headers[kit.TargetMgmt] = http.Header{"Authorization": {"Bearer " + v}}
		}
	}
	if *pepAgent != "" {
		env.Hooks.StartPEPAgent = binaryAgent(*pepAgent)
	}
	if *policyTool != "" {
		env.Hooks.PolicyTool = binaryTool(*policyTool)
	}
	env.ProviderManifests = split(*providers)
	f := kit.Filter{IDs: split(*only), Refs: split(*ref)}
	results := kit.Run(env, cases.All(), f)

	w := stdout
	if *out != "" {
		file, err := os.Create(*out)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		defer file.Close()
		w = file
	}
	switch *format {
	case "json":
		_ = kit.WriteJSON(w, results)
	case "md":
		kit.WriteMarkdown(w, results, "K-ZTOP testkit 결과")
	default:
		kit.WriteText(w, results, *verbose)
	}
	if *out != "" {
		fmt.Fprintln(stdout, kit.Summarize(results))
	}
	if env.Spec == nil {
		fmt.Fprintln(stderr, "note: no spec checkout found; schema checks were only logged")
	}
	if !kit.Summarize(results).OK(*strict) {
		return 1
	}
	return 0
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// httpClient builds the client; with a certificate it also returns its x5t#S256.
func httpClient(certFile, keyFile, caFile string) (*http.Client, string, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	cfg := &tls.Config{MinVersion: tls.VersionTLS13}
	thumb := ""
	if certFile != "" {
		c, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, "", fmt.Errorf("client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{c}
		sum := sha256.Sum256(c.Certificate[0])
		thumb = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile) //nolint:gosec // path given by the operator
		if err != nil {
			return nil, "", err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, "", errors.New("no certificates in " + caFile)
		}
		cfg.RootCAs = pool
	}
	tr.TLSClientConfig = cfg
	return &http.Client{Transport: tr, Timeout: 10 * time.Second}, thumb, nil
}

// certPepID reads the PEP ID from the URI SAN urn:ztop:pep:<id> of a certificate file ("" when
// it has none: a component certificate).
func certPepID(file string) string {
	b, err := os.ReadFile(file) //nolint:gosec // path given by the operator
	if err != nil {
		return ""
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return ""
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return ""
	}
	for _, u := range c.URIs {
		if id, ok := strings.CutPrefix(u.String(), "urn:ztop:pep:"); ok {
			return id
		}
	}
	return ""
}

// binaryAgent starts the PEP Agent binary as
// `<bin> -listen 127.0.0.1:<port> -pdp-url <url> -failsafe <mode> [-f5-url <url>
// -enroll-token-file <file> -state-dir <dir>]` (KR-6, draft).
func binaryAgent(bin string) func(kit.AgentOptions) (string, func(), error) {
	return func(o kit.AgentOptions) (string, func(), error) {
		var lc net.ListenConfig
		ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			return "", nil, err
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		args := []string{"-listen", addr, "-pdp-url", o.PDP, "-failsafe", o.Failsafe}
		dir, err := os.MkdirTemp("", "ztop-testkit-agent-")
		if err != nil {
			return "", nil, err
		}
		if o.F5 != "" {
			tok := dir + "/enroll-token"
			if err := os.WriteFile(tok, []byte(o.EnrollToken), 0o600); err != nil {
				return "", nil, err
			}
			args = append(args, "-f5-url", o.F5, "-enroll-token-file", tok, "-state-dir", dir+"/state")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // binary chosen by the operator
		if err := cmd.Start(); err != nil {
			cancel()
			return "", nil, err
		}
		stop := func() { cancel(); _ = cmd.Wait(); _ = os.RemoveAll(dir) }
		for i := 0; i < 30; i++ {
			d := net.Dialer{Timeout: 100 * time.Millisecond}
			c, err := d.DialContext(context.Background(), "tcp", addr)
			if err == nil {
				_ = c.Close()
				return "http://" + addr, stop, nil
			}
			time.Sleep(100 * time.Millisecond)
		}
		stop()
		return "", nil, errors.New("agent does not listen on " + addr)
	}
}

// binaryTool runs the policy tool binary with JSON on stdin.
func binaryTool(bin string) func([]string, []byte) ([]byte, error) {
	return func(args []string, stdin []byte) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // binary chosen by the operator
		cmd.Stdin = bytes.NewReader(stdin)
		var errb bytes.Buffer
		cmd.Stderr = &errb
		out, err := cmd.Output()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: %s did not answer", kit.ErrNotImplemented, bin)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(errb.String()))
		}
		return out, nil
	}
}
