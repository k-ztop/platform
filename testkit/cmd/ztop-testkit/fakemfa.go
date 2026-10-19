// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Testkit command that runs a fake external authentication product for Keycloak flow testing.

package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/k-ztop/platform/testkit/kit"
)

// fakeMFA runs the fake external authentication product (KC-04 rest adapter) until it is
// stopped, for a Keycloak flow step ztop-external-auth whose endpoint is its URL:
//
//	ztop-testkit fake-mfa -listen 127.0.0.1:18480 [-secret-file F] [-answer approved] [-amr hwk]
//	                      [-after 1] [-user alice=denied,bob=approved:hwk+pwd] [-for 30m]
//
// It prints each transaction (username, method, acr; never the secret) and the answer given.
func fakeMFA(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fake-mfa", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:18480", "address (the rest adapter takes http only on loopback)")
	secretFile := fs.String("secret-file", "", "file holding the Bearer secret the relay must send (empty = none)")
	answer := fs.String("answer", "approved", "default answer: approved | denied | expired | pending")
	amr := fs.String("amr", "mfa", "comma-separated amr reported with approved")
	after := fs.Int("after", 1, "pending polls before the answer")
	users := fs.String("user", "", "per-user answers: name=status[:amr1+amr2],…")
	expires := fs.Int("expires", 60, "transaction lifetime in seconds")
	life := fs.Duration("for", 30*time.Minute, "stop after this long (a test run must not leave it running)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	f, err := kit.StartFakeMFA(*listen)
	if err != nil {
		fmt.Fprintln(stderr, "fake-mfa:", err)
		return 1
	}
	defer f.Close()
	if *secretFile != "" {
		b, err := os.ReadFile(*secretFile)
		if err != nil {
			fmt.Fprintln(stderr, "fake-mfa: secret file:", err)
			return 1
		}
		f.Secret = strings.TrimSpace(string(b))
	}
	f.ExpiresIn = *expires
	f.Default = kit.MFAAnswer{Status: *answer, Amr: splitBy(*amr, ","), AfterPolls: *after}
	for _, u := range splitBy(*users, ",") {
		name, spec, ok := strings.Cut(u, "=")
		if !ok {
			fmt.Fprintln(stderr, "fake-mfa: -user wants name=status[:amr]:", u)
			return 2
		}
		st, am, _ := strings.Cut(spec, ":")
		f.Answers[name] = kit.MFAAnswer{Status: st, Amr: splitBy(am, "+"), AfterPolls: *after}
	}
	for _, a := range append([]kit.MFAAnswer{f.Default}, values(f.Answers)...) {
		switch a.Status {
		case "approved", "denied", "expired", "pending":
		default:
			fmt.Fprintln(stderr, "fake-mfa: unknown answer", a.Status)
			return 2
		}
	}
	fmt.Fprintf(stdout, "fake-mfa listening on %s (default %s %v, %d users, stops in %s)\n", f.URL, f.Default.Status, f.Default.Amr, len(f.Answers), *life)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, *life)
	defer cancel()
	seen := 0
	for {
		select {
		case <-ctx.Done():
			for _, p := range f.Problems() {
				fmt.Fprintln(stdout, "problem:", p)
			}
			fmt.Fprintf(stdout, "fake-mfa stopped: %d transactions, %d problems\n", len(f.Requests()), len(f.Problems()))
			return 0
		case <-time.After(500 * time.Millisecond):
		}
		rs := f.Requests()
		for ; seen < len(rs); seen++ {
			r := rs[seen]
			fmt.Fprintf(stdout, "%s transaction user=%v method=%v acr=%v client=%v\n", time.Now().Format(time.TimeOnly), r["username"], r["method"], r["acr"], r["client_id"])
		}
	}
}

func splitBy(s, sep string) []string {
	var out []string
	for _, p := range strings.Split(s, sep) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func values(m map[string]kit.MFAAnswer) []kit.MFAAnswer {
	out := make([]kit.MFAAnswer, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}
