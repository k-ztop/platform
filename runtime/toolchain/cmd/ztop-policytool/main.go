// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Entry point of the policy tool command run by the management server, JSON on stdin and stdout.

// Command ztop-policytool is the Go policy tool run by the management server: one
// JSON document on stdin, one on stdout (package policytool). Installed servers
// build unsigned and sign through ztop-crypto; ZTOP_BUNDLE_SIGNING_KEY names a PEM key file for
// builds without it (tools, tests).
package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/k-ztop/platform/runtime/toolchain/policy"
	"github.com/k-ztop/platform/runtime/toolchain/policytool"
)

func main() {
	var opt policytool.Options
	if f := os.Getenv("ZTOP_BUNDLE_SIGNING_KEY"); f != "" {
		s, err := policy.LoadSigner(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ztop-policytool:", err)
			os.Exit(1)
		}
		opt.Signer = s
	}
	err := policytool.Run(context.Background(), os.Args[1:], os.Stdin, os.Stdout, opt)
	switch {
	case err == nil:
	case errors.Is(err, policytool.ErrUsage):
		fmt.Fprintln(os.Stderr, "ztop-policytool:", err)
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "ztop-policytool:", err)
		os.Exit(1)
	}
}
