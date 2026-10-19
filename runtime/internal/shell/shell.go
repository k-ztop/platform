// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-17
// Purpose: Shell entry point that answers -version and -healthcheck for components without a service yet.

// Package shell is the common entry point of a runtime component before its
// real service exists (the "shell image" of the install design 4.2). It
// answers -version and -healthcheck and otherwise waits for SIGTERM, so the
// installer and the image pipeline can be tested before the features land.
// It opens no network port.
package shell

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/k-ztop/platform/runtime/internal/buildinfo"
)

// Main parses args and runs. It returns the process exit code.
func Main(name string, args []string, stdout io.Writer) int {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stdout)
	version := fs.Bool("version", false, "print version and exit")
	health := fs.Bool("healthcheck", false, "exit 0 if healthy (used by Quadlet HealthCmd)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	switch {
	case *version:
		fmt.Fprintln(stdout, buildinfo.String(name))
		return 0
	case *health:
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintln(stdout, buildinfo.String(name), "started (shell, no features yet)")
	<-ctx.Done()
	return 0
}
