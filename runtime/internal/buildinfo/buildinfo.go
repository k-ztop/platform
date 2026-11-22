// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-17
// Purpose: Build version information stamped in at link time for runtime components.

// Package buildinfo carries the version that release builds stamp in with
// -ldflags (A-INT-01: major.minor.patch + build number, same on every component).
package buildinfo

import (
	"fmt"
	"runtime"
)

// Set at build time:
//
//	-ldflags "-X github.com/k-ztop/platform/runtime/internal/buildinfo.Version=0.9.0
//	          -X github.com/k-ztop/platform/runtime/internal/buildinfo.Build=123
//	          -X github.com/k-ztop/platform/runtime/internal/buildinfo.Revision=<commit>"
var (
	Version  = "0.0.0-dev"
	Build    = "0"
	Revision = "unknown"
)

// String returns "<name> <version>+<build> (<revision>, <go version>)".
func String(name string) string {
	return fmt.Sprintf("%s %s+%s (%s, %s)", name, Version, Build, Revision, runtime.Version())
}
