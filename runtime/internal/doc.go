// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-17
// Purpose: Package documentation for code shared by the runtime components.

// Package internal holds code shared by the K-ZTOP runtime components
// (runtime/*). Because of the Go "internal" rule only packages under
// github.com/k-ztop/platform/runtime/ can import it. Components pull it in
// with a replace directive (see docs/development/go.md).
package internal
