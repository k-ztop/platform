// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Names of the shared PEP registry (runtime/internal/pepreg) in the PDP.

package server

import "github.com/k-ztop/platform/runtime/internal/pepreg"

// PepRegistry and PepFetcher are the tenant's registered PEPs and their reader, shared with
// ztop-events so both take the same PEP certificates.
type (
	PepRegistry = pepreg.Registry
	PepFetcher  = pepreg.Fetcher
)

// NewPepRegistry returns an empty registry.
func NewPepRegistry() *PepRegistry { return pepreg.NewRegistry() }
