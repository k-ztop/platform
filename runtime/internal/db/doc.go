// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-17
// Purpose: Package documentation for the shared runtime database connection module.

// Package db is the common database connection module for Go components
// (decision D23: database/sql + pgx, pool, TLS, retry, schema version check).
// Go components write runtime tables only (events, audit); the metadata DB is
// read by the Java management server only (boundary rule B3).
//
// Open is the connection; ztop-events is the first user.
package db
