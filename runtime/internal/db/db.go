// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: Opens PostgreSQL connections with pool limits and a connection check.

package db

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // pgx driver for database/sql
)

// MaxOpen is the most connections one pool opens.
const MaxOpen = 10

// Open connects with a PostgreSQL URL or key=value DSN (credentials come from a systemd
// credential file, never from flags), checks the connection and sets pool limits.
// The tenant schema is chosen with search_path in the DSN (options=-csearch_path=ztop_<t>).
func Open(ctx context.Context, dsn string) (*sql.DB, error) {
	d, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	// Idle connections up to the open limit: with fewer, a load that keeps more than the idle
	// limit busy closed a connection at every release and opened a new one (TLS, authentication
	// and a new PostgreSQL backend) for the next query (D148: 84 new sessions per second at 1,000
	// decisions per second). Idle ones close after a while instead.
	d.SetMaxOpenConns(MaxOpen)
	d.SetMaxIdleConns(MaxOpen)
	d.SetConnMaxIdleTime(5 * time.Minute)
	d.SetConnMaxLifetime(30 * time.Minute)
	pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := d.PingContext(pctx); err != nil {
		_ = d.Close()
		return nil, fmt.Errorf("database: %w", err)
	}
	return d, nil
}
