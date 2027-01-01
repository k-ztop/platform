#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-30
# Purpose: Benchmark suite: what the event store holds for a time window, and the PDP's own decision time.

# Runs on the target as root: store.sh <start unix seconds> <end unix seconds> [source prefix] [tenant].
# One JSON line: decision events stored in the window; decisions recorded (events of single decisions
# plus the counts of the PDP's aggregate events whose window started in it - those are stored when the
# window closes, up to a minute later); latency_us of the single decision events (time the PDP spent
# on one decision, microseconds: mean, p50, p95, p99, max); enforcement events (of the source prefix
# when given) and the size of the events table. The end is whole seconds rounded down (load.sh
# date +%s), so the window runs to end + 1 s: events of the last part second were left out before
# and looked like 0.3-1.3% lost decision events.
set -euo pipefail
FROM=${1:?start}; TO=${2:?end}; SRC=${3:-}; TENANT=${4:-default}
runuser -u postgres -- psql -d ztop -Atq -v from="$FROM" -v to="$TO" -v src="$SRC" -v t="ztop_$TENANT.events" <<'SQL'
SELECT json_build_object(
  'from', :from, 'to', :to,
  'decision_events', (SELECT count(*) FROM :t WHERE stream = 'decision' AND time >= to_timestamp(:from) AND time < to_timestamp(:to + 1)),
  'decisions_recorded', (SELECT count(*) FROM :t WHERE stream = 'decision' AND NOT (doc->'data' ? 'aggregate')
       AND time >= to_timestamp(:from) AND time < to_timestamp(:to + 1))
     + (SELECT coalesce(sum((doc->'data'->'aggregate'->>'count')::bigint), 0) FROM :t WHERE stream = 'decision' AND doc->'data' ? 'aggregate'
       AND time >= to_timestamp(:from) AND time < to_timestamp(:to + 1) + interval '3 minutes'
       AND (doc->'data'->'aggregate'->>'first_time')::timestamptz >= to_timestamp(:from)
       AND (doc->'data'->'aggregate'->>'first_time')::timestamptz < to_timestamp(:to + 1)),
  'latency_us', (SELECT json_build_object('mean', round(avg(l)), 'p50', percentile_disc(0.5) WITHIN GROUP (ORDER BY l),
       'p95', percentile_disc(0.95) WITHIN GROUP (ORDER BY l), 'p99', percentile_disc(0.99) WITHIN GROUP (ORDER BY l), 'max', max(l))
     FROM (SELECT (doc->'data'->>'latency_us')::bigint AS l FROM :t
           WHERE stream = 'decision' AND NOT (doc->'data' ? 'aggregate') AND time >= to_timestamp(:from) AND time < to_timestamp(:to + 1)) x),
  'enforcement_events', (SELECT count(*) FROM :t WHERE stream = 'enforcement'
       AND time >= to_timestamp(:from) AND time < to_timestamp(:to + 1) AND (:'src' = '' OR source LIKE :'src' || '%')),
  'events_table_bytes', pg_total_relation_size(:'t'));
SQL
