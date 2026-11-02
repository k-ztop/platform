#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-30
# Purpose: Benchmark suite: CPU of the target's processes every few seconds while the load runs.

# Runs on the target as root until killed: sample.sh <file> [seconds, 5]. One JSON line per sample:
# {"t": unix seconds, "idle": whole-server idle % (idle + iowait), "pg_conns": PostgreSQL connections,
#  "cpu": {process name: share of one core in %, summed over the processes of that name}}.
# Shares are divided by the time that really passed (from /proc/stat): a busy server makes the loop
# slower than the interval.
set -uo pipefail
OUT=${1:?file}; EVERY=${2:-5}
NCPU=$(nproc)
declare -A prev
snap() {
  for d in /proc/[0-9]*; do
    c=$(cat "$d/comm" 2>/dev/null) || continue
    case $c in ztop-*|postgres|traefik|java) ;; *) continue ;; esac
    s=$(awk '{print $14+$15}' "$d/stat" 2>/dev/null) || continue
    echo "${d#/proc/} $c $s"
  done
}
# cpu: total and idle jiffies of all CPUs
cpu() { awk '/^cpu /{t=0; for (i=2; i<=NF; i++) t+=$i; print t, $5+$6}' /proc/stat; }
read -r ptot pidle < <(cpu)
while read -r pid _ t; do prev[$pid]=$t; done < <(snap)
while sleep "$EVERY"; do
  declare -A sum=()
  while read -r pid c t; do
    d=$(( t - ${prev[$pid]:-$t} )); prev[$pid]=$t
    sum[$c]=$(( ${sum[$c]:-0} + d ))
  done < <(snap)
  read -r tot idle < <(cpu)
  dt=$(( tot - ptot )); di=$(( idle - pidle )); ptot=$tot; pidle=$idle
  (( dt > 0 )) || continue
  conns=$(runuser -u postgres -- psql -Atqc "select count(*) from pg_stat_activity" 2>/dev/null || echo -1)
  {
    printf '{"t": %s, "idle": %s, "pg_conns": %s, "cpu": {' "$(date +%s)" "$(( di * 100 / dt ))" "$conns"
    first=1
    for k in "${!sum[@]}"; do
      [[ $first == 1 ]] || printf ', '
      first=0
      # jiffies of the process / jiffies one CPU had in the same time
      printf '"%s": %s' "$k" "$(( sum[$k] * 100 * NCPU / dt ))"
    done
    printf '}}\n'
  } >> "$OUT"
  unset sum
done
