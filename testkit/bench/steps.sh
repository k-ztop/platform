#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-30
# Purpose: Benchmark suite: one series of steps for several cases, with a pause after each case.

# steps.sh <label prefix> decide "<cases...>" "<rates...>"  |  steps.sh <label prefix> events "<batches...>" "<rates...>"
# The environment of load.sh; CASE_GAP (seconds after each case, 60) lets an overload settle.
set -uo pipefail
PREFIX=${1:?label prefix}; MODE=${2:?mode}; CASES=${3:?cases}; STEPS=${4:?rates}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
for c in $CASES; do
  "$HERE/load.sh" "$PREFIX-$c" "$MODE" "$c" "$STEPS"
  sleep "${CASE_GAP:-60}"
done
echo DONE
