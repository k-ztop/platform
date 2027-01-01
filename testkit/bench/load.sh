#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-30
# Purpose: Benchmark suite: decision or event load in steps from a load machine to the target's entry point.

# One measurement series (README.md): open load at each step from a load machine to the tenant entry
# point of the target (port 443), the way PEPs outside the server reach it.
#   load.sh <label> decide <case> "<rates...>"     F1 decisions per second (requests/<case>.json)
#   load.sh <label> events <batch> "<rates...>"    F3 requests per second, <batch> events each
# Environment: TARGET (address dialled), ADDR (tenant host, e.g. default.ztop.example), ISSUER
# (subject token issuer of the requests, e.g. https://auth.ztop.example/realms/ztop), DUR (seconds,
# 30), WARM (seconds, 5), CONNS (64), HTTP1=1 (HTTP/1.1), PROCS (load processes sharing a step, 1),
# SESSIONS (session ids the decide requests take in turn, 50), STOP_P95 (ms, 1000: no further step
# after one whose p95 is above it, so an overload does not spill into the next measurement), GAP
# (seconds between steps, 20), BENCH (ztop-pch-bench binary).
# Needs the certificate of a PEP of the tenant (pep.crt, pep.key) and the CA of the entry point
# (ca.crt) in the working directory. One JSON line per step in results/<label>.jsonl.
set -euo pipefail
LABEL=${1:?label}; MODE=${2:?decide|events}; ARG=${3:?case or batch}; STEPS=${4:?rates}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
TARGET=${TARGET:?address dialled}; ADDR=${ADDR:?tenant host}; DUR=${DUR:-30}; WARM=${WARM:-5}; CONNS=${CONNS:-64}; PROCS=${PROCS:-1}
BENCH=${BENCH:-./ztop-pch-bench}
mkdir -p results
common=(-dial "$TARGET:443" -cert pep.crt -key pep.key -ca ca.crt -duration "${DUR}s" -warmup "${WARM}s" -connections "$CONNS" -json)
[[ ${HTTP1:-} == 1 ]] && common+=(-http1)
req=""
if [[ $MODE == decide ]]; then
  ISSUER=${ISSUER:?subject token issuer}
  req=$(mktemp)
  sed "s|__ISSUER__|$ISSUER|" "$HERE/requests/$ARG.json" > "$req"
fi
OUT=results/$LABEL.jsonl
for step in $STEPS; do
  start=$(date +%s)
  pids=(); files=()
  for _ in $(seq 1 "$PROCS"); do
    f=$(mktemp); files+=("$f")
    rate=$(python3 -c "print($step/$PROCS)")
    if [[ $MODE == decide ]]; then
      "$BENCH" decide "${common[@]}" -sessions "${SESSIONS:-50}" -url "https://$ADDR/pdp" -request "$req" -rate "$rate" > "$f" &
    else
      "$BENCH" events "${common[@]}" -url "https://$ADDR" -batch "$ARG" -rate "$rate" > "$f" &
    fi
    pids+=($!)
  done
  for p in "${pids[@]}"; do wait "$p" || true; done
  end=$(date +%s)
  python3 - "$LABEL" "$MODE" "$ARG" "$step" "$start" "$end" "${files[@]}" >> "$OUT" <<'PY'
import json, sys
label, mode, arg, step, start, end = sys.argv[1:7]
procs = []
for f in sys.argv[7:]:
    try:
        procs.append(json.load(open(f)))
    except Exception as e:
        procs.append({"error": str(e)})
print(json.dumps({"label": label, "mode": mode, "case": arg, "step": float(step), "start": int(start), "end": int(end), "procs": procs}, ensure_ascii=False))
PY
  rm -f "${files[@]}"
  p95=$(tail -1 "$OUT" | python3 -c "
import json, sys
d = json.load(sys.stdin); ps = [p for p in d['procs'] if 'result' in p]
r = lambda k: sum(p['result'].get(k, 0) for p in ps)
p95 = max((p['result']['latency_from_due_ms']['p95'] for p in ps), default=0)
errs = {}
for p in ps:
    for k, v in p['result']['errors'].items():
        errs[k] = errs.get(k, 0) + v
print(d['mode'], d['case'], 'step', d['step'], 'ok', r('ok'), '/', r('sent'), 'per second %.0f events %.0f' % (r('achieved_per_second'), r('events_per_second')),
      'p95 %.1f' % p95, 'errors', errs, 'no_context', r('no_context'), file=sys.stderr)
print(int(p95))")
  if (( p95 > ${STOP_P95:-1000} )); then echo "stop: p95 ${p95}ms" >&2; break; fi
  sleep "${GAP:-20}"
done
[[ -z $req ]] || rm -f "$req"
