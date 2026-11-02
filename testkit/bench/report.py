#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-30
# Purpose: Benchmark suite: one Markdown table from the load results, the target's CPU samples and the event store.

# report.py <sample.jsonl> <store.jsonl or -> <results.jsonl...>
#   sample.jsonl: sample.sh output of the target. store.jsonl: one store.sh line per step, in the
#   order of the results ("-" = none).
# Per step: sent, answered, errors, achieved rate, client latency p50/p95/p99 (ms, from the due
# time), decisions, decisions without context, CPU of the target's processes over the measured part,
# idle, decision events stored (and not stored), the PDP's latency_us mean and p95.
import json
import sys

samples = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8") if l.strip()]
dbs = [] if sys.argv[2] == "-" else [json.loads(l) for l in open(sys.argv[2], encoding="utf-8") if l.strip()]
rows = []
for f in sys.argv[3:]:
    rows += [json.loads(l) for l in open(f, encoding="utf-8") if l.strip()]

KEYS = ["traefik", "ztop-pdp", "ztop-pip", "ztop-events", "postgres", "java"]


def cpu(start, end):
    s = [x for x in samples if start <= x["t"] <= end]
    if not s:
        return {}, None
    out = {k: round(sum(x["cpu"].get(k, 0) for x in s) / len(s)) for k in KEYS}
    out["etc"] = round(sum(sum(v for k, v in x["cpu"].items() if k not in KEYS) for x in s) / len(s))
    return out, round(sum(x["idle"] for x in s) / len(s))


print("| 측정 | 경우 | 단계(초당) | 성공/보냄 | 오류 | 달성 초당 | p50 | p95 | p99 | 판단 | 문맥 없이 | CPU traefik / pdp / pip / events / pg / java / 기타 (%) | 유휴 | 저장된 판단 이벤트(손실) | latency_us 평균 / p95 |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
for i, d in enumerate(rows):
    ps = [p for p in d["procs"] if "result" in p]
    if not ps:
        continue
    warm = ps[0]["conditions"]["warmup_seconds"]
    ok = sum(p["result"]["ok"] for p in ps)
    sent = sum(p["result"]["sent"] for p in ps)
    errs = {}
    outs = {}
    for p in ps:
        for k, v in p["result"]["errors"].items():
            errs[k] = errs.get(k, 0) + v
        for k, v in (p["result"].get("outcomes") or {}).items():
            outs[k] = outs.get(k, 0) + v
    noctx = sum(p["result"].get("no_context", 0) for p in ps)
    rps = sum(p["result"]["achieved_per_second"] for p in ps)
    eps = sum(p["result"].get("events_per_second", 0) for p in ps)
    lat = [p["result"]["latency_from_due_ms"] for p in ps]
    q = {k: max(x[k] for x in lat) for k in ("p50", "p95", "p99")}
    c, idle = cpu(d["start"] + warm + 5, d["end"] - 2)
    cs = " / ".join(str(c.get(k, "-")) for k in KEYS + ["etc"]) if c else "-"
    db = dbs[i] if i < len(dbs) else None
    stored = "-"
    luse = "-"
    if db:
        if d["mode"] == "decide":
            # the window holds the warm-up too: compare with everything sent
            sent_all = int(d["step"] * (ps[0]["conditions"]["duration_seconds"] + warm)) - errs.get("client_overloaded", 0)
            stored = f"{db['decision_events']} ({max(0, sent_all - db['decision_events'])})"
            lu = db.get("latency_us") or {}
            if lu.get("mean") is not None:
                luse = f"{lu['mean'] / 1000:.2f} / {lu['p95'] / 1000:.2f} ms"
        else:
            stored = str(db["enforcement_events"])
    thr = f"{rps:.0f}" if d["mode"] == "decide" else f"{rps:.0f} 요청 / {eps:.0f} 이벤트"
    outs_s = ", ".join(f"{k or '빈 응답'} {v}" for k, v in sorted(outs.items())) or "-"
    errs_s = ", ".join(f"{k} {v}" for k, v in sorted(errs.items())) or "0"
    print(f"| {d['label']} | {d['case']} | {d['step']:.0f} | {ok}/{sent} | {errs_s} | {thr} | {q['p50']:.1f} | {q['p95']:.1f} | {q['p99']:.1f} | {outs_s} | {noctx if d['mode'] == 'decide' else '-'} | {cs} | {idle if idle is not None else '-'} | {stored} | {luse} |")
