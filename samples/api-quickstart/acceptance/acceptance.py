#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Purpose: K-ZTOP public demo acceptance check (standard library only).
#   Runs the scenarios of docs/acceptance-guide.md against your tenant: policy management,
#   decisions (permit, conditional permit, deny, step-up, error), error handling, tenant
#   isolation, publish/rollback and the rate limit, then writes a Markdown report.
#   Secrets come only from environment variables (see ../env.example). Nothing secret is printed.
#
#   python3 acceptance.py                      all scenarios, report in the current folder
#   python3 acceptance.py --skip-rate-limit    leave out the 429 check
#   python3 acceptance.py --out report.md      report file name
#   python3 acceptance.py --keep               do not take the acceptance policy out at the end

import argparse
import base64
import concurrent.futures
import datetime as dt
import json
import os
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

VERSION = "acceptance/1.0"
HERE = Path(__file__).resolve().parent
POLICY = "acceptance-rules"
ORGS = ["sandslab", "hunesion", "softcamp", "kisa", "tta", "daegu-univ", "kangnam-univ", "korea-univ"]


def env(name, default=None):
    v = os.environ.get(name, default)
    if v is None or v == "":
        sys.exit(f"환경 변수 {name} 를 넣으세요 (../env.example 참고)")
    return v


TENANT = env("ZTOP_TENANT")
TOKEN_URL = env("ZTOP_TOKEN_URL")
ADMIN_URL = env("ZTOP_ADMIN_URL").rstrip("/")
EVAL_URL = env("ZTOP_EVAL_URL")
EVAL_BASE = EVAL_URL.rsplit("/access/v1/evaluation", 1)[0]
POLICY_SET = env("ZTOP_POLICY_SET", "ztop-base")
WAIT = int(env("ZTOP_WAIT_SECONDS", "60"))


def other_tenant():
    o = os.environ.get("ZTOP_OTHER_TENANT")
    if o:
        return o
    return next(t for t in ORGS if t != TENANT)


def swap_tenant(url, other):
    """https://kisa-admin.kztop.kr -> https://tta-admin.kztop.kr (host prefix only)."""
    u = urllib.parse.urlsplit(url)
    host = u.hostname
    if host.startswith(TENANT + "-"):
        host = other + host[len(TENANT):]
    elif host.startswith(TENANT + "."):
        host = other + host[len(TENANT):]
    else:
        return None
    netloc = host + (f":{u.port}" if u.port else "")
    return urllib.parse.urlunsplit((u.scheme, netloc, u.path, u.query, u.fragment))


def tls(with_client_cert=False):
    ctx = ssl.create_default_context()  # system CAs
    if os.environ.get("ZTOP_CA_FILE"):  # trusted in addition to them
        ctx.load_verify_locations(cafile=os.environ["ZTOP_CA_FILE"])
    if with_client_cert:
        ctx.load_cert_chain(env("ZTOP_PEP_CERT"), env("ZTOP_PEP_KEY"))
    return ctx


MGMT_TLS = tls()
EVAL_TLS = tls(with_client_cert=True)


class R:
    def __init__(self, status, body=b"", headers=None, error=""):
        self.status, self.body, self.headers, self.error = status, body, headers or {}, error

    def json(self):
        try:
            return json.loads(self.body or b"null")
        except ValueError:
            return None

    def text(self):
        return self.body.decode(errors="replace").strip()

    def code(self):
        """Problem code from an RFC 9457 type URL."""
        j = self.json()
        if isinstance(j, dict) and isinstance(j.get("type"), str):
            return j["type"].rsplit("/", 1)[-1].removesuffix(".md")
        return ""


def http(method, url, body=None, headers=None, ctx=MGMT_TLS, raw=None):
    h = {"Accept": "application/json", **(headers or {})}
    data = None
    if raw is not None:
        data = raw
        h.setdefault("Content-Type", "application/json")
    elif body is not None:
        data = json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=20) as r:
            return R(r.status, r.read(), {k.lower(): v for k, v in r.headers.items()})
    except urllib.error.HTTPError as e:
        return R(e.code, e.read(), {k.lower(): v for k, v in e.headers.items()})
    except (urllib.error.URLError, ssl.SSLError, socket.error) as e:
        return R(None, error=f"{type(e).__name__}: {getattr(e, 'reason', e)}")


# ------------------------------------------------------------------ results
RESULTS = []


def record(sid, cat, title, expect, actual, ok, skip=False):
    res = "SKIP" if skip else ("PASS" if ok else "FAIL")
    RESULTS.append({"id": sid, "cat": cat, "title": title, "expect": expect, "actual": actual, "result": res})
    print(f"  {sid:<5} {res:<4}  {title}  — {actual}")


def short(d):
    """decision summary: true/permit/ALLOW_POLICY"""
    if not isinstance(d, dict) or "decision" not in d:
        return "결정 아님"
    c = d.get("context") or {}
    obl = ",".join(o.get("type", "") for o in c.get("obligations") or [])
    s = f"{str(d['decision']).lower()}/{c.get('result', '')}/{','.join(c.get('reason_codes') or [])}"
    return s + (f" 의무 {obl}" if obl else "")


# ------------------------------------------------------------------ clients
def token(secret=None):
    cid = env("ZTOP_CLIENT_ID")
    basic = base64.b64encode(f"{cid}:{secret or env('ZTOP_CLIENT_SECRET')}".encode()).decode()
    return http("POST", TOKEN_URL, raw=urllib.parse.urlencode({"grant_type": "client_credentials"}).encode(),
                headers={"Authorization": f"Basic {basic}", "Content-Type": "application/x-www-form-urlencoded"})


class Mgmt:
    def __init__(self, tok, base=ADMIN_URL):
        self.h = {"Authorization": f"Bearer {tok}"} if tok else {}
        self.base = base

    def call(self, method, path, body=None, raw=None):
        return http(method, self.base + path, body, self.h, raw=raw)


def evaluate(req, path="/access/v1/evaluation", ctx=EVAL_TLS, base=EVAL_BASE, raw=None):
    return http("POST", base + path, req, ctx=ctx, raw=raw)


def subj(uid, groups=(), acr="loa1"):
    p = {"groups": list(groups)}
    if acr:
        p["acr"] = acr
    return {"type": "user", "id": uid, "properties": p}


def areq(uid, groups, rid, action, acr="loa1", rprops=None, ctx=None):
    r = {"subject": subj(uid, groups, acr), "resource": {"type": "document", "id": rid}, "action": {"name": action}}
    if rprops:
        r["resource"]["properties"] = rprops
    if ctx:
        r["context"] = ctx
    return r


def policy_resource():
    return {"apiVersion": "kr.ztop/v1", "kind": "Policy",
            "metadata": {"tenant_id": TENANT, "name": POLICY, "labels": {"purpose": "acceptance"}},
            "spec": {"engine": "opa", "language": "rego",
                     "source": {"inline": (HERE / "acceptance-rules.rego").read_text(encoding="utf-8")}}}


def set_resource(cur, add):
    spec = dict(cur["spec"])
    spec["policies"] = [p for p in spec["policies"] if p != POLICY] + ([POLICY] if add else [])
    return {"apiVersion": "kr.ztop/v1", "kind": "PolicySet",
            "metadata": {"tenant_id": TENANT, "name": cur["metadata"]["name"], "version": cur["metadata"]["version"]},
            "spec": spec}


# Decision scenarios after publish: id, title, request, expected (decision, result, reason, obligation)
DECISIONS = [
    ("E-01", "읽기 허용 (기본 정책)", areq("kim", ["staff"], "/acceptance/docs/notice", "read"),
     (True, "permit", "ALLOW_POLICY", None)),
    ("E-02", "의무를 붙인 허용 (approvers 결재 + watermark)",
     areq("lee", ["staff", "approvers"], "/acceptance/docs/expense-001", "approve"),
     (True, "permit_conditional", "ALLOW_POLICY", "watermark")),
    ("E-03", "정책 없음 거부 (staff 결재)", areq("kim", ["staff"], "/acceptance/docs/expense-001", "approve"),
     (False, "deny", "DENY_NO_POLICY", None)),
    ("E-04", "정책 거부 우선 (interns의 private 읽기)", areq("intern1", ["interns"], "/acceptance/private/salary", "read"),
     (False, "deny", "DENY_ACCEPTANCE_PRIVATE", None)),
    ("E-05", "추가 인증 - 정책 모델 (acr 없음)", areq("kim", ["staff"], "/acceptance/docs/notice", "read", acr=None),
     (False, "pending", "STEP_UP_REQUIRED", "step_up")),
    ("E-06", "추가 인증 - 정책 (loa1 삭제)", areq("kim", ["staff"], "/acceptance/docs/old", "delete"),
     (False, "pending", "STEP_UP_REQUIRED", "step_up")),
    ("E-07", "추가 인증 뒤 허용 (loa2 삭제)", areq("kim", ["staff"], "/acceptance/docs/old", "delete", acr="loa2"),
     (True, "permit", "ALLOW_POLICY", None)),
    ("E-08", "등급 조건 (S 등급, 공개 데모에 기기 정보 없음)",
     areq("kim", ["staff"], "/acceptance/docs/s1", "read", acr="loa2", rprops={"n2sf_grade": "S"}),
     (False, "deny", "DENY_DEVICE", None)),
]


def check_decision(d, exp):
    if not isinstance(d, dict) or "decision" not in d:
        return False
    c = d.get("context") or {}
    want_dec, want_res, want_reason, want_obl = exp
    ok = d["decision"] is want_dec and c.get("result") == want_res and want_reason in (c.get("reason_codes") or [])
    if want_obl:
        ok = ok and any(o.get("type") == want_obl for o in c.get("obligations") or [])
    for k in ("decision_id", "policy_revision"):
        ok = ok and bool(c.get(k))
    return ok


def wait_for(pred, seconds):
    t0 = time.time()
    while time.time() - t0 < seconds:
        if pred():
            return time.time() - t0
        time.sleep(2)
    return None


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser(description="K-ZTOP 공개 데모 검수 시나리오")
    ap.add_argument("--skip-rate-limit", action="store_true", help="429 확인(L-01)을 빼기")
    ap.add_argument("--keep", action="store_true", help="끝나고 검수 정책을 빼지 않기")
    ap.add_argument("--out", help="보고서 파일 (기본: acceptance-report-<테넌트>-<시각>.md)")
    a = ap.parse_args()
    started = dt.datetime.now(dt.timezone.utc)
    print(f"K-ZTOP 검수 {VERSION} - 테넌트 {TENANT}, {started:%Y-%m-%d %H:%M:%S} UTC")

    # ---- M: policy management
    print("\n== 정책 관리 API")
    r = token()
    tok = r.json().get("access_token") if r.status == 200 and isinstance(r.json(), dict) else None
    record("M-01", "정책 관리", "토큰 발급", "200, access_token", f"HTTP {r.status}" + (f" expires_in {r.json().get('expires_in')}" if tok else f" {r.error}"), bool(tok))
    if not tok:
        return finish(a, started, None)
    r = token(secret="wrong-secret-for-acceptance")
    err = (r.json() or {}).get("error", "") if isinstance(r.json(), dict) else ""
    record("M-02", "오류", "틀린 비밀 값으로 토큰 발급", "401, OAuth 오류", f"HTTP {r.status} {err}", r.status == 401 and bool(err))

    m = Mgmt(tok)
    about = m.call("GET", "/mgmt/v1/about")
    server_version = (about.json() or {}).get("version", "") if about.status == 200 else f"(about HTTP {about.status})"

    r = m.call("GET", f"/mgmt/v1/policy-sets/{POLICY_SET}")
    cur = r.json() if r.status == 200 else None
    record("M-03", "정책 관리", f"정책 세트 {POLICY_SET} 조회 (Get)", "200, metadata.version",
           f"HTTP {r.status}" + (f" version {cur['metadata']['version']} {cur['status'].get('phase')}" if cur else ""), bool(cur))
    if not cur:
        return finish(a, started, server_version)
    before = cur
    before_published = cur.get("status", {}).get("phase") == "Published" and \
        cur.get("status", {}).get("observed_version") == cur["metadata"]["version"]

    r = Mgmt(None).call("GET", "/mgmt/v1/policies")
    record("M-04", "오류", "토큰 없이 관리 API", "401 unauthenticated", f"HTTP {r.status} {r.code()}", r.status == 401 and r.code() == "unauthenticated")
    r = m.call("GET", "/mgmt/v1/peps")
    # 공개 데모처럼 정책 경로만 여는 곳에서는 게이트웨이가 먼저 막아 RFC 9457 본문이 없는 403이 온다. 어느 쪽이든 막힌 것이다.
    c = r.code() or ("(게이트웨이 차단)" if r.status == 403 else "")
    record("M-05", "오류", "권한 없는 종류(Pep) 조회", "403 forbidden 또는 게이트웨이 403", f"HTTP {r.status} {c}",
           r.status == 403 and c in ("forbidden", "(게이트웨이 차단)"))
    r = m.call("GET", "/mgmt/v1/policies?page_size=1")
    lst = r.json() if r.status == 200 else None
    record("M-06", "정책 관리", "정책 목록 (List, page_size=1)", "200, items 1개 이하",
           f"HTTP {r.status}" + (f" items {len(lst.get('items', []))}" if lst else ""), bool(lst) and len(lst.get("items", [])) <= 1)

    pol = policy_resource()
    r = m.call("POST", "/mgmt/v1:validate", {"resources": [pol]})
    v = r.json() if r.status == 200 else None
    record("M-07", "정책 관리", "검증 통과 (Validate)", "200, valid true", f"HTTP {r.status} valid {v.get('valid') if v else '-'}", bool(v) and v.get("valid") is True)
    bad = json.loads(json.dumps(pol))
    bad["metadata"]["name"] = "acceptance-bad"
    bad["spec"]["source"]["inline"] = "package acceptance.bad\n\ndecision := {\"allow\": true if {\n"
    r = m.call("POST", "/mgmt/v1:validate", {"resources": [bad]})
    v = r.json() if r.status == 200 else None
    codes = [i.get("code") for res in (v or {}).get("results", []) for i in res.get("issues", [])]
    record("M-08", "정책 관리", "검증 실패를 200으로 알림 (Rego 문법 오류)", "200, valid false, rego_parse",
           f"HTTP {r.status} valid {v.get('valid') if v else '-'} {','.join(sorted(set(codes)))}", bool(v) and v.get("valid") is False and "rego_parse" in codes)

    draft_set = {"policies": [p for p in cur["spec"]["policies"] if p != POLICY] + [POLICY], "combining": cur["spec"]["combining"]}
    r = m.call("POST", "/mgmt/v1:simulate", {"policy_set": POLICY_SET,
               "draft": {"policy_set": draft_set, "policies": [{"name": POLICY, "spec": pol["spec"]}]},
               "requests": [DECISIONS[1][2], DECISIONS[3][2], DECISIONS[4][2]]})
    sres = (r.json() or {}).get("results", []) if r.status == 200 else []
    ok = len(sres) == 3 and all(check_decision(x, DECISIONS[i][3]) for x, i in zip(sres, (1, 3, 4)))
    record("M-09", "정책 관리", "초안 미리보기 (Simulate draft, 정책 모델 단계 포함)", "200, E-02·E-04·E-05와 같은 결과",
           f"HTTP {r.status} " + " | ".join(short(x) for x in sres), ok)

    # baseline revision
    r0 = evaluate(DECISIONS[0][2])
    rev0 = ((r0.json() or {}).get("context") or {}).get("policy_revision") if r0.status == 200 else None

    # stale version and tenant mismatch
    stale = set_resource(cur, add=True)
    stale["metadata"].pop("version")
    r = m.call("POST", "/mgmt/v1:apply", {"resources": [stale]})
    record("M-10", "오류", "판 번호 없이 기존 정책 세트 적용", "409 version_conflict", f"HTTP {r.status} {r.code()}", r.status == 409 and r.code() == "version_conflict")
    other = other_tenant()
    mis = json.loads(json.dumps(pol))
    mis["metadata"]["tenant_id"] = other
    r = m.call("POST", "/mgmt/v1:apply", {"resources": [mis]})
    record("X-01", "격리", f"다른 테넌트 이름({other})으로 적용", "403 tenant_mismatch", f"HTTP {r.status} {r.code()}", r.status == 403 and r.code() == "tenant_mismatch")

    # apply policy + set
    existing = m.call("GET", f"/mgmt/v1/policies/{POLICY}")
    if existing.status == 200:
        pol["metadata"]["version"] = existing.json()["metadata"]["version"]
    r = m.call("POST", "/mgmt/v1:apply", {"resources": [pol, set_resource(cur, add=True)]})
    res = (r.json() or {}).get("results", []) if r.status == 200 else []
    set_ver = next((x["version"] for x in res if x.get("kind") == "PolicySet"), None)
    record("M-11", "정책 관리", "정책 + 정책 세트 적용 (Apply)", "200, results 2개",
           f"HTTP {r.status} " + ", ".join(f"{x['kind']} v{x['version']} {x.get('phase')}" for x in res) + (f" {r.code()}" if r.status != 200 else ""),
           r.status == 200 and len(res) == 2 and set_ver is not None)
    if set_ver is None:
        return finish(a, started, server_version, cleanup=lambda: cleanup(m, a))

    # apply checks the policy like validate; combining takes the spec values; a policy in use is not deleted
    r = m.call("POST", "/mgmt/v1:apply", {"resources": [bad]})
    ecodes = [e.get("code") for e in (r.json() or {}).get("errors", [])] if isinstance(r.json(), dict) else []
    record("M-14", "오류", "Rego 문법 오류 정책 적용", "422 validation_failed, rego_parse, 저장 안 됨",
           f"HTTP {r.status} {r.code()} {','.join(sorted(set(ecodes)))}",
           r.status == 422 and r.code() == "validation_failed" and "rego_parse" in ecodes
           and m.call("GET", "/mgmt/v1/policies/acceptance-bad").status == 404)
    badset = {"apiVersion": "kr.ztop/v1", "kind": "PolicySet", "metadata": {"tenant_id": TENANT, "name": "acceptance-set"},
              "spec": {"policies": [POLICY], "combining": "majority"}}
    r = m.call("POST", "/mgmt/v1:validate", {"resources": [badset]})
    v = r.json() if r.status == 200 else None
    paths = [i.get("path") for res in (v or {}).get("results", []) for i in res.get("issues", [])]
    record("M-15", "오류", "정책 세트 combining 허용 값 밖 (majority) 검증", "200, valid false, /spec/combining",
           f"HTTP {r.status} valid {v.get('valid') if v else '-'}", bool(v) and v.get("valid") is False and "/resources/0/spec/combining" in paths)
    r = m.call("DELETE", f"/mgmt/v1/policies/{POLICY}")
    epath = ((r.json() or {}).get("errors") or [{}])[0].get("path") if isinstance(r.json(), dict) else None
    record("M-16", "오류", "정책 세트가 쓰는 정책 삭제", "409 in_use, errors[].path 정책 세트",
           f"HTTP {r.status} {r.code()} {epath or ''}", r.status == 409 and r.code() == "in_use" and epath == f"/policy-sets/{POLICY_SET}")

    r = m.call("POST", "/mgmt/v1:publish", {"policy_set": POLICY_SET, "version": set_ver})
    p = r.json() if r.status == 200 else {}
    record("M-12", "정책 관리", "게시 (Publish)", "200, Published, bundle_revision",
           f"HTTP {r.status} {p.get('phase', r.code())} {p.get('bundle_revision', '')}", r.status == 200 and p.get("phase") == "Published")
    r = m.call("POST", "/mgmt/v1:publish", {"policy_set": POLICY_SET, "version": set_ver + 100})
    record("M-13", "오류", "없는 판 게시", "404 not_found", f"HTTP {r.status} {r.code()}", r.status == 404 and r.code() == "not_found")

    # ---- P-01: published policy reaches the PDP
    print("\n== 게시 반영")

    def applied():
        x = evaluate(DECISIONS[1][2])
        return x.status == 200 and check_decision(x.json(), DECISIONS[1][3])
    took = wait_for(applied, WAIT)
    r1 = evaluate(DECISIONS[0][2])
    rev1 = ((r1.json() or {}).get("context") or {}).get("policy_revision") if r1.status == 200 else None
    record("P-01", "게시 반영", f"게시가 판단에 반영됨 ({WAIT}초 안)", "정책 결과가 나옴, policy_revision 바뀜",
           (f"{took:.0f}초, " if took is not None else "반영 안 됨, ") + f"{rev0} → {rev1}", took is not None and rev0 != rev1)

    # ---- E: decisions
    print("\n== 판단 API")
    for sid, title, req, exp in DECISIONS:
        r = evaluate(req)
        d = r.json() if r.status == 200 else None
        record(sid, "판단", title, "/".join(str(x).lower() if isinstance(x, bool) else str(x) for x in exp if x), f"HTTP {r.status} {short(d) if d else r.text()[:80]}", r.status == 200 and check_decision(d, exp))

    multi = {"subject": subj("kim", ["staff"]), "evaluations": [
        {"resource": {"type": "document", "id": "/acceptance/docs/notice"}, "action": {"name": "read"}},
        {"resource": {"type": "document", "id": "/acceptance/docs/x"}, "action": {"name": "approve"}},
        {"resource": {"type": "document", "id": "/acceptance/docs/y"}, "action": {"name": "read"}}]}
    r = evaluate(multi, "/access/v1/evaluations")
    ev = (r.json() or {}).get("evaluations", []) if r.status == 200 else []
    record("E-09", "판단", "다건 판단 execute_all (3건)", "3건, 허용·거부·허용",
           f"HTTP {r.status} " + " | ".join(short(x) for x in ev), [x.get("decision") for x in ev] == [True, False, True])
    r = evaluate({**multi, "options": {"evaluations_semantic": "deny_on_first_deny"}}, "/access/v1/evaluations")
    ev = (r.json() or {}).get("evaluations", []) if r.status == 200 else []
    record("E-10", "판단", "다건 판단 deny_on_first_deny", "첫 거부에서 멈춤 (2건)",
           f"HTTP {r.status} {len(ev)}건", [x.get("decision") for x in ev] == [True, False])
    r = http("GET", EVAL_BASE + "/.well-known/authzen-configuration", ctx=MGMT_TLS)
    cfg = r.json() if r.status == 200 else {}
    record("E-11", "판단", "메타데이터 (authzen-configuration)", "200, access_evaluation_endpoint",
           f"HTTP {r.status} {cfg.get('access_evaluation_endpoint', '')}", bool(cfg.get("access_evaluation_endpoint")))
    r = http("GET", EVAL_BASE + "/.well-known/jwks.json", ctx=MGMT_TLS)
    keys = (r.json() or {}).get("keys", []) if r.status == 200 else []
    record("E-12", "판단", "결정 토큰 키 (jwks.json)", "200, keys 1개 이상",
           f"HTTP {r.status} keys {len(keys)} " + ",".join(k.get("alg", "") for k in keys), len(keys) > 0)

    # ---- R: errors on the decision API
    print("\n== 판단 API 오류")
    r = evaluate(None, raw=b'{"subject":')
    record("R-01", "오류", "JSON 형식 오류", "400 (문자열 본문)", f"HTTP {r.status} {r.text()[:60]}", r.status == 400)
    req = dict(DECISIONS[0][2])
    req.pop("action")
    r = evaluate(req)
    record("R-02", "오류", "필수 필드(action) 빠짐", "400", f"HTTP {r.status} {r.text()[:60]}", r.status == 400)
    r = evaluate(DECISIONS[0][2], ctx=tls(False))
    record("R-03", "오류", "클라이언트 인증서 없음", "401", f"HTTP {r.status} {r.text()[:60] or r.error}", r.status == 401)
    r = evaluate({**DECISIONS[0][2], "context": {"pep_id": "not-my-pep"}})
    record("R-04", "오류", "context.pep_id가 인증서와 다름", "403", f"HTTP {r.status} {r.text()[:60]}", r.status == 403)

    # ---- X: isolation
    print("\n== 테넌트 격리")
    oadmin = swap_tenant(ADMIN_URL, other)
    if oadmin:
        r = Mgmt(tok, oadmin).call("GET", f"/mgmt/v1/policy-sets/{POLICY_SET}")
        record("X-02", "격리", f"내 토큰으로 다른 기관({other}) 관리 API", "401 또는 403",
               f"HTTP {r.status} {r.code() or r.error}", r.status in (401, 403))
    else:
        record("X-02", "격리", "내 토큰으로 다른 기관 관리 API", "401 또는 403", "주소에서 기관 이름을 찾지 못함", False, skip=True)
    oeval = swap_tenant(EVAL_BASE, other)
    if oeval:
        r = evaluate(DECISIONS[0][2], base=oeval)
        record("X-03", "격리", f"내 인증서로 다른 기관({other}) 판단 API", "TLS 거절 또는 401·403",
               f"HTTP {r.status}" if r.status else f"연결 거절 ({r.error[:60]})", r.status in (None, 401, 403))
    else:
        record("X-03", "격리", "내 인증서로 다른 기관 판단 API", "TLS 거절 또는 401·403", "주소에서 기관 이름을 찾지 못함", False, skip=True)

    # ---- P-02: rollback
    print("\n== 롤백")
    if before_published:
        r = m.call("POST", "/mgmt/v1:publish", {"policy_set": POLICY_SET, "version": before["metadata"]["version"]})
        ok = r.status == 200

        def rolled():
            x = evaluate(DECISIONS[1][2])
            return x.status == 200 and (x.json() or {}).get("decision") is False
        took = wait_for(rolled, WAIT) if ok else None
        record("P-02", "게시 반영", f"롤백 (이전 판 {before['metadata']['version']} 게시)", "200, E-02가 거부로 돌아감",
               f"HTTP {r.status} " + (f"{took:.0f}초" if took is not None else "돌아가지 않음"), ok and took is not None)
    else:
        record("P-02", "게시 반영", "롤백", "200, E-02가 거부로 돌아감", "시작할 때 정책 세트가 게시 상태가 아니라 건너뜀", False, skip=True)

    return finish(a, started, server_version, cleanup=lambda: cleanup(m, a))


def rate_limit():
    print("\n== 요청 한도")
    with concurrent.futures.ThreadPoolExecutor(20) as ex:
        rs = list(ex.map(lambda _: evaluate(DECISIONS[0][2]), range(40)))
    n429 = [x for x in rs if x.status == 429]
    ra = n429[0].headers.get("retry-after") if n429 else None
    record("L-01", "요청 한도", "동시 20개로 40건 판단", "일부 429 + Retry-After",
           f"200 {sum(1 for x in rs if x.status == 200)}건, 429 {len(n429)}건, Retry-After {ra}", bool(n429) and ra is not None)
    time.sleep(2)


def cleanup(m, a):
    if a.keep:
        print(f"\n(--keep) 검수 정책 {POLICY}를 남겨 둡니다")
        return
    print("\n== 정리")
    r = m.call("GET", f"/mgmt/v1/policy-sets/{POLICY_SET}")
    if r.status != 200:
        print(f"  정책 세트 조회 HTTP {r.status} - 손으로 정리하세요")
        return
    cur = r.json()
    if POLICY in cur["spec"]["policies"]:
        r = m.call("POST", "/mgmt/v1:apply", {"resources": [set_resource(cur, add=False)]})
        ver = next((x["version"] for x in (r.json() or {}).get("results", [])), None) if r.status == 200 else None
        if ver is None:
            print(f"  정책 세트에서 빼기 HTTP {r.status} - 손으로 정리하세요")
            return
        r = m.call("POST", "/mgmt/v1:publish", {"policy_set": POLICY_SET, "version": ver})
        print(f"  {POLICY}를 정책 세트에서 빼고 게시: HTTP {r.status}")
    elif cur.get("status", {}).get("observed_version") != cur["metadata"]["version"] or cur.get("status", {}).get("phase") != "Published":
        r = m.call("POST", "/mgmt/v1:publish", {"policy_set": POLICY_SET, "version": cur["metadata"]["version"]})
        print(f"  정책 세트 지금 판 다시 게시: HTTP {r.status}")
    r = m.call("DELETE", f"/mgmt/v1/policies/{POLICY}")
    print(f"  정책 {POLICY} 삭제: HTTP {r.status}")


def finish(a, started, server_version, cleanup=None):
    if cleanup:
        cleanup()
    if not a.skip_rate_limit:
        rate_limit()
    else:
        record("L-01", "요청 한도", "동시 20개로 40건 판단", "일부 429 + Retry-After", "--skip-rate-limit", False, skip=True)
    ended = dt.datetime.now(dt.timezone.utc)
    n = {k: sum(1 for x in RESULTS if x["result"] == k) for k in ("PASS", "FAIL", "SKIP")}
    kst = dt.timezone(dt.timedelta(hours=9))
    out = Path(a.out or f"acceptance-report-{TENANT}-{started.astimezone(kst):%Y%m%d-%H%M}.md")
    lines = [
        f"# K-ZTOP 공개 데모 검수 결과 - {TENANT}", "",
        "| 항목 | 값 |", "|---|---|",
        f"| 기관 (테넌트) | `{TENANT}` |",
        f"| 시각 | {started.astimezone(kst):%Y-%m-%d %H:%M:%S} ~ {ended.astimezone(kst):%H:%M:%S} (KST) |",
        f"| 정책 관리 API | `{ADMIN_URL}` |",
        f"| 판단 API | `{EVAL_URL}` |",
        f"| 서버 판 | `{server_version or '-'}` |",
        f"| 검수 도구 | `{VERSION}` (`samples/api-quickstart/acceptance/acceptance.py`) |",
        f"| 결과 | **PASS {n['PASS']} / FAIL {n['FAIL']} / SKIP {n['SKIP']}** (전체 {len(RESULTS)}) |",
        "", "## 시나리오별 결과", "",
        "| ID | 분류 | 시나리오 | 기대 | 실제 | 결과 |", "|---|---|---|---|---|---|",
    ]
    for x in RESULTS:
        act = x["actual"].replace("|", "\\|")
        lines.append(f"| {x['id']} | {x['cat']} | {x['title']} | {x['expect']} | {act} | {x['result']} |")
    lines += ["", "## 기관 연동 확인 (기관이 적음)", "",
              "| 항목 | 내용 |", "|---|---|",
              "| 연동한 PEP·앱 | |", "| 쓴 언어·SDK | |", "| 기관 정책 (이름·요약) | |",
              "| 기관 시나리오 결과 (허용·거부·추가 인증 각 1건 이상) | |", "| 발견한 문제·문의 (`X-Request-ID`·`decision_id`) | |", ""]
    out.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    print(f"\n결과: PASS {n['PASS']} / FAIL {n['FAIL']} / SKIP {n['SKIP']} (테넌트 {TENANT})")
    print(f"보고서: {out}")
    return 0 if n["FAIL"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
