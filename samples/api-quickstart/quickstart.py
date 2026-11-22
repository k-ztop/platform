#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Purpose: K-ZTOP public demo API quickstart in Python (standard library only).
#   1) token  2) apply a policy  3) validate and publish  4) ask for decisions  5) compare
# Secrets come only from environment variables (see env.example). Nothing secret is printed.
#
#   python3 quickstart.py            run steps 1-5
#   python3 quickstart.py --cleanup  take the quickstart policy out again (and publish)

import base64
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
POLICY = "quickstart-rules"


def env(name, default=None):
    v = os.environ.get(name, default)
    if v is None or v == "":
        sys.exit(f"환경 변수 {name} 를 넣으세요 (env.example 참고)")
    return v


# values from the access information you received (see env.example)
TENANT = env("ZTOP_TENANT")
TOKEN_URL = env("ZTOP_TOKEN_URL")
ADMIN_URL = env("ZTOP_ADMIN_URL").rstrip("/")
EVAL_URL = env("ZTOP_EVAL_URL")
POLICY_SET = env("ZTOP_POLICY_SET", "ztop-base")
WAIT = int(env("ZTOP_WAIT_SECONDS", "60"))


def tls(with_client_cert=False):
    ctx = ssl.create_default_context()  # system CAs
    if os.environ.get("ZTOP_CA_FILE"):  # trusted in addition to them
        ctx.load_verify_locations(cafile=os.environ["ZTOP_CA_FILE"])
    if with_client_cert and os.environ.get("ZTOP_PEP_CERT"):
        ctx.load_cert_chain(os.environ["ZTOP_PEP_CERT"], env("ZTOP_PEP_KEY"))
    return ctx


MGMT_TLS = tls()
EVAL_TLS = tls(with_client_cert=True)


class HTTPResult:
    def __init__(self, status, body, ctype):
        self.status, self.body, self.ctype = status, body, ctype

    def json(self):
        return json.loads(self.body or b"null")


def http(method, url, body=None, headers=None, ctx=MGMT_TLS):
    data = None
    h = {"Accept": "application/json", **(headers or {})}
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        h.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=20) as r:
            return HTTPResult(r.status, r.read(), r.headers.get("Content-Type", ""))
    except urllib.error.HTTPError as e:
        return HTTPResult(e.code, e.read(), e.headers.get("Content-Type", ""))


def problem(r):
    """Short text of an RFC 9457 problem (or the raw body)."""
    try:
        p = r.json()
        lines = [f"{p.get('title', '')}: {p.get('detail', '')}"]
        lines += [f"- {e.get('path')} {e.get('code')}: {e.get('message')}" for e in p.get("errors", [])]
        return "\n  ".join(lines)
    except (ValueError, AttributeError):
        return r.body.decode(errors="replace")[:300]


def fail(msg, r=None):
    if r is not None:
        print("  " + problem(r), file=sys.stderr)
    sys.exit(f"실패: {msg}")


def step(msg):
    print(f"\n== {msg}")


# ---------------------------------------------------------------- 1) token
def get_token():
    step("1) 토큰 발급 (OAuth 2.0 client credentials)")
    basic = base64.b64encode(f"{env('ZTOP_CLIENT_ID')}:{env('ZTOP_CLIENT_SECRET')}".encode()).decode()
    r = http("POST", TOKEN_URL, urllib.parse.urlencode({"grant_type": "client_credentials"}).encode(),
             {"Authorization": f"Basic {basic}", "Content-Type": "application/x-www-form-urlencoded"})
    if r.status != 200:
        fail(f"토큰 발급 HTTP {r.status} ({TOKEN_URL})", r)
    t = r.json()
    print(f"  받음: 유효 {t.get('expires_in')}초")
    return t["access_token"]


class Mgmt:
    def __init__(self, token):
        self.h = {"Authorization": f"Bearer {token}"}

    def call(self, method, path, body=None):
        return http(method, ADMIN_URL + path, body, self.h)

    def policy_set(self, add):
        r = self.call("GET", f"/mgmt/v1/policy-sets/{POLICY_SET}")
        if r.status != 200:
            fail(f"정책 세트 {POLICY_SET} 조회 HTTP {r.status}", r)
        cur = r.json()
        spec = dict(cur["spec"])
        spec["policies"] = [p for p in spec["policies"] if p != POLICY] + ([POLICY] if add else [])
        return {"apiVersion": "kr.ztop/v1", "kind": "PolicySet",
                "metadata": {"tenant_id": TENANT, "name": cur["metadata"]["name"],
                             "version": cur["metadata"]["version"]}, "spec": spec}

    def version_of(self, kind, name):
        """Current metadata.version, or None when it does not exist yet (optimistic lock on change)."""
        r = self.call("GET", f"/mgmt/v1/{kind}/{name}")
        if r.status == 404:
            return None
        if r.status != 200:
            fail(f"{kind}/{name} 조회 HTTP {r.status}", r)
        return r.json()["metadata"]["version"]

    def apply(self, resources):
        r = self.call("POST", "/mgmt/v1:apply", {"resources": resources})
        if r.status != 200:
            fail(f"적용 HTTP {r.status}", r)
        return r.json()["results"]

    def publish(self, version):
        r = self.call("POST", "/mgmt/v1:publish", {"policy_set": POLICY_SET, "version": version})
        if r.status == 202:
            fail("게시가 결재를 기다립니다(approval_required). 데모 운영 쪽에 문의하세요.")
        if r.status != 200:
            fail(f"게시 HTTP {r.status}", r)
        print(f"  게시됨: {r.json().get('bundle_revision')}")


def evaluate(name):
    body = (HERE / "requests" / f"{name}.json").read_bytes()
    return http("POST", EVAL_URL, body, {"X-Request-ID": f"quickstart-{name}-{os.getpid()}"}, ctx=EVAL_TLS)


def expected():
    for line in (HERE / "expected.tsv").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            name, want, code, *_ = line.split("\t")
            yield name, want == "true", code


def main():
    m = Mgmt(get_token())

    if "--cleanup" in sys.argv:
        step(f"정리: {POLICY} 를 {POLICY_SET} 에서 빼고 게시")
        res = m.apply([m.policy_set(add=False)])
        m.publish(res[0]["version"])
        r = m.call("DELETE", f"/mgmt/v1/policies/{POLICY}")
        if r.status not in (204, 404):
            fail(f"삭제 HTTP {r.status}", r)
        print(f"  정책 {POLICY} 삭제 (HTTP {r.status})")
        return 0

    step("2) 기본 정책 등록 (POST /mgmt/v1:apply, Policy + PolicySet)")
    meta = {"tenant_id": TENANT, "name": POLICY}
    pver = m.version_of("policies", POLICY)
    if pver is not None:
        meta["version"] = pver
    resources = [
        {"apiVersion": "kr.ztop/v1", "kind": "Policy", "metadata": meta,
         "spec": {"engine": "opa", "language": "rego",
                  "source": {"inline": (HERE / "policy" / "quickstart-rules.rego").read_text(encoding="utf-8")}}},
        m.policy_set(add=True),
    ]
    results = m.apply(resources)
    for x in results:
        print(f"  {x['kind']} {x['name']} 판 {x['version']} {x.get('phase', '')}")
    version = next(x["version"] for x in results if x["kind"] == "PolicySet")

    step("3) 검증 (POST /mgmt/v1:validate) 과 게시 (POST /mgmt/v1:publish)")
    r = m.call("POST", "/mgmt/v1:validate", {"resources": resources})
    if r.status != 200:
        fail(f"검증 HTTP {r.status}", r)
    v = r.json()
    if not v.get("valid"):
        for res in v.get("results", []):
            for i in res.get("issues", []):
                print(f"  {i.get('path')} {i.get('code')}: {i.get('message')}", file=sys.stderr)
        fail("검증 실패")
    print("  검증 통과")
    m.publish(version)

    step("4) 판단 호출 (POST /access/v1/evaluation) 과 5) 기대 결과 비교")
    deadline = time.monotonic() + WAIT
    while True:  # the PDP takes the new bundle within a few seconds
        r = evaluate("02-approve-by-approver")
        if r.status == 200 and r.json().get("decision") is True:
            break
        if time.monotonic() > deadline:
            fail(f"{WAIT}초 안에 새 정책이 판단에 반영되지 않았습니다 (HTTP {r.status} {r.body[:200]!r})")
        time.sleep(3)

    passed = total = 0
    print(f"  {'request':<24} {'expect':<7} {'got':<7} {'reason':<16} result")
    for name, want, code in expected():
        total += 1
        r = evaluate(name)
        if r.status == 200:
            d = r.json()
            got, reasons = d.get("decision"), d.get("context", {}).get("reason_codes", [])
        else:
            got, reasons = f"HTTP{r.status}", [r.body.decode(errors="replace")[:60]]
        ok = got is want and code in reasons
        passed += ok
        print(f"  {name:<24} {str(want).lower():<7} {str(got).lower():<7} {','.join(reasons) or '-':<16} {'PASS' if ok else 'FAIL'}")
    print(f"\n결과: {passed}/{total} 통과 (테넌트 {TENANT})")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
