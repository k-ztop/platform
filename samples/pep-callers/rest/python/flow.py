#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-18
# Purpose: PEP caller sample in Python that sends AuthZEN evaluation requests to the PEP Agent.

"""P1 REST 직접 호출 (Python 3, 표준 라이브러리만) - AuthZEN 1.0 POST /access/v1/evaluation 을 PEP Agent에 보낸다.
세 기능을 한 흐름으로: ① 인증(ID 토큰을 넘김, 부족하면 추가 인증) ② 권한 확인(공개·민감·기밀) ③ 차단(위험 신호 뒤 같은 요청이 막힘).

    ZTOP_PEP_URL=http://127.0.0.1:8280 ZTOP_ID_TOKEN=... ZTOP_ID_TOKEN_STEPUP=... ZTOP_DEVICE_ID=... python3 flow.py

실제 설치에서는 PDP가 토큰을 검증한다. 시험용 가짜 플랫폼은 ZTOP_FAKE=1 이면 /fake/token 에서 토큰을 받는다.
"""
import base64
import json
import os
import sys
import time
import urllib.request

PEP = os.environ.get("ZTOP_PEP_URL", "http://127.0.0.1:8280").rstrip("/")
PREFIX = os.environ.get("ZTOP_RESOURCE_PREFIX", "/demo/pages/")
DEVICE = os.environ.get("ZTOP_DEVICE_ID", "")  # 실제 설치: 민감·기밀은 기기 상태를 본다(없으면 DENY_DEVICE)


def sub_of(token):
    """subject.id 를 채우려고 토큰 내용에서 sub 만 읽는다(검증은 PDP)."""
    try:
        part = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))).get("sub", "")
    except (IndexError, ValueError):
        return ""


def evaluate(token, grade):
    props = {"id_token": token}
    if DEVICE:
        props["device_id"] = DEVICE
    body = {
        "subject": {"type": "user", "id": sub_of(token), "properties": props},
        "resource": {"type": "web_page", "id": PREFIX + grade, "properties": {"n2sf_grade": grade}},
        "action": {"name": "read"},
    }
    req = urllib.request.Request(PEP + "/access/v1/evaluation", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as res:
        return json.load(res)


def step_up(d):
    """추가 인증 의무(step_up)의 params, 없으면 None"""
    return next((o.get("params", {}) for o in d.get("context", {}).get("obligations") or [] if o["type"] == "step_up"), None)


def show(label, d):
    ctx = d.get("context", {})
    obl = [o["type"] for o in ctx.get("obligations") or [] if o["type"] != "step_up"]
    step = step_up(d)
    if d.get("decision"):
        print(f"   {label} → 허용" + (f" (의무: {', '.join(obl)})" if obl else ""))
    elif step is not None:
        print(f"   {label} → 추가 인증 필요: {step.get('acr_values')} ({step.get('max_age')}초 안 인증)")
    else:
        print(f"   {label} → 거부 {','.join(ctx.get('reason_codes') or [])}")


def fake_token(sub, acr):
    with urllib.request.urlopen(f"{PEP}/fake/token?sub={sub}&acr={acr}", timeout=5) as res:
        return json.load(res)["id_token"]


def main():
    sys.stdout.reconfigure(line_buffering=True)  # 줄마다 바로 보이게(파이프로 넘길 때도)
    tok, strong = os.environ.get("ZTOP_ID_TOKEN", ""), os.environ.get("ZTOP_ID_TOKEN_STEPUP", "")
    if os.environ.get("ZTOP_FAKE") == "1":
        tok, strong = fake_token("u-1024", "loa2"), fake_token("u-1024", "loa3")
    if not tok:
        print("ZTOP_ID_TOKEN (통합 로그인 ID 토큰)이 필요합니다", file=sys.stderr)
        return 2
    print("K-ZTOP 호출 샘플 - P1 REST 직접 호출 (Python)")
    print(f"① 인증: 사용자 {sub_of(tok)} 의 ID 토큰을 판단 요청에 넣습니다")
    print("② 권한 확인")
    tok_s = tok  # ③에서 민감(S)을 다시 물을 토큰: 추가 인증으로 열렸으면 더 강한 토큰
    for grade, label in (("O", "공개(O)"), ("S", "민감(S)"), ("C", "기밀(C)")):
        d = evaluate(tok, grade)
        show(label, d)
        if not d.get("decision") and step_up(d) is not None and strong:
            print("   → 더 강한 인증으로 다시 로그인한 토큰으로 다시 묻습니다")
            d = evaluate(strong, grade)
            show(label, d)
            if grade == "S" and d.get("decision"):
                tok_s = strong
    wait = int(os.environ.get("ZTOP_WAIT", "60"))
    first = evaluate(tok_s, "S")
    print(f"③ 차단: 같은 요청(민감 S)을 1초마다 다시 묻습니다(최대 {wait}초). 위험 신호가 오면 막힙니다")
    if not first.get("decision"):
        print("   민감(S)이 처음부터 허용되지 않아 차단을 볼 수 없습니다(기기 id ZTOP_DEVICE_ID·인증 수준 확인)")
        return 4
    for _ in range(wait):
        d = evaluate(tok_s, "S")
        if not d.get("decision"):
            show("민감(S)", d)
            return 0
        time.sleep(1)
    print("   제한 시간 안에 차단되지 않았습니다")
    return 3


if __name__ == "__main__":
    sys.exit(main())
