#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-18
# Purpose: PEP caller sample script that exercises the NGINX auth_request flow through the gateway or the PEP Agent.

# P6 NGINX auth_request - 세 기능 흐름. ZTOP_GATEWAY_URL(nginx.conf로 띄운 NGINX)이 있으면 NGINX를 거쳐 묻고,
# 없으면 NGINX가 하는 것과 같은 하위 요청(GET /auth_request + X-Original-*)을 PEP Agent에 직접 보낸다.
#
#   ZTOP_GATEWAY_URL=http://127.0.0.1:8088 ZTOP_ID_TOKEN=… ZTOP_ID_TOKEN_STEPUP=… bash flow.sh
set -euo pipefail
PEP=${ZTOP_PEP_URL:-http://127.0.0.1:8280}; PEP=${PEP%/}
GW=${ZTOP_GATEWAY_URL:-}
TOK=${ZTOP_ID_TOKEN:-}; STRONG=${ZTOP_ID_TOKEN_STEPUP:-}
if [ "${ZTOP_FAKE:-}" = 1 ]; then
  TOK=$(curl -fsS "$PEP/fake/token?sub=u-1024&acr=loa2" | jq -r .id_token)
  STRONG=$(curl -fsS "$PEP/fake/token?sub=u-1024&acr=loa3" | jq -r .id_token)
fi
[ -n "$TOK" ] || { echo "ZTOP_ID_TOKEN (통합 로그인 ID 토큰)이 필요합니다" >&2; exit 2; }
H=$(mktemp); trap 'rm -f "$H"' EXIT

ask() { # $1 토큰 $2 경로 → 상태 코드 (응답 헤더는 $H)
  if [ -n "$GW" ]; then
    curl -sS -o /dev/null -D "$H" -w '%{http_code}' -H "Authorization: Bearer $1" "$GW$2"
  else
    curl -sS -o /dev/null -D "$H" -w '%{http_code}' -H "Authorization: Bearer $1" -H "X-Original-URI: $2" -H 'X-Original-Method: GET' -H 'X-Original-Host: app.example' "$PEP/auth_request"
  fi
}
hdr() { { grep -i "^$1:" "$H" || true; } | head -1 | cut -d' ' -f2- | tr -d '\r'; }
show() { # $1 이름 $2 상태
  case "$2" in
    2??) o=$(hdr x-ztop-obligations); echo "   $1 → 허용 (HTTP $2)${o:+ 의무: $o}";;
    401) echo "   $1 → 추가 인증 필요 (HTTP 401, WWW-Authenticate: $(hdr www-authenticate))";;
    *) echo "   $1 → 거부 (HTTP $2${3:+, $3})";;
  esac
}

echo "K-ZTOP 호출 샘플 - P6 NGINX auth_request ${GW:+(NGINX $GW)}"
echo "① 인증: Authorization: Bearer <ID 토큰> 을 그대로 넘깁니다(PDP가 검증)"
echo "② 권한 확인"
for g in O S; do s=$(ask "$TOK" /demo/pages/$g); show "$( [ $g = O ] && echo '공개(O)' || echo '민감(S)')" "$s" "$(hdr x-ztop-reason)"; done
s=$(ask "$TOK" /demo/pages/C); show "기밀(C)" "$s" "$(hdr x-ztop-reason)"
if [ "$s" = 401 ] && [ -n "$STRONG" ]; then
  echo "   → 더 강한 인증으로 다시 로그인한 토큰으로 다시 묻습니다"
  s=$(ask "$STRONG" /demo/pages/C); show "기밀(C)" "$s" "$(hdr x-ztop-reason)"
fi
WAIT=${ZTOP_WAIT:-60}
echo "③ 차단: 같은 요청(민감 S)을 1초마다 다시 묻습니다(최대 ${WAIT}초). 위험 신호가 오면 막힙니다"
for _ in $(seq "$WAIT"); do
  s=$(ask "$TOK" /demo/pages/S)
  case "$s" in 2??) sleep 1;; *) show "민감(S)" "$s" "$(hdr x-ztop-reason)"; exit 0;; esac
done
echo "   제한 시간 안에 차단되지 않았습니다"; exit 3
