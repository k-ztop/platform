#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-18
# Purpose: PEP caller sample script that calls the PEP Agent through the OPA Data API compatible endpoint.

# P3 OPA 호환 호출 - 이미 OPA에 묻도록 만든 앱·게이트웨이를 그대로 PEP Agent에 붙인다.
# OPA Data API 모양: POST /v1/data/<경로> {"input": …} → {"result": …}. 입력은 AuthZEN 또는 HTTP 요청(Envoy OPA 플러그인·request.http).
# 세 기능을 한 흐름으로: ① 인증(Authorization: Bearer <ID 토큰>을 입력 헤더에 - PDP가 검증) ② 권한 확인 ③ 차단.
#
#   ZTOP_PEP_URL=http://127.0.0.1:8280 ZTOP_ID_TOKEN=… ZTOP_ID_TOKEN_STEPUP=… ZTOP_DEVICE_ID=… bash flow.sh
set -euo pipefail
PEP=${ZTOP_PEP_URL:-http://127.0.0.1:8280}; PEP=${PEP%/}
TOK=${ZTOP_ID_TOKEN:-}; STRONG=${ZTOP_ID_TOKEN_STEPUP:-}
# 게이트웨이 경로(자원 규칙의 path_prefix): 설치판 PEP Agent 규칙은 /demo/api/pages/<등급>(데모 샘플), 규칙에 없는 경로는 공개(O)
PREFIX=${ZTOP_GATEWAY_PREFIX:-/demo/api/pages/}
# 기기 id: 게이트웨이가 기기 인증서에서 채우는 머리(PEP Agent -gateway-device-header, 예 x-ztop-device-id)
DEVICE=${ZTOP_DEVICE_ID:-}
if [ "${ZTOP_FAKE:-}" = 1 ]; then
  TOK=$(curl -fsS "$PEP/fake/token?sub=u-1024&acr=loa2" | jq -r .id_token)
  STRONG=$(curl -fsS "$PEP/fake/token?sub=u-1024&acr=loa3" | jq -r .id_token)
fi
[ -n "$TOK" ] || { echo "ZTOP_ID_TOKEN (통합 로그인 ID 토큰)이 필요합니다" >&2; exit 2; }

# Envoy OPA 플러그인과 같은 입력: attributes.request.http (경로·방법·헤더). 결과는 OPA 모양 + http_status·headers.
ask() { # $1 토큰 $2 경로
  jq -n --arg t "Bearer $1" --arg p "$2" --arg dev "$DEVICE" \
    '{input:{attributes:{request:{http:{method:"GET",path:$p,headers:({authorization:$t} + (if $dev != "" then {"x-ztop-device-id":$dev} else {} end))}}}}}' |
    curl -fsS -H 'Content-Type: application/json' --data-binary @- "$PEP/v1/data/ztop/authz"
}
show() { # $1 이름 $2 OPA 응답
  jq -r --arg l "$1" '.result as $r | ($r.obligations // [] | map(select(.type != "step_up") | .type)) as $ob |
    if $r.allow then "   \($l) → 허용 (HTTP \($r.http_status))" + (if ($ob|length) > 0 then " 의무: \($ob | join(", "))" else "" end)
    elif $r.http_status == 401 then "   \($l) → 추가 인증 필요 (HTTP 401, \($r.headers["x-ztop-step-up"]))"
    else "   \($l) → 거부 \($r.reason_codes | join(",")) (HTTP \($r.http_status))" end' <<<"$2"
}

echo "K-ZTOP 호출 샘플 - P3 OPA 호환 호출 (OPA Data API, Envoy OPA 플러그인 입력)"
echo "① 인증: Authorization: Bearer <ID 토큰> 을 입력 헤더에 넣습니다(PDP가 검증)"
echo "② 권한 확인"
TOK_S=$TOK   # ③에서 민감(S)을 다시 물을 토큰: 추가 인증으로 열렸으면 더 강한 토큰
for g in O S C; do
  case $g in O) l="공개(O)";; S) l="민감(S)";; C) l="기밀(C)";; esac
  D=$(ask "$TOK" "$PREFIX$g"); show "$l" "$D"
  if [ "$(jq -r .result.http_status <<<"$D")" = 401 ] && [ -n "$STRONG" ]; then
    echo "   → 더 강한 인증으로 다시 로그인한 토큰으로 다시 묻습니다"
    D=$(ask "$STRONG" "$PREFIX$g"); show "$l" "$D"
    if [ $g = S ] && [ "$(jq -r .result.allow <<<"$D")" = true ]; then TOK_S=$STRONG; fi
  fi
done
B=$(jq -n --arg t "Bearer $TOK" --arg p "$PREFIX" '{input:{request:{http:{method:"GET",path:($p + "O"),headers:{authorization:$t}}}}}' |
  curl -fsS -H 'Content-Type: application/json' --data-binary @- "$PEP/v1/data/ztop/allow" | jq -c .result)
echo "   불리언만 필요한 앱: /v1/data/ztop/allow (공개 O) → $B"
WAIT=${ZTOP_WAIT:-60}
FIRST=$(ask "$TOK_S" "${PREFIX}S")
echo "③ 차단: 같은 요청(민감 S)을 1초마다 다시 묻습니다(최대 ${WAIT}초). 위험 신호가 오면 막힙니다"
if [ "$(jq -r .result.allow <<<"$FIRST")" != true ]; then
  echo "   민감(S)이 처음부터 허용되지 않아 차단을 볼 수 없습니다($(jq -r '.result.reason_codes // [] | join(",")' <<<"$FIRST") - 기기 id·인증 수준 확인)"; exit 4
fi
for _ in $(seq "$WAIT"); do
  D=$(ask "$TOK_S" "${PREFIX}S")
  if [ "$(jq -r .result.allow <<<"$D")" != true ]; then show "민감(S)" "$D"; exit 0; fi
  sleep 1
done
echo "   제한 시간 안에 차단되지 않았습니다"; exit 3
