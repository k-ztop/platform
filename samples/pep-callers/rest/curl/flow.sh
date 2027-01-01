#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
# Created: 2026-10-18
# Purpose: PEP caller sample script that sends AuthZEN evaluation requests to the PEP Agent with curl and jq.

# P1 REST 직접 호출 (curl + jq) - AuthZEN 1.0 POST /access/v1/evaluation 을 PEP Agent에 보낸다.
# 세 기능을 한 흐름으로: ① 인증(ID 토큰을 넘김, 부족하면 추가 인증) ② 권한 확인(공개·민감·기밀) ③ 차단(위험 신호 뒤 같은 요청이 막힘).
#
#   ZTOP_PEP_URL=http://127.0.0.1:8280 ZTOP_ID_TOKEN=… ZTOP_ID_TOKEN_STEPUP=… ZTOP_DEVICE_ID=… bash flow.sh
#
# 토큰은 환경 변수로만 받는다(명령 인자에 두면 프로세스 목록에 보임). 시험용 가짜 플랫폼은 ZTOP_FAKE=1 이면 /fake/token 에서 받는다.
set -euo pipefail
PEP=${ZTOP_PEP_URL:-http://127.0.0.1:8280}; PEP=${PEP%/}
PREFIX=${ZTOP_RESOURCE_PREFIX:-/demo/pages/}
DEVICE=${ZTOP_DEVICE_ID:-}   # 실제 설치: 민감·기밀은 기기 상태를 본다(없으면 DENY_DEVICE)
TOK=${ZTOP_ID_TOKEN:-}; STRONG=${ZTOP_ID_TOKEN_STEPUP:-}
if [ "${ZTOP_FAKE:-}" = 1 ]; then
  TOK=$(curl -fsS "$PEP/fake/token?sub=u-1024&acr=loa2" | jq -r .id_token)
  STRONG=$(curl -fsS "$PEP/fake/token?sub=u-1024&acr=loa3" | jq -r .id_token)
fi
[ -n "$TOK" ] || { echo "ZTOP_ID_TOKEN (통합 로그인 ID 토큰)이 필요합니다" >&2; exit 2; }

# subject.id 를 채우려고 토큰 내용에서 sub 만 읽는다(검증은 PDP).
sub_of() { local p; p=$(cut -d. -f2 <<<"$1" | tr '_-' '/+'); while [ $(( ${#p} % 4 )) -ne 0 ]; do p="$p="; done; base64 -d <<<"$p" 2>/dev/null | jq -r '.sub // ""'; }

evaluate() { # $1 토큰 $2 등급 → 판단 JSON
  jq -n --arg t "$1" --arg s "$(sub_of "$1")" --arg id "$PREFIX$2" --arg g "$2" --arg dev "$DEVICE" \
    '{subject:{type:"user",id:$s,properties:({id_token:$t} + (if $dev != "" then {device_id:$dev} else {} end))},resource:{type:"web_page",id:$id,properties:{n2sf_grade:$g}},action:{name:"read"}}' |
    curl -fsS -H 'Content-Type: application/json' --data-binary @- "$PEP/access/v1/evaluation"
}

show() { # $1 이름 $2 판단 JSON
  jq -r --arg l "$1" '
    (.context.obligations // []) as $o | ($o | map(select(.type != "step_up") | .type)) as $ob | ($o | map(select(.type == "step_up"))[0]) as $st |
    if .decision then "   \($l) → 허용" + (if ($ob|length) > 0 then " (의무: \($ob | join(", ")))" else "" end)
    elif $st then "   \($l) → 추가 인증 필요: \($st.params.acr_values) (\($st.params.max_age)초 안 인증)"
    else "   \($l) → 거부 \(.context.reason_codes | join(","))" end' <<<"$2"
}

echo "K-ZTOP 호출 샘플 - P1 REST 직접 호출 (curl)"
echo "① 인증: 사용자 $(sub_of "$TOK") 의 ID 토큰을 판단 요청에 넣습니다"
echo "② 권한 확인"
# 추가 인증 의무(step_up)가 있는지
step_up() { jq -e '(.context.obligations // []) | any(.type == "step_up")' <<<"$1" >/dev/null; }
TOK_S=$TOK   # ③에서 민감(S)을 다시 물을 토큰: 추가 인증으로 열렸으면 더 강한 토큰
for g in O S C; do
  case $g in O) l="공개(O)";; S) l="민감(S)";; C) l="기밀(C)";; esac
  D=$(evaluate "$TOK" $g); show "$l" "$D"
  if [ "$(jq -r .decision <<<"$D")" != true ] && step_up "$D" && [ -n "$STRONG" ]; then
    echo "   → 더 강한 인증으로 다시 로그인한 토큰으로 다시 묻습니다"
    D=$(evaluate "$STRONG" $g); show "$l" "$D"
    if [ $g = S ] && [ "$(jq -r .decision <<<"$D")" = true ]; then TOK_S=$STRONG; fi
  fi
done
WAIT=${ZTOP_WAIT:-60}
FIRST=$(evaluate "$TOK_S" S)
echo "③ 차단: 같은 요청(민감 S)을 1초마다 다시 묻습니다(최대 ${WAIT}초). 위험 신호가 오면 막힙니다"
if [ "$(jq -r .decision <<<"$FIRST")" != true ]; then
  echo "   민감(S)이 처음부터 허용되지 않아 차단을 볼 수 없습니다(기기 id ZTOP_DEVICE_ID·인증 수준 확인)"; exit 4
fi
for _ in $(seq "$WAIT"); do
  D=$(evaluate "$TOK_S" S)
  if [ "$(jq -r .decision <<<"$D")" != true ]; then show "민감(S)" "$D"; exit 0; fi
  sleep 1
done
echo "   제한 시간 안에 차단되지 않았습니다"; exit 3
