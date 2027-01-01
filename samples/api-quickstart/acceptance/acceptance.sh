#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Purpose: K-ZTOP public demo acceptance check (bash + curl + jq), same scenarios as acceptance.py.
#   Policy management, decisions (permit, conditional permit, deny, step-up, error), error handling,
#   tenant isolation, publish/rollback and the rate limit, then a Markdown report.
#   Secrets come only from environment variables (see ../env.example). Nothing secret is printed.
#
#   ./acceptance.sh                      all scenarios, report in the current folder
#   ./acceptance.sh --skip-rate-limit    leave out the 429 check
#   ./acceptance.sh --out report.md      report file name
#   ./acceptance.sh --keep               do not take the acceptance policy out at the end

set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
VERSION="acceptance/1.0"

for c in curl jq; do
  command -v "$c" >/dev/null || { echo "필요한 명령이 없습니다: $c" >&2; exit 2; }
done

SKIP_RL=0 KEEP=0 OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --skip-rate-limit) SKIP_RL=1 ;;
    --keep) KEEP=1 ;;
    --out) OUT="$2"; shift ;;
    *) echo "모르는 옵션: $1" >&2; exit 2 ;;
  esac
  shift
done

TENANT="${ZTOP_TENANT:?ZTOP_TENANT(테넌트 이름)를 넣으세요}"
TOKEN_URL="${ZTOP_TOKEN_URL:?ZTOP_TOKEN_URL을 넣으세요}"
ADMIN_URL="${ZTOP_ADMIN_URL:?ZTOP_ADMIN_URL을 넣으세요}"
EVAL_URL="${ZTOP_EVAL_URL:?ZTOP_EVAL_URL을 넣으세요}"
: "${ZTOP_CLIENT_ID:?ZTOP_CLIENT_ID를 넣으세요}" "${ZTOP_CLIENT_SECRET:?ZTOP_CLIENT_SECRET을 넣으세요}"
: "${ZTOP_PEP_CERT:?ZTOP_PEP_CERT를 넣으세요}" "${ZTOP_PEP_KEY:?ZTOP_PEP_KEY를 넣으세요}"
ADMIN_URL="${ADMIN_URL%/}"
EVAL_BASE="${EVAL_URL%/access/v1/evaluation}"
POLICY_SET="${ZTOP_POLICY_SET:-ztop-base}"
POLICY=acceptance-rules
WAIT="${ZTOP_WAIT_SECONDS:-60}"
ORGS=(sandslab hunesion softcamp kisa tta daegu-univ kangnam-univ korea-univ)
OTHER="${ZTOP_OTHER_TENANT:-}"
if [ -z "$OTHER" ]; then for o in "${ORGS[@]}"; do [ "$o" != "$TENANT" ] && { OTHER=$o; break; }; done; fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
RES="$TMP/results.tsv"; : >"$RES"

CURL=(curl -sS --max-time 20)
if [ -n "${ZTOP_CA_FILE:-}" ]; then   # trusted in addition to the system CAs
  sys_ca=$(curl-config --ca 2>/dev/null || true)
  for c in "$sys_ca" /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem \
           /mingw64/etc/ssl/certs/ca-bundle.crt /usr/local/etc/openssl/cert.pem; do
    [ -n "$c" ] && [ -f "$c" ] && { cat "$c" >"$TMP/ca.pem"; break; }
  done
  cat "$ZTOP_CA_FILE" >>"$TMP/ca.pem"
  CURL+=(--cacert "$TMP/ca.pem")
fi
# shellcheck disable=SC2206
[ -n "${ZTOP_CURL_OPTS:-}" ] && CURL+=($ZTOP_CURL_OPTS)
CERT=(--cert "$ZTOP_PEP_CERT" --key "$ZTOP_PEP_KEY")

kst() { TZ=Asia/Seoul date "$@"; }
STARTED_UTC=$(date -u '+%Y-%m-%d %H:%M:%S')
STARTED_KST=$(kst '+%Y-%m-%d %H:%M:%S'); STAMP=$(kst '+%Y%m%d-%H%M')
echo "K-ZTOP 검수 $VERSION - 테넌트 $TENANT, $STARTED_UTC UTC"

# record ID CATEGORY TITLE EXPECT ACTUAL OK(0/1/skip)
record() {
  local r=FAIL
  [ "$6" = 1 ] && r=PASS
  [ "$6" = skip ] && r=SKIP
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "${5//$'\t'/ }" "$r" >>"$RES"
  printf '  %-5s %-4s  %s  — %s\n' "$1" "$r" "$3" "$5"
}
step() { printf '\n== %s\n' "$*"; }

# mgmt METHOD PATH [BODY_FILE] [BASE] [TOKEN]: status on stdout, body in $TMP/body
mgmt() {
  local base="${4:-$ADMIN_URL}" tok="${5-$TOKEN}"
  local args=("${CURL[@]}" -o "$TMP/body" -w '%{http_code}' -X "$1" -H "Accept: application/json")
  [ -n "$tok" ] && args+=(-H "Authorization: Bearer $tok")
  [ -n "${3:-}" ] && args+=(-H 'Content-Type: application/json' --data-binary "@$3")
  "${args[@]}" "$base$2" 2>"$TMP/err" || true
}
# ev PATH BODY_FILE [nocert] [BASE]: status on stdout, body in $TMP/body
ev() {
  local args=("${CURL[@]}" -o "$TMP/body" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$2")
  [ "${3:-}" != nocert ] && args+=("${CERT[@]}")
  "${args[@]}" "${4:-$EVAL_BASE}$1" 2>"$TMP/err" || true
}
code() { jq -r '(.type // "") | split("/") | last | sub("\\.md$"; "")' "$TMP/body" 2>/dev/null; }
short() { jq -r 'if has("decision") then "\(.decision)/\(.context.result)/\(.context.reason_codes|join(","))" + (if (.context.obligations|length)>0 then " 의무 " + ([.context.obligations[].type]|join(",")) else "" end) else "결정 아님" end' "$1" 2>/dev/null || echo "결정 아님"; }
# chk FILE DECISION RESULT REASON [OBLIGATION]
chk() {
  jq -e --argjson d "$2" --arg r "$3" --arg c "$4" --arg o "${5:-}" \
    '.decision == $d and .context.result == $r and (.context.reason_codes | index($c)) != null
     and (($o == "") or ([.context.obligations[]?.type] | index($o)) != null)
     and (.context.decision_id | length) > 0 and (.context.policy_revision | length) > 0' "$1" >/dev/null 2>&1
}
swap() {   # swap the tenant prefix of a URL's host
  local proto="${1%%://*}" rest="${1#*://}" host path
  host="${rest%%/*}"; path="${rest#"$host"}"
  case "$host" in
    "$TENANT"-*|"$TENANT".*) echo "$proto://$OTHER${host#"$TENANT"}$path" ;;
    *) echo "" ;;
  esac
}

# request files: req NAME UID GROUPS(json) RID ACTION [ACR] [RPROPS(json)] [CONTEXT(json)]
req() {
  jq -n --arg u "$2" --argjson g "$3" --arg r "$4" --arg a "$5" --arg acr "${6-loa1}" \
    --argjson rp "${7:-null}" --argjson cx "${8:-null}" '
    {subject: {type: "user", id: $u, properties: ({groups: $g} + (if $acr == "" then {} else {acr: $acr} end))},
     resource: ({type: "document", id: $r} + (if $rp then {properties: $rp} else {} end)),
     action: {name: $a}} + (if $cx then {context: $cx} else {} end)' >"$TMP/$1.json"
}
req e01 kim '["staff"]' /acceptance/docs/notice read
req e02 lee '["staff","approvers"]' /acceptance/docs/expense-001 approve
req e03 kim '["staff"]' /acceptance/docs/expense-001 approve
req e04 intern1 '["interns"]' /acceptance/private/salary read
req e05 kim '["staff"]' /acceptance/docs/notice read ""
req e06 kim '["staff"]' /acceptance/docs/old delete
req e07 kim '["staff"]' /acceptance/docs/old delete loa2
req e08 kim '["staff"]' /acceptance/docs/s1 read loa2 '{"n2sf_grade":"S"}'
DEC=(
  "E-01|e01|읽기 허용 (기본 정책)|true|permit|ALLOW_POLICY|"
  "E-02|e02|의무를 붙인 허용 (approvers 결재 + watermark)|true|permit_conditional|ALLOW_POLICY|watermark"
  "E-03|e03|정책 없음 거부 (staff 결재)|false|deny|DENY_NO_POLICY|"
  "E-04|e04|정책 거부 우선 (interns의 private 읽기)|false|deny|DENY_ACCEPTANCE_PRIVATE|"
  "E-05|e05|추가 인증 - 정책 모델 (acr 없음)|false|pending|STEP_UP_REQUIRED|step_up"
  "E-06|e06|추가 인증 - 정책 (loa1 삭제)|false|pending|STEP_UP_REQUIRED|step_up"
  "E-07|e07|추가 인증 뒤 허용 (loa2 삭제)|true|permit|ALLOW_POLICY|"
  "E-08|e08|등급 조건 (S 등급, 공개 데모에 기기 정보 없음)|false|deny|DENY_DEVICE|"
)

policy_json() {   # policy_json [VERSION]
  jq -n --arg t "$TENANT" --arg n "$POLICY" --rawfile rego "$HERE/acceptance-rules.rego" --argjson v "${1:-null}" '
    {apiVersion: "kr.ztop/v1", kind: "Policy",
     metadata: ({tenant_id: $t, name: $n, labels: {purpose: "acceptance"}} + (if $v then {version: $v} else {} end)),
     spec: {engine: "opa", language: "rego", source: {inline: $rego}}}'
}
set_json() {   # set_json CUR_FILE add|remove [noversion]
  jq --arg t "$TENANT" --arg p "$POLICY" --arg mode "$2" --arg nv "${3:-}" '
    {apiVersion: "kr.ztop/v1", kind: "PolicySet",
     metadata: ({tenant_id: $t, name: .metadata.name} + (if $nv == "" then {version: .metadata.version} else {} end)),
     spec: (.spec | .policies = ([.policies[] | select(. != $p)] + (if $mode == "add" then [$p] else [] end)))}' "$1"
}

finish() {
  # cleanup
  if [ -n "${TOKEN:-}" ] && [ "${APPLIED:-0}" = 1 ]; then
    if [ "$KEEP" = 1 ]; then
      echo; echo "(--keep) 검수 정책 $POLICY를 남겨 둡니다"
    else
      step "정리"
      if [ "$(mgmt GET "/mgmt/v1/policy-sets/$POLICY_SET")" = 200 ]; then
        cp "$TMP/body" "$TMP/cur.json"
        if jq -e --arg p "$POLICY" '.spec.policies | index($p)' "$TMP/cur.json" >/dev/null; then
          jq -n --argjson s "$(set_json "$TMP/cur.json" remove)" '{resources: [$s]}' >"$TMP/rm.json"
          if [ "$(mgmt POST /mgmt/v1:apply "$TMP/rm.json")" = 200 ]; then
            v=$(jq -r '.results[0].version' "$TMP/body")
            jq -n --arg s "$POLICY_SET" --argjson v "$v" '{policy_set: $s, version: $v}' >"$TMP/pub.json"
            echo "  $POLICY를 정책 세트에서 빼고 게시: HTTP $(mgmt POST /mgmt/v1:publish "$TMP/pub.json")"
          else
            echo "  정책 세트에서 빼기 실패 - 손으로 정리하세요"
          fi
        fi
        echo "  정책 $POLICY 삭제: HTTP $(mgmt DELETE "/mgmt/v1/policies/$POLICY")"
      fi
    fi
  fi
  # rate limit
  if [ "$SKIP_RL" = 1 ]; then
    record L-01 "요청 한도" "동시 20개로 40건 판단" "일부 429 + Retry-After" "--skip-rate-limit" skip
  else
    step "요청 한도"
    mkdir -p "$TMP/rl"
    for i in $(seq 1 40); do
      ( "${CURL[@]}" "${CERT[@]}" -o /dev/null -D "$TMP/rl/$i.h" -w '%{http_code}
' -X POST \
          -H 'Content-Type: application/json' --data-binary "@$TMP/e01.json" "$EVAL_URL" >"$TMP/rl/$i.s" 2>/dev/null ) &
      [ $((i % 20)) = 0 ] && wait
    done
    wait
    n200=$(cat "$TMP"/rl/*.s | grep -c '^200$'); n429=$(cat "$TMP"/rl/*.s | grep -c '^429$')
    ra=$(grep -hi '^retry-after:' "$TMP"/rl/*.h 2>/dev/null | head -1 | tr -d '\r' | awk '{print $2}')
    record L-01 "요청 한도" "동시 20개로 40건 판단" "일부 429 + Retry-After" "200 ${n200}건, 429 ${n429}건, Retry-After ${ra:-없음}" \
      "$( { [ "$n429" -gt 0 ] && [ -n "$ra" ]; } && echo 1 || echo 0)"
    sleep 2
  fi
  # report
  ENDED_KST=$(kst '+%H:%M:%S')
  np=$(awk -F'\t' '$6=="PASS"' "$RES" | wc -l | tr -d ' '); nf=$(awk -F'\t' '$6=="FAIL"' "$RES" | wc -l | tr -d ' ')
  ns=$(awk -F'\t' '$6=="SKIP"' "$RES" | wc -l | tr -d ' '); nt=$(wc -l <"$RES" | tr -d ' ')
  out="${OUT:-acceptance-report-$TENANT-$STAMP.md}"
  {
    echo "# K-ZTOP 공개 데모 검수 결과 - $TENANT"; echo
    echo "| 항목 | 값 |"; echo "|---|---|"
    echo "| 기관 (테넌트) | \`$TENANT\` |"
    echo "| 시각 | $STARTED_KST ~ $ENDED_KST (KST) |"
    echo "| 정책 관리 API | \`$ADMIN_URL\` |"
    echo "| 판단 API | \`$EVAL_URL\` |"
    echo "| 서버 판 | \`${SERVER_VERSION:--}\` |"
    echo "| 검수 도구 | \`$VERSION\` (\`samples/api-quickstart/acceptance/acceptance.sh\`) |"
    echo "| 결과 | **PASS $np / FAIL $nf / SKIP $ns** (전체 $nt) |"
    echo; echo "## 시나리오별 결과"; echo
    echo "| ID | 분류 | 시나리오 | 기대 | 실제 | 결과 |"; echo "|---|---|---|---|---|---|"
    awk -F'\t' '{gsub(/\|/, "\\|", $5); printf "| %s | %s | %s | %s | %s | %s |\n", $1, $2, $3, $4, $5, $6}' "$RES"
    echo; echo "## 기관 연동 확인 (기관이 적음)"; echo
    echo "| 항목 | 내용 |"; echo "|---|---|"
    echo "| 연동한 PEP·앱 | |"; echo "| 쓴 언어·SDK | |"; echo "| 기관 정책 (이름·요약) | |"
    echo "| 기관 시나리오 결과 (허용·거부·추가 인증 각 1건 이상) | |"; echo "| 발견한 문제·문의 (\`X-Request-ID\`·\`decision_id\`) | |"
  } >"$out"
  echo; echo "결과: PASS $np / FAIL $nf / SKIP $ns (테넌트 $TENANT)"; echo "보고서: $out"
  [ "$nf" = 0 ]; exit $?
}

# ---- M: policy management
step "정책 관리 API"
TOKEN=""
st=$(printf 'user = "%s:%s"\n' "$ZTOP_CLIENT_ID" "$ZTOP_CLIENT_SECRET" |
  "${CURL[@]}" -K - -o "$TMP/token" -w '%{http_code}' -d grant_type=client_credentials "$TOKEN_URL" 2>"$TMP/err") || true
if [ "$st" = 200 ]; then TOKEN=$(jq -r .access_token "$TMP/token"); fi
record M-01 "정책 관리" "토큰 발급" "200, access_token" "HTTP $st $( [ -n "$TOKEN" ] && echo "expires_in $(jq -r .expires_in "$TMP/token")" || head -c 80 "$TMP/err")" "$( [ -n "$TOKEN" ] && echo 1 || echo 0)"
[ -n "$TOKEN" ] || finish
st=$(printf 'user = "%s:%s"\n' "$ZTOP_CLIENT_ID" "wrong-secret-for-acceptance" |
  "${CURL[@]}" -K - -o "$TMP/body" -w '%{http_code}' -d grant_type=client_credentials "$TOKEN_URL" 2>/dev/null) || true
err=$(jq -r '.error // ""' "$TMP/body" 2>/dev/null)
record M-02 "오류" "틀린 비밀 값으로 토큰 발급" "401, OAuth 오류" "HTTP $st $err" "$( { [ "$st" = 401 ] && [ -n "$err" ]; } && echo 1 || echo 0)"

[ "$(mgmt GET /mgmt/v1/about)" = 200 ] && SERVER_VERSION=$(jq -r '.version // ""' "$TMP/body")

st=$(mgmt GET "/mgmt/v1/policy-sets/$POLICY_SET")
if [ "$st" = 200 ]; then cp "$TMP/body" "$TMP/before.json"; fi
record M-03 "정책 관리" "정책 세트 $POLICY_SET 조회 (Get)" "200, metadata.version" \
  "HTTP $st $( [ "$st" = 200 ] && jq -r '"version \(.metadata.version) \(.status.phase)"' "$TMP/before.json")" "$( { [ "$st" = 200 ]; } && echo 1 || echo 0)"
[ "$st" = 200 ] || finish
BEFORE_VER=$(jq -r .metadata.version "$TMP/before.json")
BEFORE_PUB=$(jq -r 'if .status.phase == "Published" and .status.observed_version == .metadata.version then 1 else 0 end' "$TMP/before.json")

st=$(mgmt GET /mgmt/v1/policies "" "" ""); c=$(code)
record M-04 "오류" "토큰 없이 관리 API" "401 unauthenticated" "HTTP $st $c" "$( { [ "$st" = 401 ] && [ "$c" = unauthenticated ]; } && echo 1 || echo 0)"
st=$(mgmt GET /mgmt/v1/peps); c=$(code)
# 공개 데모처럼 정책 경로만 여는 곳에서는 게이트웨이가 먼저 막아 RFC 9457 본문이 없는 403이 온다. 어느 쪽이든 막힌 것이다.
[ "$st" = 403 ] && [ -z "$c" ] && c="(게이트웨이 차단)"
record M-05 "오류" "권한 없는 종류(Pep) 조회" "403 forbidden 또는 게이트웨이 403" "HTTP $st $c" "$( { [ "$st" = 403 ] && { [ "$c" = forbidden ] || [ "$c" = "(게이트웨이 차단)" ]; }; } && echo 1 || echo 0)"
st=$(mgmt GET "/mgmt/v1/policies?page_size=1"); n=$(jq '.items | length' "$TMP/body" 2>/dev/null || echo -1)
record M-06 "정책 관리" "정책 목록 (List, page_size=1)" "200, items 1개 이하" "HTTP $st items $n" "$( { [ "$st" = 200 ] && [ "$n" -ge 0 ] && [ "$n" -le 1 ]; } && echo 1 || echo 0)"

policy_json >"$TMP/pol.json"
jq '{resources: [.]}' "$TMP/pol.json" >"$TMP/val.json"
st=$(mgmt POST /mgmt/v1:validate "$TMP/val.json"); v=$(jq -r .valid "$TMP/body" 2>/dev/null)
record M-07 "정책 관리" "검증 통과 (Validate)" "200, valid true" "HTTP $st valid $v" "$( { [ "$st" = 200 ] && [ "$v" = true ]; } && echo 1 || echo 0)"
jq '.metadata.name = "acceptance-bad" | .spec.source.inline = "package acceptance.bad\n\ndecision := {\"allow\": true if {\n" | {resources: [.]}' \
  "$TMP/pol.json" >"$TMP/bad.json"
st=$(mgmt POST /mgmt/v1:validate "$TMP/bad.json"); v=$(jq -r .valid "$TMP/body" 2>/dev/null)
codes=$(jq -r '[.results[].issues[]?.code] | unique | join(",")' "$TMP/body" 2>/dev/null)
record M-08 "정책 관리" "검증 실패를 200으로 알림 (Rego 문법 오류)" "200, valid false, rego_parse" "HTTP $st valid $v $codes" \
  "$( { [ "$st" = 200 ] && [ "$v" = false ] && [[ ",$codes," == *",rego_parse,"* ]]; } && echo 1 || echo 0)"

jq -n --arg s "$POLICY_SET" --arg p "$POLICY" --slurpfile cur "$TMP/before.json" --slurpfile pol "$TMP/pol.json" \
  --slurpfile r2 "$TMP/e02.json" --slurpfile r4 "$TMP/e04.json" --slurpfile r5 "$TMP/e05.json" '
  {policy_set: $s,
   draft: {policy_set: {policies: ([$cur[0].spec.policies[] | select(. != $p)] + [$p]), combining: $cur[0].spec.combining},
           policies: [{name: $p, spec: $pol[0].spec}]},
   requests: [$r2[0], $r4[0], $r5[0]]}' >"$TMP/sim.json"
st=$(mgmt POST /mgmt/v1:simulate "$TMP/sim.json")
for i in 0 1 2; do jq ".results[$i]" "$TMP/body" >"$TMP/s$i.json" 2>/dev/null; done
record M-09 "정책 관리" "초안 미리보기 (Simulate draft, 정책 모델 단계 포함)" "200, E-02·E-04·E-05와 같은 결과" \
  "HTTP $st $(short "$TMP/s0.json") | $(short "$TMP/s1.json") | $(short "$TMP/s2.json")" \
  "$( { [ "$st" = 200 ] && chk "$TMP/s0.json" true permit_conditional ALLOW_POLICY watermark && chk "$TMP/s1.json" false deny DENY_ACCEPTANCE_PRIVATE && chk "$TMP/s2.json" false pending STEP_UP_REQUIRED step_up; } && echo 1 || echo 0)"

ev /access/v1/evaluation "$TMP/e01.json" >/dev/null; REV0=$(jq -r '.context.policy_revision // ""' "$TMP/body" 2>/dev/null)

jq -n --argjson s "$(set_json "$TMP/before.json" add noversion)" '{resources: [$s]}' >"$TMP/stale.json"
st=$(mgmt POST /mgmt/v1:apply "$TMP/stale.json"); c=$(code)
record M-10 "오류" "판 번호 없이 기존 정책 세트 적용" "409 version_conflict" "HTTP $st $c" "$( { [ "$st" = 409 ] && [ "$c" = version_conflict ]; } && echo 1 || echo 0)"
jq --arg o "$OTHER" '.metadata.tenant_id = $o | {resources: [.]}' "$TMP/pol.json" >"$TMP/mis.json"
st=$(mgmt POST /mgmt/v1:apply "$TMP/mis.json"); c=$(code)
record X-01 "격리" "다른 테넌트 이름($OTHER)으로 적용" "403 tenant_mismatch" "HTTP $st $c" "$( { [ "$st" = 403 ] && [ "$c" = tenant_mismatch ]; } && echo 1 || echo 0)"

pv=null
[ "$(mgmt GET "/mgmt/v1/policies/$POLICY")" = 200 ] && pv=$(jq .metadata.version "$TMP/body")
jq -n --argjson p "$(policy_json "$pv")" --argjson s "$(set_json "$TMP/before.json" add)" '{resources: [$p, $s]}' >"$TMP/apply.json"
st=$(mgmt POST /mgmt/v1:apply "$TMP/apply.json")
SET_VER=$(jq -r '[.results[]? | select(.kind == "PolicySet") | .version][0] // empty' "$TMP/body" 2>/dev/null)
summary=$(jq -r '[.results[]? | "\(.kind) v\(.version) \(.phase)"] | join(", ")' "$TMP/body" 2>/dev/null)
[ "$st" = 200 ] || summary="$summary $(code)"
[ "$st" = 200 ] && APPLIED=1
record M-11 "정책 관리" "정책 + 정책 세트 적용 (Apply)" "200, results 2개" "HTTP $st $summary" "$( { [ "$st" = 200 ] && [ -n "$SET_VER" ]; } && echo 1 || echo 0)"
[ -n "$SET_VER" ] || finish

# apply checks the policy like validate; combining takes the spec values; a policy in use is not deleted
st=$(mgmt POST /mgmt/v1:apply "$TMP/bad.json"); c=$(code); ec=$(jq -r '[.errors[]?.code] | unique | join(",")' "$TMP/body" 2>/dev/null)
gone=$(mgmt GET /mgmt/v1/policies/acceptance-bad)
record M-14 "오류" "Rego 문법 오류 정책 적용" "422 validation_failed, rego_parse, 저장 안 됨" "HTTP $st $c $ec" \
  "$( { [ "$st" = 422 ] && [ "$c" = validation_failed ] && [[ ",$ec," == *",rego_parse,"* ]] && [ "$gone" = 404 ]; } && echo 1 || echo 0)"
jq -n --arg t "$TENANT" --arg p "$POLICY" '{resources: [{apiVersion: "kr.ztop/v1", kind: "PolicySet",
  metadata: {tenant_id: $t, name: "acceptance-set"}, spec: {policies: [$p], combining: "majority"}}]}' >"$TMP/badset.json"
st=$(mgmt POST /mgmt/v1:validate "$TMP/badset.json"); v=$(jq -r .valid "$TMP/body" 2>/dev/null)
hasp=$(jq -r '[.results[].issues[]?.path] | index("/resources/0/spec/combining") != null' "$TMP/body" 2>/dev/null)
record M-15 "오류" "정책 세트 combining 허용 값 밖 (majority) 검증" "200, valid false, /spec/combining" "HTTP $st valid $v" \
  "$( { [ "$st" = 200 ] && [ "$v" = false ] && [ "$hasp" = true ]; } && echo 1 || echo 0)"
st=$(mgmt DELETE "/mgmt/v1/policies/$POLICY"); c=$(code); ep=$(jq -r '.errors[0].path // ""' "$TMP/body" 2>/dev/null)
record M-16 "오류" "정책 세트가 쓰는 정책 삭제" "409 in_use, errors[].path 정책 세트" "HTTP $st $c $ep" \
  "$( { [ "$st" = 409 ] && [ "$c" = in_use ] && [ "$ep" = "/policy-sets/$POLICY_SET" ]; } && echo 1 || echo 0)"

jq -n --arg s "$POLICY_SET" --argjson v "$SET_VER" '{policy_set: $s, version: $v}' >"$TMP/pub.json"
st=$(mgmt POST /mgmt/v1:publish "$TMP/pub.json")
ph=$(jq -r '.phase // ""' "$TMP/body" 2>/dev/null); br=$(jq -r '.bundle_revision // ""' "$TMP/body" 2>/dev/null)
record M-12 "정책 관리" "게시 (Publish)" "200, Published, bundle_revision" "HTTP $st $ph $br" "$( { [ "$st" = 200 ] && [ "$ph" = Published ]; } && echo 1 || echo 0)"
jq -n --arg s "$POLICY_SET" --argjson v "$((SET_VER + 100))" '{policy_set: $s, version: $v}' >"$TMP/pubx.json"
st=$(mgmt POST /mgmt/v1:publish "$TMP/pubx.json"); c=$(code)
record M-13 "오류" "없는 판 게시" "404 not_found" "HTTP $st $c" "$( { [ "$st" = 404 ] && [ "$c" = not_found ]; } && echo 1 || echo 0)"

# ---- P-01
step "게시 반영"
t0=$(date +%s); took=""
while [ $(( $(date +%s) - t0 )) -lt "$WAIT" ]; do
  ev /access/v1/evaluation "$TMP/e02.json" >/dev/null
  if chk "$TMP/body" true permit_conditional ALLOW_POLICY watermark; then took=$(( $(date +%s) - t0 )); break; fi
  sleep 2
done
ev /access/v1/evaluation "$TMP/e01.json" >/dev/null; REV1=$(jq -r '.context.policy_revision // ""' "$TMP/body" 2>/dev/null)
record P-01 "게시 반영" "게시가 판단에 반영됨 (${WAIT}초 안)" "정책 결과가 나옴, policy_revision 바뀜" \
  "$( [ -n "$took" ] && echo "${took}초" || echo "반영 안 됨"), $REV0 → $REV1" "$( { [ -n "$took" ] && [ "$REV0" != "$REV1" ]; } && echo 1 || echo 0)"

# ---- E
step "판단 API"
for d in "${DEC[@]}"; do
  IFS='|' read -r id f title dec res rc obl <<<"$d"
  st=$(ev /access/v1/evaluation "$TMP/$f.json")
  record "$id" "판단" "$title" "$dec/$res/$rc${obl:+/$obl}" "HTTP $st $(short "$TMP/body")" \
    "$( { [ "$st" = 200 ] && chk "$TMP/body" "$dec" "$res" "$rc" "$obl"; } && echo 1 || echo 0)"
done
jq -n '{subject: {type: "user", id: "kim", properties: {acr: "loa1", groups: ["staff"]}}, evaluations: [
  {resource: {type: "document", id: "/acceptance/docs/notice"}, action: {name: "read"}},
  {resource: {type: "document", id: "/acceptance/docs/x"}, action: {name: "approve"}},
  {resource: {type: "document", id: "/acceptance/docs/y"}, action: {name: "read"}}]}' >"$TMP/multi.json"
st=$(ev /access/v1/evaluations "$TMP/multi.json"); got=$(jq -c '[.evaluations[]?.decision]' "$TMP/body" 2>/dev/null)
record E-09 "판단" "다건 판단 execute_all (3건)" "3건, 허용·거부·허용" "HTTP $st $got" "$( { [ "$got" = '[true,false,true]' ]; } && echo 1 || echo 0)"
jq '.options = {evaluations_semantic: "deny_on_first_deny"}' "$TMP/multi.json" >"$TMP/multi2.json"
st=$(ev /access/v1/evaluations "$TMP/multi2.json"); got=$(jq -c '[.evaluations[]?.decision]' "$TMP/body" 2>/dev/null)
record E-10 "판단" "다건 판단 deny_on_first_deny" "첫 거부에서 멈춤 (2건)" "HTTP $st $got" "$( { [ "$got" = '[true,false]' ]; } && echo 1 || echo 0)"
st=$("${CURL[@]}" -o "$TMP/body" -w '%{http_code}' "$EVAL_BASE/.well-known/authzen-configuration" 2>/dev/null); e=$(jq -r '.access_evaluation_endpoint // ""' "$TMP/body" 2>/dev/null)
record E-11 "판단" "메타데이터 (authzen-configuration)" "200, access_evaluation_endpoint" "HTTP $st $e" "$( { [ -n "$e" ]; } && echo 1 || echo 0)"
st=$("${CURL[@]}" -o "$TMP/body" -w '%{http_code}' "$EVAL_BASE/.well-known/jwks.json" 2>/dev/null); k=$(jq -r '"\(.keys|length) \([.keys[].alg]|join(","))"' "$TMP/body" 2>/dev/null)
record E-12 "판단" "결정 토큰 키 (jwks.json)" "200, keys 1개 이상" "HTTP $st keys $k" "$( { [ "${k%% *}" -gt 0 ] 2>/dev/null; } && echo 1 || echo 0)"

# ---- R
step "판단 API 오류"
printf '{"subject":' >"$TMP/badjson"
st=$(ev /access/v1/evaluation "$TMP/badjson")
record R-01 "오류" "JSON 형식 오류" "400 (문자열 본문)" "HTTP $st $(head -c 60 "$TMP/body")" "$( { [ "$st" = 400 ]; } && echo 1 || echo 0)"
jq 'del(.action)' "$TMP/e01.json" >"$TMP/noact.json"; st=$(ev /access/v1/evaluation "$TMP/noact.json")
record R-02 "오류" "필수 필드(action) 빠짐" "400" "HTTP $st $(head -c 60 "$TMP/body")" "$( { [ "$st" = 400 ]; } && echo 1 || echo 0)"
st=$(ev /access/v1/evaluation "$TMP/e01.json" nocert)
record R-03 "오류" "클라이언트 인증서 없음" "401" "HTTP $st $(head -c 60 "$TMP/body")" "$( { [ "$st" = 401 ]; } && echo 1 || echo 0)"
jq '.context = {pep_id: "not-my-pep"}' "$TMP/e01.json" >"$TMP/pep.json"; st=$(ev /access/v1/evaluation "$TMP/pep.json")
record R-04 "오류" "context.pep_id가 인증서와 다름" "403" "HTTP $st $(head -c 60 "$TMP/body")" "$( { [ "$st" = 403 ]; } && echo 1 || echo 0)"

# ---- X
step "테넌트 격리"
oa=$(swap "$ADMIN_URL")
if [ -n "$oa" ]; then
  st=$(mgmt GET "/mgmt/v1/policy-sets/$POLICY_SET" "" "$oa"); c=$(code)
  record X-02 "격리" "내 토큰으로 다른 기관($OTHER) 관리 API" "401 또는 403" "HTTP $st $c" "$( { [ "$st" = 401 ] || [ "$st" = 403 ]; } && echo 1 || echo 0)"
else
  record X-02 "격리" "내 토큰으로 다른 기관 관리 API" "401 또는 403" "주소에서 기관 이름을 찾지 못함" skip
fi
oe=$(swap "$EVAL_BASE")
if [ -n "$oe" ]; then
  st=$(ev /access/v1/evaluation "$TMP/e01.json" "" "$oe")
  if [ "$st" = 000 ]; then a="연결 거절 ($(head -c 60 "$TMP/err" | tr -d '\n'))"; else a="HTTP $st"; fi
  record X-03 "격리" "내 인증서로 다른 기관($OTHER) 판단 API" "TLS 거절 또는 401·403" "$a" "$( { [ "$st" = 000 ] || [ "$st" = 401 ] || [ "$st" = 403 ]; } && echo 1 || echo 0)"
else
  record X-03 "격리" "내 인증서로 다른 기관 판단 API" "TLS 거절 또는 401·403" "주소에서 기관 이름을 찾지 못함" skip
fi

# ---- P-02
step "롤백"
if [ "$BEFORE_PUB" = 1 ]; then
  jq -n --arg s "$POLICY_SET" --argjson v "$BEFORE_VER" '{policy_set: $s, version: $v}' >"$TMP/rb.json"
  st=$(mgmt POST /mgmt/v1:publish "$TMP/rb.json"); took=""
  if [ "$st" = 200 ]; then
    t0=$(date +%s)
    while [ $(( $(date +%s) - t0 )) -lt "$WAIT" ]; do
      ev /access/v1/evaluation "$TMP/e02.json" >/dev/null
      [ "$(jq -r .decision "$TMP/body" 2>/dev/null)" = false ] && { took=$(( $(date +%s) - t0 )); break; }
      sleep 2
    done
  fi
  record P-02 "게시 반영" "롤백 (이전 판 $BEFORE_VER 게시)" "200, E-02가 거부로 돌아감" "HTTP $st $( [ -n "$took" ] && echo "${took}초" || echo "돌아가지 않음")" \
    "$( { [ "$st" = 200 ] && [ -n "$took" ]; } && echo 1 || echo 0)"
else
  record P-02 "게시 반영" "롤백" "200, E-02가 거부로 돌아감" "시작할 때 정책 세트가 게시 상태가 아니라 건너뜀" skip
fi

finish
