#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# Purpose: K-ZTOP public demo API quickstart (bash + curl + jq).
#   1) token  2) apply a policy  3) validate and publish  4) ask for decisions  5) compare
# Secrets come only from environment variables (see env.example). Nothing secret is printed.
#
#   ./quickstart.sh            run steps 1-5
#   ./quickstart.sh --cleanup  take the quickstart policy out again (and publish)

set -euo pipefail
cd "$(dirname "$0")"

for c in curl jq; do
  command -v "$c" >/dev/null || { echo "필요한 명령이 없습니다: $c" >&2; exit 2; }
done

# values from the access information you received (see env.example)
TENANT="${ZTOP_TENANT:?ZTOP_TENANT(테넌트 이름)를 넣으세요}"
TOKEN_URL="${ZTOP_TOKEN_URL:?ZTOP_TOKEN_URL(토큰 발급 주소)을 넣으세요}"
ADMIN_URL="${ZTOP_ADMIN_URL:?ZTOP_ADMIN_URL(정책 관리 API 주소)을 넣으세요}"
EVAL_URL="${ZTOP_EVAL_URL:?ZTOP_EVAL_URL(판단 API 주소)을 넣으세요}"
: "${ZTOP_CLIENT_ID:?ZTOP_CLIENT_ID를 넣으세요}"
: "${ZTOP_CLIENT_SECRET:?ZTOP_CLIENT_SECRET을 넣으세요}"
ADMIN_URL="${ADMIN_URL%/}"
POLICY_SET="${ZTOP_POLICY_SET:-ztop-base}"
POLICY=quickstart-rules
WAIT="${ZTOP_WAIT_SECONDS:-60}"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

CURL=(curl -sS --max-time 20)
# ZTOP_CA_FILE is trusted in addition to the system CAs (curl --cacert alone would replace them,
# and most demo hosts use public certificates)
if [ -n "${ZTOP_CA_FILE:-}" ]; then
  sys_ca=$(curl-config --ca 2>/dev/null || true)
  for c in "$sys_ca" /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem \
           /mingw64/etc/ssl/certs/ca-bundle.crt /usr/local/etc/openssl/cert.pem; do
    [ -n "$c" ] && [ -f "$c" ] && { cat "$c" >"$TMP/ca.pem"; break; }
  done
  cat "$ZTOP_CA_FILE" >>"$TMP/ca.pem"
  CURL+=(--cacert "$TMP/ca.pem")
fi
# extra curl options for operators, e.g. ZTOP_CURL_OPTS="--connect-to ::203.0.113.10:" (split on spaces)
# shellcheck disable=SC2206
[ -n "${ZTOP_CURL_OPTS:-}" ] && CURL+=($ZTOP_CURL_OPTS)
EVAL_TLS=()
if [ -n "${ZTOP_PEP_CERT:-}" ]; then
  EVAL_TLS=(--cert "$ZTOP_PEP_CERT" --key "${ZTOP_PEP_KEY:?ZTOP_PEP_KEY도 넣으세요}")
fi

step() { printf '\n== %s\n' "$*"; }
fail() { echo "실패: $*" >&2; exit 1; }

# call METHOD URL [BODY_FILE]: prints the HTTP status, body goes to $TMP/body
call() {
  local args=("${CURL[@]}" -o "$TMP/body" -w '%{http_code}' -X "$1"
    -H "Authorization: Bearer $TOKEN" -H "Accept: application/json")
  [ $# -ge 3 ] && args+=(-H 'Content-Type: application/json' --data-binary "@$3")
  "${args[@]}" "$2"
}

show_problem() {
  jq -r '"  " + (.title // "") + ": " + (.detail // "") + ([.errors[]? | "\n  - " + .path + " " + .code + ": " + .message] | join(""))' \
    "$TMP/body" 2>/dev/null || sed 's/^/  /' "$TMP/body"
}

# ---------------------------------------------------------------- 1) token
step "1) 토큰 발급 (OAuth 2.0 client credentials)"
# id and secret go to curl on stdin, not on the command line
status=$(printf 'user = "%s:%s"\n' "$ZTOP_CLIENT_ID" "$ZTOP_CLIENT_SECRET" |
  "${CURL[@]}" -K - -o "$TMP/token" -w '%{http_code}' -d grant_type=client_credentials "$TOKEN_URL") || true
[ "$status" = 200 ] || { sed 's/^/  /' "$TMP/token" >&2; fail "토큰 발급 HTTP $status ($TOKEN_URL)"; }
TOKEN=$(jq -r .access_token "$TMP/token")
echo "  받음: 유효 $(jq -r .expires_in "$TMP/token")초"

# the policy set the default model uses, with or without the quickstart policy
status=$(call GET "$ADMIN_URL/mgmt/v1/policy-sets/$POLICY_SET")
[ "$status" = 200 ] || { show_problem >&2; fail "정책 세트 $POLICY_SET 조회 HTTP $status"; }
cp "$TMP/body" "$TMP/set.json"

# make_set ADD(true|false): the PolicySet envelope with or without the quickstart policy
make_set() {
  jq --arg t "$TENANT" --arg p "$POLICY" --argjson add "$1" '{
      apiVersion: "kr.ztop/v1", kind: "PolicySet",
      metadata: {tenant_id: $t, name: .metadata.name, version: .metadata.version},
      spec: (.spec | .policies = ((.policies - [$p]) + (if $add then [$p] else [] end)))
    }' "$TMP/set.json"
}

publish() { # publish VERSION
  jq -n --arg s "$POLICY_SET" --argjson v "$1" '{policy_set: $s, version: $v}' >"$TMP/publish.json"
  status=$(call POST "$ADMIN_URL/mgmt/v1:publish" "$TMP/publish.json")
  case "$status" in
    200) echo "  게시됨: $(jq -r .bundle_revision "$TMP/body")" ;;
    202) fail "게시가 결재를 기다립니다(approval_required). 데모 운영 쪽에 문의하세요." ;;
    *) show_problem >&2; fail "게시 HTTP $status" ;;
  esac
}

if [ "${1:-}" = "--cleanup" ]; then
  step "정리: $POLICY 를 $POLICY_SET 에서 빼고 게시"
  jq -n --argjson s "$(make_set false)" '{resources: [$s]}' >"$TMP/apply.json"
  status=$(call POST "$ADMIN_URL/mgmt/v1:apply" "$TMP/apply.json")
  [ "$status" = 200 ] || { show_problem >&2; fail "적용 HTTP $status"; }
  publish "$(jq '.results[0].version' "$TMP/body")"
  status=$(call DELETE "$ADMIN_URL/mgmt/v1/policies/$POLICY")
  case "$status" in 204|404) echo "  정책 $POLICY 삭제 (HTTP $status)" ;; *) show_problem >&2; fail "삭제 HTTP $status" ;; esac
  exit 0
fi

# ---------------------------------------------------------------- 2) apply
step "2) 기본 정책 등록 (POST /mgmt/v1:apply, Policy + PolicySet)"
# changing an existing resource needs its current metadata.version (optimistic lock)
PVER=null
status=$(call GET "$ADMIN_URL/mgmt/v1/policies/$POLICY")
case "$status" in
  200) PVER=$(jq .metadata.version "$TMP/body") ;;
  404) ;;
  *) show_problem >&2; fail "정책 $POLICY 조회 HTTP $status" ;;
esac
jq -n --arg t "$TENANT" --arg p "$POLICY" --argjson pv "$PVER" --rawfile rego policy/quickstart-rules.rego --argjson s "$(make_set true)" '{
  resources: [
    {apiVersion: "kr.ztop/v1", kind: "Policy",
     metadata: ({tenant_id: $t, name: $p} + (if $pv == null then {} else {version: $pv} end)),
     spec: {engine: "opa", language: "rego", source: {inline: $rego}}},
    $s
  ]}' >"$TMP/apply.json"
status=$(call POST "$ADMIN_URL/mgmt/v1:apply" "$TMP/apply.json")
[ "$status" = 200 ] || { show_problem >&2; fail "적용 HTTP $status"; }
jq -r '.results[] | "  \(.kind) \(.name) 판 \(.version) \(.phase // "")"' "$TMP/body"
VERSION=$(jq --arg s "$POLICY_SET" '.results[] | select(.kind == "PolicySet" and .name == $s) | .version' "$TMP/body")

# ---------------------------------------------------------------- 3) validate, publish
step "3) 검증 (POST /mgmt/v1:validate) 과 게시 (POST /mgmt/v1:publish)"
status=$(call POST "$ADMIN_URL/mgmt/v1:validate" "$TMP/apply.json")
[ "$status" = 200 ] || { show_problem >&2; fail "검증 HTTP $status"; }
if [ "$(jq -r .valid "$TMP/body")" != true ]; then
  jq -r '.results[] | select(.valid == false) | .issues[]? | "  \(.path) \(.code): \(.message)"' "$TMP/body" >&2
  fail "검증 실패"
fi
echo "  검증 통과"
publish "$VERSION"

# ---------------------------------------------------------------- 4) evaluate, 5) compare
step "4) 판단 호출 (POST /access/v1/evaluation) 과 5) 기대 결과 비교"
evaluate() { # evaluate NAME -> HTTP status, body in $TMP/eval
  "${CURL[@]}" "${EVAL_TLS[@]}" -o "$TMP/eval" -w '%{http_code}' -H 'Content-Type: application/json' \
    -H "X-Request-ID: quickstart-$1-$$" --data-binary "@requests/$1.json" "$EVAL_URL"
}
# the PDP takes the new bundle within a few seconds: wait until the approve rule answers
deadline=$((SECONDS + WAIT))
until [ "$(evaluate 02-approve-by-approver)" = 200 ] && [ "$(jq -r .decision "$TMP/eval")" = true ]; do
  if [ $SECONDS -ge $deadline ]; then
    sed 's/^/  /' "$TMP/eval" >&2; echo >&2
    fail "${WAIT}초 안에 새 정책이 판단에 반영되지 않았습니다"
  fi
  sleep 3
done

pass=0; total=0
printf '  %-24s %-7s %-7s %-16s %s\n' request expect got reason result
while IFS=$'\t' read -r name want code _why; do
  case "$name" in ''|'#'*) continue ;; esac
  total=$((total + 1))
  status=$(evaluate "$name")
  if [ "$status" = 200 ]; then
    got=$(jq -r .decision "$TMP/eval")
    reasons=$(jq -r '[.context.reason_codes[]?] | join(",")' "$TMP/eval")
  else
    got="HTTP$status"; reasons=$(head -c 80 "$TMP/eval")
  fi
  verdict=FAIL
  if [ "$got" = "$want" ] && [[ ",$reasons," == *",$code,"* ]]; then verdict=PASS; pass=$((pass + 1)); fi
  printf '  %-24s %-7s %-7s %-16s %s\n' "$name" "$want" "$got" "${reasons:-"-"}" "$verdict"
done <expected.tsv

echo
echo "결과: $pass/$total 통과 (테넌트 $TENANT)"
[ "$pass" = "$total" ]
