# K-ZTOP 공개 데모 API 가이드

공동연구기관 개발자가 K-ZTOP 공개 데모에서 **기본 정책을 만들고, 판단을 요청해, 정책대로 결과가 나오는지** 확인하는 방법을 단계별로 설명합니다.

- 대상 명세: K-ZTOP spec 공개판 0.9 초안 (`api/runtime/access.openapi.yaml`, `api/mgmt/mgmt.openapi.yaml`)
- 바로 돌려 볼 샘플: 이 폴더의 `quickstart.sh`(bash), `quickstart.py`(Python)
- 접속 정보 받는 법과 이용 조건: [이용 가이드](usage-guide.md)
- 이 문서의 응답 예는 시험 서버에서 실제로 받은 응답을 줄인 것입니다(ID 값은 바꿈).
- 함수별 상세는 [API 레퍼런스](api-reference.md), 필드 뜻은 [데이터 모델](data-model.md), 정책 쓰는 법은 [정책 작성 가이드](policy-guide.md), SDK는 [SDK 레퍼런스](sdk-reference.md), 연동 확인은 [검수 가이드](acceptance-guide.md)를 보세요. 전체 지도는 [문서 안내](README.md).

## 1. 전체 흐름

| 단계 | 하는 일 | API |
|---|---|---|
| ① | 토큰 발급 | OAuth 2.0 클라이언트 자격 증명(client credentials) |
| ② | 기본 정책 등록 | 정책 관리 API `POST /mgmt/v1:apply` |
| ③ | 검증과 게시 | `POST /mgmt/v1:validate`, `POST /mgmt/v1:publish` |
| ④ | 판단 호출 | 판단 API(AuthZEN 1.0) `POST /access/v1/evaluation` |
| ⑤ | 결과 확인 | 응답의 `decision`, `context.reason_codes` |

기관마다 테넌트(tenant)가 하나씩 있습니다. 받은 자격 증명은 자기 테넌트에서만 통하고, 다른 기관의 정책·판단은 보이지 않습니다.

| 용도 | 주소 (`<기관>` = 기관 코드 = 테넌트 이름) |
|---|---|
| 토큰 발급 | `https://auth.kztop.kr/realms/ztop/protocol/openid-connect/token` |
| 정책 관리 API | `https://<기관>-admin.kztop.kr/mgmt/v1` |
| 판단 API | `https://<기관>.kztop.kr/access/v1/evaluation` |

기관 코드: `sandslab`, `hunesion`, `softcamp`, `kisa`, `tta`, `daegu-univ`, `kangnam-univ`, `korea-univ`

### 판단이 내려지는 방식 (먼저 알아 두기)

데모 테넌트에는 기본 정책 모델(N2SF형)과 기본 허용 정책 세트 `ztop-base`가 들어 있습니다.

1. 판단 요청이 오면 정책 모델이 자원 등급(`resource.properties.n2sf_grade`, 없으면 공개 `O`)에 맞는 최소 조건을 먼저 봅니다. 공개(O) 등급은 인증 강도 `loa1` 이상이면 됩니다.
2. 그다음 정책 세트 `ztop-base`의 정책들이 작업 권한을 정합니다. 기본 정책 `ztop-base-actions`는 **읽기(read)·접속(connect)은 누구나**, 그 밖의 작업은 자원이 허용한 작업(`resource.properties.allowed_actions`)일 때만 허용합니다.
3. 결합 규칙은 거부 우선(deny-overrides)입니다. 한 정책이라도 거부하면 거부, 허용하는 정책이 하나도 없으면 `DENY_NO_POLICY` 거부입니다.

그래서 기관이 만드는 정책은 **`ztop-base` 정책 세트에 더해야** 판단에 쓰입니다. 다른 이름의 정책 세트를 만들어 게시해도 정책 모델이 가리키지 않으므로 판단에는 쓰이지 않습니다.

## 2. 준비

- `curl`, `jq` (bash 샘플), 또는 Python 3.9 이상 (Python 샘플, 표준 라이브러리만 사용)
- 접속 정보로 받은 값을 환경 변수로 둡니다(`env.example` 참고). 값은 셸 기록·저장소에 남기지 마세요.

```bash
export ZTOP_TENANT=sandslab    # 기관 코드 (테넌트 이름)
export ZTOP_TOKEN_URL=https://auth.kztop.kr/realms/ztop/protocol/openid-connect/token
export ZTOP_ADMIN_URL=https://$ZTOP_TENANT-admin.kztop.kr
export ZTOP_EVAL_URL=https://$ZTOP_TENANT.kztop.kr/access/v1/evaluation
export ZTOP_CLIENT_ID=...      # 관리 API 클라이언트 ID
export ZTOP_CLIENT_SECRET=...  # 관리 API 클라이언트 비밀 값
export ZTOP_PEP_CERT=./pep.crt # 판단 API 클라이언트 인증서 (PEM)
export ZTOP_PEP_KEY=./pep.key  # 그 개인 키 (PEM)
export ZTOP_CA_FILE=./ztop-ca.crt  # K-ZTOP 설치 CA 인증서 (토큰 주소용)
```

아래 예는 모두 이 변수를 씁니다.

## 3. ① 토큰 발급

정책 관리 API는 OAuth 2.0 클라이언트 자격 증명으로 받은 접근 토큰(access token)을 `Authorization: Bearer`로 보냅니다.

```bash
TOKEN=$(curl -sS "$ZTOP_TOKEN_URL" --cacert "$ZTOP_CA_FILE" -u "$ZTOP_CLIENT_ID:$ZTOP_CLIENT_SECRET" \
  -d grant_type=client_credentials | jq -r .access_token)
```

응답 예:

```json
{"access_token": "eyJhbGciOi...", "expires_in": 300, "token_type": "Bearer", "scope": "organization profile email"}
```

- 토큰 주소(`auth.kztop.kr`)는 K-ZTOP 설치 CA 인증서를 씁니다. 함께 받은 CA 파일로 확인하세요(위 `--cacert`). 기관 주소는 공인 인증서라 따로 줄 것이 없습니다. 한 프로그램에서 둘 다 부를 때는 CA 파일을 시스템 CA에 **더해** 믿게 하세요. curl `--cacert`는 시스템 CA를 대체하므로 기관 주소 호출에는 쓰지 않습니다.
- 토큰 유효 시간은 5분입니다(`expires_in`, 초). 만료되면 다시 받으세요.
- 토큰에는 기관 테넌트가 들어 있습니다(`organization` 클레임). 다른 테넌트로 보내면 `403`입니다.
- ID나 비밀 값이 틀리면 `401`과 `{"error": "invalid_client", ...}`(OAuth 2.0 오류 형식)가 옵니다.

## 4. ② 기본 정책 등록 (`POST /mgmt/v1:apply`)

### 4.1 지금 정책 세트 보기

```bash
curl -sS "$ZTOP_ADMIN_URL/mgmt/v1/policy-sets/ztop-base" -H "Authorization: Bearer $TOKEN"
```

```json
{
  "apiVersion": "kr.ztop/v1",
  "kind": "PolicySet",
  "metadata": {"tenant_id": "<테넌트>", "name": "ztop-base", "uid": "01a2...", "version": 1,
               "created_by": "system:defaults", "updated_at": "2026-11-22T09:04:57Z"},
  "spec": {"policies": ["ztop-base-actions"], "combining": "deny-overrides"},
  "status": {"phase": "Published", "observed_version": 1}
}
```

`metadata.version`을 기억해 두세요. 이미 있는 리소스를 고칠 때 필요합니다(4.3).

### 4.2 정책 작성

정책은 Rego(OPA) 모듈 하나입니다. 판단 계약은 `decision` 규칙 하나를 두는 것입니다.

```rego
decision := {"allow": true|false, "reason_codes": [...], "obligations": [], "ttl": 초}
```

해당하지 않으면 `decision`을 정의하지 않습니다(그 정책은 판단에 관여하지 않음). 입력 `input`은 판단 요청 본문(subject·resource·action·context) 그대로입니다.

샘플 정책 `policy/quickstart-rules.rego`:

```rego
package quickstart.rules

import rego.v1

groups := object.get(input.subject, ["properties", "groups"], [])

private_resource if startswith(input.resource.id, "/quickstart/private/")

# 1) 결재(approve)는 approvers 그룹만 허용 (private 자원 제외)
decision := {"allow": true, "reason_codes": ["ALLOW_POLICY"], "obligations": [], "ttl": 300} if {
	input.action.name == "approve"
	"approvers" in groups
	not private_resource
}

# 2) interns 그룹은 /quickstart/private/ 아래 자원을 쓰지 못함 (기본 허용보다 우선)
decision := {"allow": false, "reason_codes": ["DENY_GROUP"], "obligations": [], "ttl": 0} if {
	private_resource
	"interns" in groups
}
```

주의: 한 모듈 안의 `decision` 규칙 둘이 같은 요청에서 **서로 다른 값**을 내면 정책 실행 오류(`EVAL_POLICY_ERROR`)로 거부됩니다. 위 예처럼 조건이 겹치지 않게 쓰세요.

### 4.3 등록 요청

정책(Policy)과 정책 세트(PolicySet)를 한 번에 보냅니다. 정책 세트에는 **기존 정책을 그대로 두고** 새 정책 이름을 더하고, 4.1에서 본 `metadata.version`을 넣습니다.

```bash
jq -n --arg t "$ZTOP_TENANT" --rawfile rego policy/quickstart-rules.rego '{
  resources: [
    {apiVersion: "kr.ztop/v1", kind: "Policy",
     metadata: {tenant_id: $t, name: "quickstart-rules"},
     spec: {engine: "opa", language: "rego", source: {inline: $rego}}},
    {apiVersion: "kr.ztop/v1", kind: "PolicySet",
     metadata: {tenant_id: $t, name: "ztop-base", version: 1},
     spec: {policies: ["ztop-base-actions", "quickstart-rules"], combining: "deny-overrides"}}
  ]}' > apply.json

curl -sS -X POST "$ZTOP_ADMIN_URL/mgmt/v1:apply" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' --data-binary @apply.json
```

응답 예:

```json
{
  "results": [
    {"kind": "Policy", "name": "quickstart-rules", "uid": "01a2...", "version": 1, "phase": "Draft"},
    {"kind": "PolicySet", "name": "ztop-base", "uid": "01a2...", "version": 2, "phase": "Draft"}
  ]
}
```

- **이미 있는 리소스를 고칠 때는 지금의 `metadata.version`을 넣어야 합니다**(낙관적 잠금, optimistic lock). 빠지거나 다르면 `409`입니다. 처음 만드는 리소스에는 넣지 않습니다. 샘플은 먼저 조회해서 넣습니다.
- `metadata.tenant_id`는 반드시 자기 테넌트 이름입니다. 빠지면 `422`, 다르면 `403 tenant_mismatch`입니다.
- 내용이 같으면 판(`version`)이 올라가지 않습니다. 이때도 `metadata.version`은 넣어야 하고, 넣으면 다시 보내도 안전합니다.
- 적용할 때도 검증(5.1)과 같은 정책 검사를 합니다. Rego 문법 오류가 있으면 저장하지 않고 `422 validation_failed`와 `errors[]`(줄 번호)로 거절합니다.
- 다음 단계 게시에는 응답의 정책 세트 `version`을 씁니다.
- `Content-Type: application/yaml`로 여러 문서 YAML(`---` 구분)을 보내도 됩니다.

## 5. ③ 검증과 게시

### 5.1 검증 (`POST /mgmt/v1:validate`)

적용하지 않고 문법·스키마·참조를 확인합니다. 등록 때와 같은 본문을 보냅니다.

```bash
curl -sS -X POST "$ZTOP_ADMIN_URL/mgmt/v1:validate" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' --data-binary @apply.json
```

```json
{"valid": true, "results": [{"kind": "Policy", "name": "quickstart-rules", "valid": true, "issues": []}, ...]}
```

문제가 있어도 HTTP는 `200`이고 `valid: false`와 `issues[]`가 옵니다. Rego 문법 오류는 줄 번호와 함께 보입니다.

```json
{"valid": false, "results": [{"kind": "Policy", "name": "bad", "valid": false, "issues": [
  {"path": "/resources/0/spec/source/inline", "code": "rego_parse", "severity": "error",
   "message": "line 3: unexpected if keyword: non-terminated object"}]}]}
```

### 5.2 게시 (`POST /mgmt/v1:publish`)

```bash
curl -sS -X POST "$ZTOP_ADMIN_URL/mgmt/v1:publish" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"policy_set": "ztop-base", "version": 2}'
```

```json
{"policy_set": "ztop-base", "version": 2, "bundle_revision": "<테넌트>:ztop-base@1", "phase": "Published"}
```

- 게시하면 정책 세트 번들과 함께 테넌트 번들이 다시 만들어지고, 판단 지점(PDP)이 **약 10초 안에** 새 번들을 받습니다. 바로 판단하면 이전 정책으로 답할 수 있으니 잠시 기다리거나 다시 시도하세요(샘플은 최대 60초 다시 시도).
- `version`에 지금보다 낮은 판을 주면 그 판으로 되돌립니다(롤백). 게시한 적이 없는 판은 `422 never_published`입니다.
- 공개 데모에서는 게시하면 바로 반영됩니다.

## 6. ④ 판단 호출 (`POST /access/v1/evaluation`)

판단 API는 OpenID AuthZEN Authorization API 1.0을 따릅니다. 인증은 **클라이언트 인증서(mTLS)** 입니다. 관리 API 토큰으로는 부를 수 없습니다.

```bash
curl -sS "$ZTOP_EVAL_URL" --cert "$ZTOP_PEP_CERT" --key "$ZTOP_PEP_KEY" \
  -H 'Content-Type: application/json' --data-binary @requests/02-approve-by-approver.json
```

요청 (`requests/02-approve-by-approver.json`):

```json
{
  "subject": {"type": "user", "id": "lee", "properties": {"acr": "loa1", "groups": ["staff", "approvers"]}},
  "resource": {"type": "document", "id": "/quickstart/docs/expense-001"},
  "action": {"name": "approve"}
}
```

허용 응답:

```json
{
  "decision": true,
  "context": {
    "decision_id": "01a2...",
    "result": "permit",
    "reason_codes": ["ALLOW_POLICY"],
    "obligations": [],
    "policy_revision": "<테넌트>:tenant@4",
    "ttl": 300,
    "context_snapshot_id": "01a2...",
    "context_revisions": [{"entity_type": "user", "entity_id": "lee", "revision": 0}]
  }
}
```

거부도 HTTP `200`입니다:

```json
{"decision": false, "context": {"decision_id": "01a2...", "result": "deny", "reason_codes": ["DENY_NO_POLICY"],
 "obligations": [], "policy_revision": "<테넌트>:tenant@4", "ttl": 0}}
```

`context.result`는 `permit`, `deny`, `pending`(추가 인증 등 조건이 필요), `error` 중 하나입니다. `policy_revision`은 판단에 쓴 테넌트 번들 판으로, 게시할 때마다 올라갑니다.

요청 항목:

| 항목 | 필수 | 설명 |
|---|---|---|
| `subject.type`, `subject.id` | 예 | 주체 종류(`user` 등)와 ID |
| `subject.properties.acr` | 사실상 예 | 인증 강도 `loa1`~`loa3`. 없으면 `result: pending`, `STEP_UP_REQUIRED`와 의무 `step_up`이 옵니다 |
| `subject.properties.groups` | 아니오 | 정책이 보는 그룹 목록 |
| `resource.type`, `resource.id` | 예 | 자원 종류와 ID |
| `resource.properties.n2sf_grade` | 아니오 | 자원 등급 `C`·`S`·`O`. 없으면 `O`. 데모는 `O`로 시험하세요 (7절 끝) |
| `resource.properties.allowed_actions` | 아니오 | 기본 정책이 읽기 말고 허용할 작업 목록 |
| `action.name` | 예 | 작업 이름(`read`, `approve` 등) |
| `context` | 아니오 | `time`, `network_zone` 등. `context.pep_id`를 보내면 인증서의 PEP ID와 같아야 함(다르면 `403`). 보통 비워 두세요 |

여러 건을 한 번에 물을 때는 `POST /access/v1/evaluations`(AuthZEN 7절)를 씁니다. 본문은 `{"evaluations": [요청, 요청, ...]}`, 응답은 같은 순서의 `{"evaluations": [결정, 결정, ...]}`입니다. 메타데이터는 `GET /.well-known/authzen-configuration`, 결정 토큰 검증 키는 `GET /.well-known/jwks.json`입니다(인증 없음).

## 7. ⑤ 결과 확인: 샘플 기대 결과

`quickstart.sh` 또는 `quickstart.py`가 ①~⑤를 차례로 하고 아래 표와 비교합니다(`expected.tsv`).

| 요청 파일 | 주체 그룹 | 자원 | 작업 | 기대 | 근거 코드 | 이유 |
|---|---|---|---|---|---|---|
| `01-read-notice` | staff | `/quickstart/docs/notice` | read | 허용 | `ALLOW_POLICY` | 읽기는 누구나 (기본 정책) |
| `02-approve-by-approver` | staff, approvers | `/quickstart/docs/expense-001` | approve | 허용 | `ALLOW_POLICY` | 샘플 규칙 1 |
| `03-approve-by-staff` | staff | `/quickstart/docs/expense-001` | approve | 거부 | `DENY_NO_POLICY` | 허용하는 규칙 없음 |
| `04-private-by-intern` | interns | `/quickstart/private/salary` | read | 거부 | `DENY_GROUP` | 샘플 규칙 2가 기본 허용보다 우선 |
| `05-private-by-staff` | staff | `/quickstart/private/salary` | read | 허용 | `ALLOW_POLICY` | 규칙 2는 interns만 해당 |
| `06-delete-by-approver` | staff, approvers | `/quickstart/docs/notice` | delete | 거부 | `DENY_NO_POLICY` | delete를 허용하는 규칙 없음 |

실행 예:

```text
$ ./quickstart.sh
== 1) 토큰 발급 (OAuth 2.0 client credentials)
  받음: 유효 300초
== 2) 기본 정책 등록 (POST /mgmt/v1:apply, Policy + PolicySet)
  Policy quickstart-rules 판 1 Draft
  PolicySet ztop-base 판 2 Draft
== 3) 검증 (POST /mgmt/v1:validate) 과 게시 (POST /mgmt/v1:publish)
  검증 통과
  게시됨: <테넌트>:ztop-base@1
== 4) 판단 호출 (POST /access/v1/evaluation) 과 5) 기대 결과 비교
  request                  expect  got     reason           result
  01-read-notice           true    true    ALLOW_POLICY     PASS
  02-approve-by-approver   true    true    ALLOW_POLICY     PASS
  03-approve-by-staff      false   false   DENY_NO_POLICY   PASS
  04-private-by-intern     false   false   DENY_GROUP       PASS
  05-private-by-staff      true    true    ALLOW_POLICY     PASS
  06-delete-by-approver    false   false   DENY_NO_POLICY   PASS

결과: 6/6 통과 (테넌트 <테넌트>)
```

시험을 마치면 `./quickstart.sh --cleanup`으로 샘플 정책을 빼고 다시 게시할 수 있습니다.

### 등급 S·C 자원에 대해

민감(S)·기밀(C) 등급 판단에는 기기 상태, 위험 점수, 인가 등급 같은 상황 정보(context)가 필요합니다. 공개 데모에는 이런 정보원이 연결되어 있지 않으므로, S·C 요청은 정책과 관계없이 `DENY_DEVICE`, `EVAL_ATTRIBUTE_MISSING` 등으로 거부됩니다. 1차년도 공개 데모의 시험 범위는 공개(O) 등급 정책입니다.

## 8. 오류

### 8.1 정책 관리 API (RFC 9457 problem+json)

```json
{
  "type": "https://github.com/k-ztop/spec/blob/main/problems/tenant_mismatch.md",
  "title": "테넌트가 일치하지 않습니다",
  "status": 403,
  "detail": "metadata.tenant_id does not match this tenant.",
  "instance": "/mgmt/v1:apply",
  "request_id": "01a2...",
  "errors": [{"path": "/resources/0/metadata/tenant_id", "code": "tenant_mismatch", "message": "other tenant"}]
}
```

`title`은 `Accept-Language`에 따라 한국어(기본)나 영어로 옵니다. 프로그램에서는 `title` 대신 `type`의 마지막 부분(코드)과 `status`, `errors[].code`로 판단하세요.

| HTTP | 코드 | 뜻 | 할 일 |
|---|---|---|---|
| 400 | `invalid_request` | 본문 형식 오류 (JSON, `apiVersion`, `kind`, 필수 항목) | `errors[].path`가 가리키는 곳을 고침 |
| 401 | `unauthenticated` | 토큰 없음·만료·서명 오류 | 토큰을 다시 받음 |
| 403 | `forbidden` | 그 종류·작업 권한 없음 (`errors[].code` = `missing_permission`, 메시지에 `Kind:verb`) | 데모 클라이언트는 Policy·PolicySet·PolicyModel만 다룸 |
| 403 | `tenant_mismatch` | `metadata.tenant_id`가 다른 테넌트 | 자기 테넌트 이름 사용 |
| 404 | `not_found` | 이름이 없음, 또는 게시할 판이 없음 | 이름·판 확인 |
| 409 | `version_conflict` | `metadata.version`이 빠졌거나 지금 판과 다름 | 다시 조회해 `version`을 넣고 적용 |
| 409 | `in_use` | 지우려는 정책을 정책 세트가 쓰고 있음 (`errors[].path`가 그 정책 세트) | 정책 세트에서 빼고 게시한 뒤 지움 |
| 422 | `validation_failed` | 스키마·정책 검사 실패, `tenant_id` 빠짐, 문자열 길이·목록 개수가 상한을 넘음(`errors[].code` `max_length`·`max_items`) | `errors[]` 확인, 먼저 `:validate`로 점검 |
| 429 | `rate_limited` | 요청 한도 초과 | `Retry-After`만큼 기다림 |
| 500, 503 | `internal_error`, `unavailable` | 서버 문제 | `request_id`와 함께 문의 |

### 8.2 판단 API (AuthZEN)

판단 API 오류는 AuthZEN 규칙대로 `400`, `401`, `403`, `500`뿐이고 본문은 짧은 문자열입니다. **거부는 오류가 아니라 `200` + `decision: false`** 입니다.

| HTTP | 본문 예 | 흔한 원인 |
|---|---|---|
| 400 | `body is not a JSON object` | JSON 형식 오류, `subject`·`resource`·`action` 빠짐 |
| 401 | `client certificate required` | 클라이언트 인증서를 보내지 않음 |
| 403 | `context.pep_id does not match the client certificate` | `context.pep_id`가 인증서와 다름, 등록이 취소됨 |
| 500 | | 서버 문제 (`X-Request-ID`와 함께 문의) |

다른 기관의 인증서를 보내면 HTTP 응답 없이 TLS 연결 단계에서 거절됩니다(curl `SSL` 오류). 판단 주소와 인증서가 같은 기관 것인지 확인하세요.

### 8.3 자주 보는 근거 코드

| 코드 | 뜻 |
|---|---|
| `ALLOW_POLICY` | 정책이 허용 |
| `DENY_NO_POLICY` | 허용하는 정책이 없음 (기본 거부) |
| `DENY_GROUP` 등 | 정책이 거부하며 넣은 코드 |
| `STEP_UP_REQUIRED` | 인증 강도가 모자람 (`acr` 확인), `result: pending` |
| `DENY_DEVICE` | 자원 등급이 요구하는 기기 조건을 확인하지 못함 (S·C 등급) |
| `EVAL_POLICY_ERROR` | 정책 실행 오류 (Rego 규칙 충돌 등) → 거부 |
| `EVAL_ATTRIBUTE_MISSING` | 판단에 필요한 상황 정보가 없음 → 거부 |

전체 목록은 명세 `data-model/catalog/reason_codes.yaml`에 있습니다.

## 9. 자주 막히는 점

1. **게시했는데 결과가 그대로다.** PDP가 새 번들을 받기까지 최대 10초쯤 걸립니다. 응답의 `context.policy_revision`이 올라갔는지 보세요.
2. **정책 세트를 보냈더니 `409`다.** 이미 있는 리소스는 지금의 `metadata.version`을 넣어야 합니다. 먼저 조회하세요.
3. **새 정책 세트를 만들었는데 판단에 안 쓰인다.** 판단에 쓰이는 것은 정책 모델이 가리키는 `ztop-base`뿐입니다. 정책은 `ztop-base`의 `policies`에 더하세요.
4. **`ztop-base`를 덮어써서 읽기까지 막혔다.** `policies`에서 `ztop-base-actions`를 빼면 읽기 허용도 사라집니다. 정책 세트를 보낼 때는 먼저 조회해서 목록을 유지하세요.
5. **모든 요청이 `STEP_UP_REQUIRED`다.** `subject.properties.acr`(`loa1` 이상)를 넣으세요.
6. **S·C 등급이 늘 거부된다.** 7절 끝을 보세요. 데모는 O 등급으로 시험합니다.
7. **`EVAL_POLICY_ERROR`가 난다.** 한 모듈의 `decision` 규칙들이 같은 요청에서 다른 값을 냈을 가능성이 큽니다. 조건이 겹치지 않게 하거나 `else`를 쓰세요.
8. **판단 API가 `401`이다.** 토큰이 아니라 클라이언트 인증서(`--cert`, `--key`)로 부릅니다.
9. **토큰 발급에서 `SSL certificate problem`이 난다.** 토큰 주소는 설치 CA 인증서를 씁니다. `ZTOP_CA_FILE`(받은 CA 파일)을 주세요. 반대로 기관 주소 호출에 `--cacert`로 CA 파일만 주면 공인 인증서를 믿지 못해 같은 오류가 납니다.
10. **`422`, `metadata.tenant_id is required`.** 모든 리소스에 `metadata.tenant_id`(테넌트 이름)를 넣으세요.
11. **`429`가 난다.** 기관 주소마다 초당 약 10건(순간 20건)까지 받습니다. `Retry-After`(초)만큼 기다렸다가 다시 보내고, 동시 요청 수를 줄이세요. 판단 API도 같은 한도입니다.
12. **Windows에서 bash 샘플이 안 된다.** WSL에 `jq`를 설치하거나 Python 샘플을 쓰세요. Windows 기본 curl(Schannel)은 PEM 클라이언트 인증서(`--cert`·`--key`)를 읽지 못해 판단 API 호출이 실패합니다.
13. **정책을 미리 시험하고 싶다.** `POST /mgmt/v1:simulate`에 저장하지 않은 초안을 보내면 게시 없이 결과를 볼 수 있습니다([정책 작성 가이드 9절](policy-guide.md#9-시험하는-법)). 판단 API와 같은 순서(정책 모델 → 정책 세트)로 판단하므로 결과도 같습니다.
14. **내 연동이 맞는지 확인하고 싶다.** `acceptance/acceptance.sh`(또는 `.py`)로 공통 시나리오 38개를 돌리고 보고서를 만드세요([검수 가이드](acceptance-guide.md)).
