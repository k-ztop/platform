# K-ZTOP API 레퍼런스

K-ZTOP API reference - access evaluation, policy management and token endpoints, function by function

공동연구기관 개발자가 K-ZTOP 표준 API를 **함수 하나씩** 찾아 쓰도록 정리한 레퍼런스입니다. 처음이면 [API 가이드](api-guide.md)(빠른 시작)를 먼저 보세요.

- 근거 명세: K-ZTOP spec 공개판 0.9 초안 - 판단 API `api/runtime/access.openapi.yaml`, gRPC `api/runtime/proto/ztop/access/v1/access.proto`, 정책 관리 API `api/mgmt/mgmt.openapi.yaml`, 공통 `api/common/common.openapi.yaml`, 스키마 `data-model/`, 오류 `problems/`.
- 응답 예는 공개 데모와 같은 판의 시험 서버에서 **실제로 받은 응답**입니다. ID 값과 시각은 그대로 두었고, 길이 때문에 줄인 곳은 `...`로 표시했습니다. 예의 테넌트는 `sandslab`입니다. 자기 기관 코드로 바꿔 읽으세요.
- 필드 뜻은 [데이터 모델 레퍼런스](data-model.md), 정책 작성은 [정책 작성 가이드](policy-guide.md), SDK 함수는 [SDK 레퍼런스](sdk-reference.md)에 있습니다.

## 목차

1. [공통 규칙](#1-공통-규칙)
2. [토큰 발급](#2-토큰-발급)
3. [판단 API](#3-판단-api-authzen-10)
4. [정책 관리 API](#4-정책-관리-api)
5. [오류 코드 전체 표](#5-오류-코드-전체-표)
6. [함수 한눈에 보기](#6-함수-한눈에-보기)

---

## 1. 공통 규칙

### 1.1 주소

기관마다 테넌트(tenant)가 하나씩 있고, **테넌트는 호스트 이름으로 정해집니다.**

| 용도 | 공개 데모 주소 | 자체 설치본 (명세의 형식) |
|---|---|---|
| 토큰 발급 | `https://auth.kztop.kr/realms/ztop/protocol/openid-connect/token` | 설치한 IdP의 토큰 주소 |
| 판단 API | `https://<기관>.kztop.kr/access/v1/...` | `https://<테넌트>.<서버>/access/v1/...` |
| 판단 API 메타데이터 | `https://<기관>.kztop.kr/.well-known/...` | `https://<테넌트>.<서버>/.well-known/...` |
| 정책 관리 API | `https://<기관>-admin.kztop.kr/mgmt/v1/...` | `https://<테넌트>-admin.<서버>/mgmt/v1/...` |

`<기관>`: `sandslab`, `hunesion`, `softcamp`, `kisa`, `tta`, `daegu-univ`, `kangnam-univ`, `korea-univ`

### 1.2 인증

API마다 인증 방식이 다릅니다. 섞어 쓸 수 없습니다.

| API | 인증 | 보내는 법 |
|---|---|---|
| 정책 관리 API | OAuth 2.0 접근 토큰 (클라이언트 자격 증명으로 발급) | `Authorization: Bearer <토큰>` |
| 판단 API | PEP 클라이언트 인증서 (mTLS) | TLS 연결에 인증서·개인 키 제시. 헤더 없음 |
| 메타데이터 (`/.well-known/*`) | 없음 | - |

- 판단 API에 Bearer 토큰을 보내도 쓰이지 않습니다. 인증서가 없으면 `401 client certificate required`입니다.
- PEP 신원(`pep_id`)은 인증서에서 나옵니다(URI SAN `urn:ztop:pep:<id>` 또는 CN). 테넌트에 등록된 PEP의 인증서만 받습니다.
- 다른 기관의 인증서로 기관 주소에 연결하면 HTTP 응답 없이 TLS 단계에서 끊깁니다.

### 1.3 TLS와 인증서

| 주소 | 서버 인증서 | 클라이언트가 할 일 |
|---|---|---|
| `<기관>.kztop.kr`, `<기관>-admin.kztop.kr` | 공인 인증서 | 시스템 CA로 확인 |
| `auth.kztop.kr` | K-ZTOP 설치 CA 발급 | 받은 CA 파일(`ZTOP_CA_FILE`)을 **시스템 CA에 더해** 확인 |

- curl `--cacert`는 시스템 CA를 **대체**합니다. 토큰 발급에만 `--cacert "$ZTOP_CA_FILE"`을 주고 기관 주소 호출에는 주지 마세요.
- 언어별로 CA를 더하는 법: Python `ssl.create_default_context()` 뒤 `load_verify_locations(cafile)`, Java 기본 트러스트스토어와 CA를 합친 `TrustManager`, Node.js `tls.rootCertificates`에 CA를 더한 `ca` 옵션, Go `x509.SystemCertPool()` 뒤 `AppendCertsFromPEM`.
- **Windows 기본 curl**(Schannel)은 PEM 형식 클라이언트 인증서(`--cert pep.crt --key pep.key`)를 읽지 못하고(`Failed to import cert file`), 설치 CA 서버 인증서의 폐기 확인에서 막히기도 합니다(`CERT_TRUST_REVOCATION_STATUS_UNKNOWN`, 이때는 `--ssl-no-revoke`). Windows에서는 WSL의 curl이나 Python·Java 샘플을 쓰세요.

### 1.4 공통 헤더

| 헤더 | 방향 | 적용 | 설명 |
|---|---|---|---|
| `Content-Type` | 요청 | 본문 있는 요청 | `application/json`. 정책 관리 `:apply`는 `application/yaml`도 받음 |
| `X-Request-ID` | 요청·응답 | 모두 | 요청 식별자(최대 128자). 보내면 같은 값을 돌려줌. 정책 관리 API는 안 보내면 서버가 만들어(UUIDv7) 돌려줌. 판단 API는 보냈을 때만 돌려줌. 관련 이벤트의 `requestid`가 됨 |
| `Accept-Language` | 요청 | 정책 관리 API | 오류 `title`의 언어: `ko`(기본) 또는 `en` |
| `Retry-After` | 응답 | `429` | 다시 보낼 때까지 기다릴 초 |
| `Ztop-Central-Link` | 응답 | 판단 API | PDP가 중앙(관리 서버)과 단절됐을 때만 `down`. 헤더가 없으면 정상 (3.1) |

장애를 문의할 때는 `X-Request-ID`(또는 오류 본문의 `request_id`)와 판단이면 `decision_id`를 함께 보내 주세요.

### 1.5 오류 형식 두 가지

| API | 형식 | `Content-Type` |
|---|---|---|
| 정책 관리 API | RFC 9457 Problem Details | `application/problem+json` |
| 판단 API (AuthZEN) | 짧은 문자열 (AuthZEN 1.0 10.1.2) | `text/plain; charset=utf-8` |
| 토큰 발급 | OAuth 2.0 오류 (RFC 6749 5.2) | `application/json` |

정책 관리 API 오류 본문:

| 필드 | 타입 | 항상 | 설명 |
|---|---|---|---|
| `type` | string(URI) | 예 | `https://github.com/k-ztop/spec/blob/main/problems/<코드>.md`. **마지막 부분이 오류 코드** |
| `title` | string | 예 | 짧은 요약. `Accept-Language`에 따라 한국어·영어 |
| `status` | integer | 예 | HTTP 상태와 같음 |
| `detail` | string | 아니오 | 사람이 읽는 설명 |
| `instance` | string | 아니오 | 요청 경로 |
| `request_id` | string | 아니오 | 요청의 `X-Request-ID` |
| `errors[]` | array | 아니오 | 필드별 오류 `{path, code, message}`. `path`는 요청 본문 안 JSON Pointer |

프로그램은 `title`·`detail` 글이 아니라 **`type`의 코드, `status`, `errors[].code`** 로 판단하세요. 글은 바뀔 수 있습니다.

```json
{
  "type": "https://github.com/k-ztop/spec/blob/main/problems/version_conflict.md",
  "title": "버전이 맞지 않습니다",
  "status": 409,
  "detail": "metadata.version must equal the stored version 1.",
  "instance": "/mgmt/v1:apply",
  "request_id": "01a20569-cab6-705c-b6be-8a4bda475423",
  "errors": [{"path": "/resources/0/metadata/version", "code": "version_conflict", "message": "stale version"}]
}
```

### 1.6 요청 한도

| 대상 | 한도 (공개 데모) | 넘으면 |
|---|---|---|
| 기관 주소 하나(판단·관리 각각) | 초당 약 10건, 순간 20건 | `429`, `Retry-After: 1`, 본문 `Too Many Requests`(문자열) |

- 시험 서버에서 동시 20개로 60건을 보내면 판단 27건, 관리 22건만 받고 나머지는 `429`였습니다.
- `429`는 정책 관리 API에서도 problem+json이 아닌 **문자열 본문**입니다. 상태 코드로 판단하세요.
- 다시 보낼 때는 `Retry-After`초 이상 기다리고, 실패가 이어지면 기다리는 시간을 늘리세요(지수 백오프).

### 1.7 리소스 판 관리 (낙관적 잠금)

정책 관리 리소스에는 판 번호 `metadata.version`이 있습니다.

| 상황 | `metadata.version` | 결과 |
|---|---|---|
| 처음 만들기 | 넣지 않음 | 판 1로 생성 |
| 이미 있는 리소스 고치기 | **지금 판 번호를 넣음** | 내용이 바뀌면 판 +1, 같으면 그대로 |
| 이미 있는데 빠뜨림 | 없음 | `409 version_conflict` |
| 지금 판과 다름 | 다른 값 | `409 version_conflict` |

- 같은 내용을 다시 보낼 때도 판 번호는 넣어야 합니다. 넣으면 판이 올라가지 않으므로 다시 보내도 안전합니다.
- `409`가 나면 `GET`으로 다시 읽어 `metadata.version`을 넣고 보내세요. 다른 사람이 그 사이에 고쳤다면 그 내용을 먼저 확인합니다.

### 1.8 이름 규칙

| 대상 | 규칙 | 예 |
|---|---|---|
| `metadata.tenant_id` | `^[a-z][a-z0-9-]{2,31}$`, 요청 호스트의 테넌트와 같아야 함 | `kisa` |
| `metadata.name` | `^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$`(소문자·숫자·`.`·`_`·`-`, 253자 이하) | `hr-approval.v2` |
| 경로의 `{kind}` | 종류 이름의 kebab-case 복수형 | `Policy` → `policies`, `PolicySet` → `policy-sets`, `PolicyModel` → `policy-models` |
| 사유 코드 | `^[A-Z][A-Z0-9_]*$` | `DENY_TIME` |
| 의무 종류 | `^[a-z][a-z0-9_]*$` | `watermark` |
| 시각 | RFC 3339 UTC | `2026-11-23T01:00:00Z` |

---

## 2. 토큰 발급

### 2.1 `POST {토큰 주소}` - 접근 토큰 받기

| 항목 | 값 |
|---|---|
| 목적 | 정책 관리 API에 쓸 접근 토큰을 받는다 |
| 표준 | OAuth 2.0 클라이언트 자격 증명 그랜트 (RFC 6749 4.4) |
| 주소 | `https://auth.kztop.kr/realms/ztop/protocol/openid-connect/token` |
| 인증 | HTTP Basic (`클라이언트 ID:비밀 값`) 또는 본문의 `client_id`·`client_secret` |
| 요청 형식 | `application/x-www-form-urlencoded` |
| 서버 인증서 | 설치 CA (`ZTOP_CA_FILE`) |

요청 필드:

| 필드 | 필수 | 값 |
|---|---|---|
| `grant_type` | 예 | `client_credentials` |
| `client_id`, `client_secret` | Basic 인증을 안 쓰면 예 | 받은 관리 API 클라이언트 ID·비밀 값 |
| `scope` | 아니오 | 보내지 않음(기본 범위가 붙음) |

응답 필드 (`200`):

| 필드 | 타입 | 설명 |
|---|---|---|
| `access_token` | string (JWT) | `Authorization: Bearer`로 보낼 값 |
| `token_type` | string | `Bearer` |
| `expires_in` | integer | 유효 시간(초). 공개 데모 300 |
| `scope` | string | `organization profile email` |
| `refresh_expires_in`, `not-before-policy` | integer | IdP가 붙이는 값. 쓰지 않음(갱신 토큰 없음) |

```bash
curl -sS "$ZTOP_TOKEN_URL" --cacert "$ZTOP_CA_FILE" \
  -u "$ZTOP_CLIENT_ID:$ZTOP_CLIENT_SECRET" -d grant_type=client_credentials
```

```json
{"access_token": "eyJhbGciOi...", "expires_in": 300, "refresh_expires_in": 0,
 "token_type": "Bearer", "not-before-policy": 0, "scope": "organization profile email"}
```

오류:

| HTTP | 본문 예 | 원인 |
|---|---|---|
| 401 | `{"error": "unauthorized_client", "error_description": "Invalid client or Invalid client credentials"}` | ID·비밀 값이 틀림 |
| 400 | `{"error": "unauthorized_client", "error_description": "Client not allowed for direct access grants"}` | `grant_type`이 `client_credentials`가 아님 (예: `password`) |
| 400 | `{"error": "invalid_request", ...}` | `grant_type` 빠짐 |
| 405 | `{"error": "HTTP 405 Method Not Allowed"}` | `POST`가 아님 |

주의:

- 토큰 안 `organization` 클레임에 기관 테넌트가 들어 있습니다(예: `["sandslab"]`). 다른 기관의 관리 주소로 보내면 `401`·`403`입니다.
- 만료 30초 전쯤 미리 새로 받으세요. 만료된 토큰은 `401 unauthenticated`입니다.
- 토큰과 비밀 값을 로그에 남기지 마세요.

---

## 3. 판단 API (AuthZEN 1.0)

PEP(정책 집행 지점: 앱·게이트웨이·에이전트)가 PDP(정책 결정 지점)에 "이 주체가 이 자원에 이 작업을 해도 되는가"를 묻는 API입니다. OpenID AuthZEN Authorization API 1.0(Final)을 따르고, K-ZTOP 확장은 `properties`와 `context` 안에만 둡니다.

공통 규칙:

- **거부도 `200`입니다.** `decision: false`로 옵니다. 오류(`4xx`·`5xx`)와 거부를 섞지 마세요.
- 오류 상태는 `400`·`401`·`403`·`500`뿐이고 본문은 문자열입니다(그 밖에 `405`·`429`가 올 수 있음).
- 모르는 필드는 무시합니다(AuthZEN 10.1.1). 받는 쪽도 모르는 필드를 무시하게 만드세요.
- 결정은 `context.ttl`초 동안 캐시해도 됩니다. 거부·추가 인증·오류는 `ttl: 0`이므로 캐시하지 않습니다.

### 3.1 `Evaluate` - `POST /access/v1/evaluation`

| 항목 | 값 |
|---|---|
| 목적 | 접근 요청 하나를 판단한다 (AuthZEN 6절) |
| 주소 | `https://<기관>.kztop.kr/access/v1/evaluation` |
| 인증 | PEP 클라이언트 인증서 (mTLS) |
| 요청 | `application/json`, 스키마 `data-model/access_evaluation_request.v1.schema.json` |
| 응답 | `200 application/json`, 스키마 `data-model/decision.v1.schema.json` |

요청 필드:

| 필드 | 타입 | 필수 | 제약·기본값 | 설명 |
|---|---|---|---|---|
| `subject` | object | 예 | | 주체 |
| `subject.type` | string | 예 | `user`·`service`·`device`·`workload` | 주체 종류 |
| `subject.id` | string | 예 | 1자 이상 | 주체 ID. 사람·서비스는 IdP의 `sub` |
| `subject.properties` | object | 아니오 | | 주체 속성 (아래 표) |
| `resource` | object | 예 | | 자원 |
| `resource.type` | string | 예 | 카탈로그 값 권장(`web_page`·`file`·`server`·`database` 등) | 자원 종류 |
| `resource.id` | string | 예 | 1자 이상 | 자원 ID. 경로 형태 권장(`/hr/docs/123`) |
| `resource.properties` | object | 아니오 | | 자원 속성 (아래 표) |
| `action` | object | 예 | | 작업 |
| `action.name` | string | 예 | 1자 이상. 카탈로그 `read`·`write`·`delete`·`execute`·`connect`·`download`·`upload`·`print` 권장 | 작업 이름. 정책이 쓰면 다른 이름(`approve` 등)도 됨 |
| `action.properties` | object | 아니오 | | 작업 속성(표준 키 없음) |
| `context` | object | 아니오 | | 환경 (아래 표) |

`subject.properties` 표준 키:

| 키 | 타입 | 설명 |
|---|---|---|
| `acr` | string | 인증 강도 `loa1`·`loa2`·`loa3`. **없으면 추가 인증(`pending`)** |
| `amr` | array<string> | 인증 수단(RFC 8176: `pwd`·`otp`·`hwk`·`mfa` 등) |
| `groups` | array<string> | 그룹 |
| `roles` | array<string> | 역할. `admin`·`tenant-admin`·`system-admin`이면 정책 모델의 관리자 유형 |
| `org` | string | 소속 기관 |
| `issuer` | string(URI) | 주체를 인증한 IdP. 있으면 허용 결정에 결정 토큰이 붙음 |
| `auth_time` | integer | 마지막 인증 시각(초, epoch). 재인증 판단에 씀 |
| `clearance` | string | 인가 등급(N2SF) |
| `device_id`, `device_id_kind` | string | 기기 ID, `mac`이면 MAC 주소 |

`resource.properties` 표준 키:

| 키 | 타입 | 설명 |
|---|---|---|
| `n2sf_grade` | string | 자원 등급 `C`(기밀)·`S`(민감)·`O`(공개). **없으면 `O`** |
| `allowed_actions` | array<string> | 기본 정책 `ztop-base-actions`가 읽기·접속 말고 허용할 작업 |
| `owner_org`, `classification`, `zone` | string | 소유 기관, 분류, 위치 구역 |
| `labels` | object | 자유 라벨 |

`context` 표준 키:

| 키 | 타입 | 설명 |
|---|---|---|
| `time` | string(RFC 3339) | 요청 시각 |
| `network_zone` | string | 네트워크 구역(`internal`·`external` 등). 정책 모델의 네트워크 조건이 봄 |
| `ip` | string | 클라이언트 IP |
| `pep_id` | string | 묻는 PEP. **보내면 인증서의 PEP ID와 같아야 함**, 다르면 `403`. 보통 비움 |
| `session_id` | string | 사용자 세션 |
| `session_expires_at`, `reauth_expires_at` | string(RFC 3339) | 세션 끝·재인증 시각. 허용 `ttl`을 이 시각까지로 줄임 |

응답 필드 (`200`):

| 필드 | 타입 | 항상 | 설명 |
|---|---|---|---|
| `decision` | boolean | 예 | `true` = 허용 |
| `context.decision_id` | string(UUIDv7) | 예 | 결정 ID. 감사 이벤트와 이어짐 |
| `context.result` | string | 예 | `permit`·`permit_conditional`·`pending`·`deny`·`error` (아래 표) |
| `context.reason_codes` | array<string> | 예 | 사유 코드(카탈로그) |
| `context.obligations` | array<object> | 예 | 의무 `{type, params}`. **PEP가 모두 수행할 수 있을 때만 허용을 씀** |
| `context.policy_revision` | string | 예 | 판단에 쓴 번들 판 `<테넌트>:<번들>@<n>`. 게시하면 올라감 |
| `context.ttl` | integer | 예 | 캐시해도 되는 초. 거부·추가 인증·오류는 0 |
| `context.decision_token` | string(JWT) | 아니오 | 결정 토큰. 허용이고 `subject.properties.issuer`가 있을 때만 |
| `context.context_snapshot_id` | string | 아니오 | 판단이 읽은 상황 정보 묶음 ID |
| `context.context_revisions[]` | array | 아니오 | 판단이 읽은 대상별 상황 정보 판 `{entity_type, entity_id, revision}` |

`context.result` 값:

| 값 | `decision` | 뜻 | PEP가 할 일 |
|---|---|---|---|
| `permit` | `true` | 허용 | 진행 |
| `permit_conditional` | `true` | 의무를 붙여 허용 | **의무를 모두 수행**한 뒤 진행. 못 하면 거부로 처리 |
| `pending` | `false` | 조건을 채우면 허용될 수 있음(추가 인증·승인) | 의무 `step_up`이면 `acr_values`·`max_age`로 다시 인증하고 다시 묻기 |
| `deny` | `false` | 거부 | 막고 사유 코드를 기록 |
| `error` | `false` | 판단 불가(속성 없음·정책 오류). 닫힌 쪽으로 거부 | 막고 `decision_id`와 함께 기록 |

상태 코드:

| HTTP | 본문 예 (실측) | 원인 |
|---|---|---|
| 200 | 결정 JSON | 허용·거부 모두 |
| 400 | `body is not a JSON object` | JSON 형식 오류 |
| 400 | `action.name is required`, `subject.id is required` | 필수 필드 빠짐·빈 값 |
| 401 | `client certificate required` | 클라이언트 인증서 없음 |
| 403 | `context.pep_id does not match the client certificate` | `context.pep_id`가 인증서와 다름 |
| 403 | | 등록되지 않았거나 등록이 취소된 PEP 인증서 |
| 405 | `Method Not Allowed` | `POST`가 아님 |
| 429 | `Too Many Requests` | 요청 한도 초과 (`Retry-After`) |
| 500 | | 서버 문제. `X-Request-ID`와 함께 문의 |

예 1 - 의무를 붙인 허용 (정책이 `watermark` 의무를 넣은 경우):

```bash
curl -sS "$ZTOP_EVAL_URL" --cert "$ZTOP_PEP_CERT" --key "$ZTOP_PEP_KEY" \
  -H 'Content-Type: application/json' -H 'X-Request-ID: my-app-0001' -d '{
  "subject": {"type": "user", "id": "lee", "properties": {"acr": "loa1", "groups": ["staff", "approvers"]}},
  "resource": {"type": "document", "id": "/doc/expense-001"},
  "action": {"name": "approve"}
}'
```

```json
{
  "decision": true,
  "context": {
    "decision_id": "01a2056a-c7f1-70d7-8c22-883cafbeea48",
    "result": "permit_conditional",
    "reason_codes": ["ALLOW_POLICY"],
    "obligations": [{"type": "watermark", "params": {"text": "CONFIDENTIAL"}}],
    "policy_revision": "sandslab:tenant@18",
    "ttl": 120,
    "context_snapshot_id": "01a2056a-c7f2-7376-8989-eae85dac531a",
    "context_revisions": [{"entity_type": "user", "entity_id": "lee", "revision": 0}]
  }
}
```

예 2 - 정책이 거부:

```json
{"decision": false, "context": {"decision_id": "01a2056a-c82c-7dc0-8b38-7fc9fd317a92", "result": "deny",
 "reason_codes": ["DENY_TIME"], "obligations": [], "policy_revision": "sandslab:tenant@18", "ttl": 0, ...}}
```

예 3 - 허용하는 정책 없음:

```json
{"decision": false, "context": {"result": "deny", "reason_codes": ["DENY_NO_POLICY"], "obligations": [], "ttl": 0, ...}}
```

예 4 - 추가 인증 (`subject.properties.acr` 없이 보냄):

```json
{
  "decision": false,
  "context": {
    "result": "pending",
    "reason_codes": ["STEP_UP_REQUIRED"],
    "obligations": [{"type": "step_up", "params": {"acr_values": "loa1", "max_age": 300}}],
    "ttl": 0, ...
  }
}
```

예 5 - 판단 불가 (C 등급 자원, 공개 데모에 위험 점수 정보원 없음):

```json
{"decision": false, "context": {"result": "error", "reason_codes": ["EVAL_ATTRIBUTE_MISSING"], "ttl": 0, ...}}
```

주의:

- 공개 데모의 S(민감)·C(기밀) 등급 자원은 기기·위험 점수 정보원이 없어 정책과 관계없이 `DENY_DEVICE`(S)·`EVAL_ATTRIBUTE_MISSING`(C)로 닫힙니다. 1차년도 시험은 O 등급으로 합니다.
- `policy_revision`의 번들 이름은 판단에서는 `tenant`(테넌트 전체 번들), 게시 응답에서는 정책 세트 이름입니다. 숫자는 서로 다른 순번입니다. "게시 뒤 올라갔는지"만 비교하세요.
- 응답 헤더에 `Ztop-Central-Link: down`이 있으면 PDP가 중앙과 단절된 상태입니다. 이때 C·S 등급은 `DENY_GRADE_DISCONNECTED`로 거부되고 O 등급은 갖고 있는 번들로 판단됩니다. PEP는 보관 중인 C·S 등급 허용을 `ttl`이 남았어도 버리세요.
- 의무를 수행하지 못하는 PEP는 허용을 쓰지 말고 거부해야 합니다(사유 `DENY_OBLIGATION_UNSUPPORTED`). SDK의 `Enforcer`가 이 규칙을 지킵니다.
- 판단 요청에 토큰(ID 토큰·접근 토큰)을 주체로 넣지 마세요. PEP가 확인한 `{type, id, properties}`를 보냅니다.

### 3.2 `Evaluations` - `POST /access/v1/evaluations`

| 항목 | 값 |
|---|---|
| 목적 | 여러 접근 요청을 한 번에 판단한다 (AuthZEN 7절). 메뉴·목록 화면처럼 여러 자원을 한꺼번에 볼 때 |
| 주소 | `https://<기관>.kztop.kr/access/v1/evaluations` |
| 인증 | PEP 클라이언트 인증서 (mTLS) |
| 요청 | 스키마 `api/runtime/schemas/access_evaluations_request.v1.schema.json` |
| 응답 | `200`, `{"evaluations": [결정, ...]}` - 요청 순서대로 |

요청 필드:

| 필드 | 타입 | 필수 | 설명 |
|---|---|---|---|
| `subject`, `resource`, `action`, `context` | object | 아니오 | **기본값.** 각 항목에서 빠진 부분을 이것으로 채움 |
| `evaluations[]` | array | 아니오 | 판단할 항목. 각 항목은 `subject`·`resource`·`action`·`context` 중 일부 |
| `options.evaluations_semantic` | string | 아니오 | 아래 표. 기본 `execute_all` |

`evaluations_semantic`:

| 값 | 동작 (실측) | 쓰는 곳 |
|---|---|---|
| `execute_all` | 모든 항목을 판단해 같은 개수로 돌려줌 | 목록 화면에서 항목별 표시 |
| `deny_on_first_deny` | 앞에서부터 판단하다 **첫 거부에서 멈춤**. 응답은 거기까지(짧아짐) | "모두 허용이어야 진행" |
| `permit_on_first_permit` | **첫 허용에서 멈춤**. 응답은 거기까지 | "하나라도 허용이면 진행" |

규칙:

- 항목이 기본값을 채운 뒤에도 `subject`·`resource`·`action`이 모자라면 `400`(예: `evaluations[0]: subject.type is required`).
- `evaluations`를 빼고 최상위만 보내면 한 건으로 판단해 길이 1의 목록을 돌려줍니다. 빈 배열 `[]`은 `400`입니다.
- 모르는 `evaluations_semantic`은 `400 unknown evaluations_semantic`.
- 각 결정은 3.1의 결정과 같은 형식이고 `decision_id`가 따로 붙습니다.
- 한 번에 보내는 항목 수는 100건 이하를 권장합니다.

```json
{
  "subject": {"type": "user", "id": "kim", "properties": {"acr": "loa1", "groups": ["staff"]}},
  "evaluations": [
    {"resource": {"type": "document", "id": "/doc/notice"}, "action": {"name": "read"}},
    {"resource": {"type": "document", "id": "/doc/x"}, "action": {"name": "delete"}},
    {"resource": {"type": "document", "id": "/doc/y"}, "action": {"name": "read"}}
  ],
  "options": {"evaluations_semantic": "deny_on_first_deny"}
}
```

응답 (두 번째에서 거부라 두 건만):

```json
{"evaluations": [
  {"decision": true,  "context": {"result": "permit", "reason_codes": ["ALLOW_POLICY"], "ttl": 300, ...}},
  {"decision": false, "context": {"result": "deny", "reason_codes": ["DENY_NO_POLICY"], "ttl": 0, ...}}
]}
```

상태 코드는 3.1과 같습니다.

### 3.3 `GetAuthzenConfiguration` - `GET /.well-known/authzen-configuration`

| 항목 | 값 |
|---|---|
| 목적 | PDP 메타데이터(엔드포인트 주소)를 얻는다 (AuthZEN 9절) |
| 인증 | 없음 |
| 응답 | `200`, 스키마 `api/runtime/schemas/authzen_configuration.v1.schema.json` |

| 필드 | 타입 | 설명 |
|---|---|---|
| `policy_decision_point` | string(URI) | 테넌트 PDP 식별자 `https://<기관>.kztop.kr/pdp`. 결정 토큰의 `iss`와 같음 |
| `access_evaluation_endpoint` | string(URI) | 단건 판단 주소 |
| `access_evaluations_endpoint` | string(URI) | 다건 판단 주소 |
| `search_*_endpoint`, `capabilities`, `signed_metadata` | | 공개 데모에서는 오지 않음 |

```json
{
  "access_evaluation_endpoint": "https://sandslab.kztop.kr/access/v1/evaluation",
  "access_evaluations_endpoint": "https://sandslab.kztop.kr/access/v1/evaluations",
  "policy_decision_point": "https://sandslab.kztop.kr/pdp"
}
```


PEP가 판단 주소를 설정 파일에 고정하지 않고, 시작할 때 이 문서에서 읽게 만들면 설치본이 바뀌어도 코드를 고치지 않아도 됩니다.

### 3.4 `GetDecisionTokenKeys` - `GET /.well-known/jwks.json`

| 항목 | 값 |
|---|---|
| 목적 | 결정 토큰 서명을 확인할 테넌트 공개 키를 얻는다 (RFC 7517 JWK Set) |
| 인증 | 없음 |
| 응답 | `200 application/jwk-set+json` |

```json
{"keys": [{"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "c3_f7hERp1O2ls-p",
           "x": "A-Og69X08Ta0AttKDpqakSLztwXF4gredJDlNdMaRxo", "y": "sQAKanaMVc9Ydv1d-hQnR2ibyoiC0ZK9hxpwOWL0a8s"}]}
```

- 허용 알고리즘: ES256·ES384·EdDSA·RS256·PS256. `none`과 HMAC(HS*)은 거부하세요.
- 토큰 헤더의 `kid`가 목록에 없으면 한 번 다시 받아 보고, 그래도 없으면 거부합니다.
- 서명만 맞다고 믿으면 안 됩니다. 검증 프로파일(발급자·자원·작업·주체·만료·인증서 결합 `cnf.x5t#S256`·폐기 세대)을 모두 확인해야 합니다. 클레임은 [데이터 모델 3.4](data-model.md#34-결정-토큰-클레임-decision_token_claimsv1), 검증 함수는 [SDK 레퍼런스](sdk-reference.md)의 `dtoken`을 보세요.

### 3.5 gRPC `ztop.access.v1.AccessService`

| 항목 | 값 |
|---|---|
| 정의 | `api/runtime/proto/ztop/access/v1/access.proto` (초안) |
| 메서드 | `Evaluate(EvaluateRequest) returns (EvaluateResponse)`, `Evaluations(EvaluationsRequest) returns (EvaluationsResponse)` |
| 생성 코드 | Go `github.com/k-ztop/spec/gen/go/ztop/access/v1`(spec 저장소 `gen/go`), Java 패키지 `kr.ztop.spec.access.v1` |
| 제공 | **공개 데모 주소로는 제공하지 않습니다.** 시험은 platform 저장소의 가짜 플랫폼(`samples/fake-platform`, `-grpc-listen`)과 호출 샘플(`samples/pep-callers/grpc`)로 |

메시지는 REST와 같은 뜻이고, 자유 형식 부분(`properties`·`context`·`params`)은 `google.protobuf.Struct`입니다.

| 메시지 | 필드 (번호) |
|---|---|
| `Subject` / `Resource` | `type`(1), `id`(2), `properties`(3, Struct) |
| `Action` | `name`(1), `properties`(2, Struct) |
| `EvaluateRequest` | `subject`(1), `resource`(2), `action`(3), `context`(4, Struct) |
| `EvaluateResponse` | `decision`(1, bool), `context`(2, DecisionContext) |
| `DecisionContext` | `decision_id`(1), `reason_codes`(2), `obligations`(3), `policy_revision`(4), `ttl`(5, int32), `decision_token`(6), `extra`(7, Struct), `result`(8), `context_snapshot_id`(9), `context_revisions`(10) |
| `Obligation` | `type`(1), `params`(2, Struct) |
| `ContextRevision` | `entity_type`(1), `entity_id`(2), `revision`(3, int64) |
| `EvaluationsRequest` | 기본값 `subject`(1)·`resource`(2)·`action`(3)·`context`(4), `evaluations`(5, EvaluationItem), `evaluations_semantic`(6) |
| `EvaluationsSemantic` | `UNSPECIFIED`(0, = EXECUTE_ALL), `EXECUTE_ALL`(1), `DENY_ON_FIRST_DENY`(2), `PERMIT_ON_FIRST_PERMIT`(3) |
| `EvaluationsResponse` | `evaluations`(1, EvaluateResponse) |

거부는 REST와 같이 정상 응답 + `decision: false`입니다. 오류는 gRPC 상태 코드로 옵니다.

### 3.6 명세에는 있지만 공개 데모에서 열지 않은 판단 함수

| 함수 | 경로 | 공개 데모 응답 | 설명 |
|---|---|---|---|
| `SearchSubject`·`SearchResource`·`SearchAction` | `POST /access/v1/search/{subject,resource,action}` | `404` | AuthZEN 8절 검색. K-ZTOP에서 선택 기능이고 참조 PDP에 아직 없음 |
| `RevokeDecisionTokens` | `POST /access/v1/token-revocations` | `403 a PEP cannot revoke decision tokens` | 결정 토큰 폐기. K-ZTOP 구성요소 인증서만 부름. PEP는 부르지 않음 |

---

## 4. 정책 관리 API

정책(Policy)·정책 세트(PolicySet)·정책 모델(PolicyModel)을 선언형 리소스로 다루는 API입니다. 공개 데모의 관리 API 클라이언트가 다룰 수 있는 종류는 이 셋뿐이고, 다른 종류는 `403 forbidden`(`missing_permission`)입니다.

공통:

- 주소: `https://<기관>-admin.kztop.kr/mgmt/v1`
- 인증: `Authorization: Bearer <토큰>` (2장)
- 모든 리소스는 봉투 `{apiVersion: "kr.ztop/v1", kind, metadata, spec, status}` 형식입니다([데이터 모델 1장](data-model.md#1-리소스-봉투)).
- `status`와 `metadata`의 `uid`·`created_*`·`updated_*`는 서버가 씁니다. 보내도 무시합니다.
- 플랫폼 기본 리소스(`metadata.tenant_id: platform`, 예: 정책 `ztop-base-actions`, 정책 모델 `n2sf`·`nist`·`kzta`)도 목록과 조회에 보이지만 읽기 전용입니다.

권한(공개 데모 관리 API 클라이언트):

| 종류 | `get`·`list` | `apply` | `validate` | `delete` | `publish`·`simulate` |
|---|---|---|---|---|---|
| `Policy` | ○ | ○ | ○ | ○ | - |
| `PolicySet` | ○ | ○ | ○ | ○ | ○ |
| `PolicyModel` | ○ | ○ | ○ | ○ | - |
| 그 밖 (`Pep` 등) | `403` | `403` | `403` | `403` | - |

`403` 본문의 `errors[]`에는 `missing_permission`(빠진 권한 `Kind:verb`)과 그 권한을 가진 역할(`granting_role`)이 함께 옵니다.

### 4.1 `Get` - `GET /mgmt/v1/{kind}/{id}`

| 항목 | 값 |
|---|---|
| 목적 | 리소스 하나를 읽는다 |
| 경로 변수 | `kind`: `policies`·`policy-sets`·`policy-models`. `id`: `metadata.name`(또는 `metadata.uid`) |
| 응답 | `200`, 리소스 봉투 |
| 오류 | `401`, `403`, `404 not_found`(이름 없음, 모르는 kind) |

```bash
curl -sS "$ZTOP_ADMIN_URL/mgmt/v1/policy-sets/ztop-base" -H "Authorization: Bearer $TOKEN"
```

```json
{
  "apiVersion": "kr.ztop/v1",
  "kind": "PolicySet",
  "metadata": {
    "tenant_id": "sandslab", "name": "ztop-base", "uid": "01a202b0-6798-7079-b093-4764cb36ae4a", "version": 15,
    "created_at": "2026-11-22T09:57:25.016228217Z", "created_by": "system:defaults",
    "updated_at": "2026-11-22T22:35:43.714526287Z", "updated_by": "01a202b1-5367-785b-95cc-5c28603c9c93"
  },
  "spec": {"policies": ["ztop-base-actions"], "combining": "deny-overrides"},
  "status": {"phase": "Published", "message": "published: sandslab:ztop-base@16", "observed_version": 15}
}
```

`404` 예:

```json
{"type": "https://github.com/k-ztop/spec/blob/main/problems/not_found.md", "title": "대상이 없습니다",
 "status": 404, "detail": "Policy no-such-policy", "instance": "/mgmt/v1/policies/no-such-policy", "request_id": "..."}
```

### 4.2 `List` - `GET /mgmt/v1/{kind}`

| 항목 | 값 |
|---|---|
| 목적 | 한 종류의 리소스 목록을 읽는다 (커서 페이지) |
| 응답 | `200`, `{"items": [봉투...], "next_page_token": "..."}` |
| 오류 | `400 invalid_request`(필터 문법), `401`, `403` |

쿼리 매개변수:

| 이름 | 타입 | 기본값 | 설명 |
|---|---|---|---|
| `filter` | string | 없음 | AIP-160 형식 비교 (아래) |
| `order_by` | string | `metadata.name` | 쉼표로 이은 필드 경로, 뒤에 `desc` 가능. 예 `metadata.updated_at desc` |
| `page_size` | integer | 100 | 1~1000 |
| `page_token` | string | 없음 | 앞 응답의 `next_page_token` |
| `watch` | boolean | false | [초안] `true` + `Accept: text/event-stream`이면 변경을 SSE로 계속 받음 |

`filter` 문법:

| 요소 | 예 |
|---|---|
| 비교 `= != < <= > >=` | `status.phase="Published"` |
| 포함 `:`(배열 원소), 있음 `:*` | `spec.policies:"quickstart-rules"`, `metadata.labels.owner:*` |
| 논리 `AND`·`OR`·`NOT`, 괄호, 나란히 쓰면 AND | `metadata.labels.owner="doc" AND status.phase="Draft"` |
| 값 | `"문자열"`, 숫자, `true`/`false`, `null` |
| 와일드카드 `*` (`=`·`!=`의 문자열 안) | `metadata.name="hr*"`(앞부분 일치), `metadata.name="*report*"`(부분 일치). 대소문자 무시, `*` 말고 2자 이상 필요 |

```bash
curl -sS -G "$ZTOP_ADMIN_URL/mgmt/v1/policies" -H "Authorization: Bearer $TOKEN" \
  --data-urlencode 'filter=metadata.labels.owner="doc"' --data-urlencode 'page_size=50'
```

```json
{"items": [{"apiVersion": "kr.ztop/v1", "kind": "Policy", "metadata": {"tenant_id": "sandslab", "name": "doc-probe-rules", ...}, ...}],
 "next_page_token": "cG9saWNpZXN8N2N8bzox"}
```

- 마지막 페이지에서는 `next_page_token`이 없거나 빈 문자열입니다. 있으면 같은 조건에 `page_token`을 붙여 다시 부릅니다.
- `page_token`은 해석하지 말고 그대로 넘기세요. 오래되면 `410 cursor_expired`가 올 수 있습니다(처음부터 다시).
- 와일드카드 값이 너무 짧으면 `400`, `errors[].code` = `invalid_filter`(`a wildcard value needs at least two characters besides *`).

### 4.3 `ListVersions` - `GET /mgmt/v1/{kind}/{id}/versions`

| 항목 | 값 |
|---|---|
| 목적 | 리소스 하나의 판 이력을 최신부터 읽는다 (문서 본문 없이) [초안] |
| 매개변수 | `page_size`, `page_token` (4.2와 같음) |
| 응답 | `200`, `{"items": [{version, operation, changed_at, changed_by, digest, phase}], "next_page_token"}` |
| 오류 | `400`, `401`, `403`, `404`(한 번도 없던 리소스) |

| 필드 | 설명 |
|---|---|
| `version` | 그 변경이 쓴 `metadata.version` |
| `operation` | `apply`(생성·수정) 또는 `delete`(삭제) |
| `changed_at`, `changed_by` | 시각, 변경한 주체 ID |
| `digest` | 그 판 문서의 `sha256:<hex>` |
| `phase` | 쓸 때의 `status.phase` |

- 지운 리소스도 이력이 남습니다. 마지막 줄이 `operation: delete`이고 `GET`은 `404`입니다.
- 게시·롤백에 쓸 판 번호를 고를 때 씁니다.

```json
{"items": [
  {"version": 1, "operation": "delete", "changed_at": "2026-11-22T22:40:57.347061Z", "changed_by": "01a202b1-...", "digest": "sha256:4c91...", "phase": "Draft"},
  {"version": 1, "operation": "apply",  "changed_at": "2026-11-22T22:39:08.875575Z", "changed_by": "01a202b1-...", "digest": "sha256:4c91...", "phase": "Draft"}
]}
```

### 4.4 `Apply` - `POST /mgmt/v1:apply`

| 항목 | 값 |
|---|---|
| 목적 | 여러 리소스를 선언형으로 만들거나 고친다(upsert). 가져오기에도 씀 |
| 요청 | `application/json` `{"resources": [봉투, ...]}`(1개 이상) 또는 `application/yaml`(여러 문서, `---` 구분) |
| 응답 | `200`, `{"results": [{kind, name, uid, version, phase}]}` - 요청 순서대로 |
| 오류 | `400`, `401`, `403`, `409`, `422` |

요청의 리소스마다:

| 필드 | 필수 | 설명 |
|---|---|---|
| `apiVersion` | 예 | `kr.ztop/v1` |
| `kind` | 예 | `Policy`·`PolicySet`·`PolicyModel` |
| `metadata.tenant_id` | 예 | 자기 테넌트 이름 |
| `metadata.name` | 예 | 이름 (1.8) |
| `metadata.version` | 고칠 때 예 | 지금 판 (1.7) |
| `metadata.labels` | 아니오 | 문자열 키·값 |
| `spec` | 예 | 종류별 내용 ([데이터 모델 2장](data-model.md#2-정책-리소스)) |

응답의 결과마다:

| 필드 | 설명 |
|---|---|
| `kind`, `name`, `uid` | 대상 |
| `version` | 적용 뒤 판. 내용이 같으면 그대로 |
| `phase` | 적용 뒤 상태. 공개 데모는 `Draft`(게시 전) |
| `approval_request` | 결재가 켜진 설치본에서 결재가 필요하면 결재 요청 ID(`phase: InReview`). 공개 데모는 결재를 끔 |

```bash
curl -sS -X POST "$ZTOP_ADMIN_URL/mgmt/v1:apply" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' --data-binary @apply.json
```

```json
{"results": [
  {"kind": "Policy", "name": "doc-probe-rules", "uid": "01a20569-ca93-7bee-be93-ca49c2b707d1", "version": 1, "phase": "Draft"},
  {"kind": "PolicySet", "name": "ztop-base", "uid": "01a202b0-6798-7079-b093-4764cb36ae4a", "version": 16, "phase": "Draft"}
]}
```

YAML로 보내기:

```bash
curl -sS -X POST "$ZTOP_ADMIN_URL/mgmt/v1:apply" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/yaml' --data-binary @policy.yaml
```

오류 (실측):

| HTTP | 코드 | `detail` 예 | 원인 |
|---|---|---|---|
| 400 | `invalid_request` | `The request body or parameters could not be read.` | JSON 문법 오류 |
| 400 | `invalid_request` (`errors[].code` `invalid_yaml`) | `The YAML body could not be read.` | YAML 문법 오류 |
| 400 | `invalid_request` | `resources must not be empty` | `resources` 빔 |
| 400 | `invalid_request` (`errors[].code` `const`) | `apiVersion must be kr.ztop/v1` | `apiVersion` 틀림 |
| 403 | `forbidden` (`missing_permission` `Pep:apply`) | `Not allowed: Pep:apply` | 다룰 수 없는 종류 |
| 403 | `tenant_mismatch` | `metadata.tenant_id does not match this tenant.` | 다른 테넌트 이름 |
| 409 | `version_conflict` | `metadata.version must equal the stored version 1.` | 판 번호 빠짐·틀림 |
| 422 | `validation_failed` (`errors[].code` `required`) | `metadata.tenant_id is required; on this server it is "sandslab".` | `tenant_id` 빠짐 |
| 422 | `validation_failed` (`errors[].code` `rego_parse` 등) | `The policy does not pass validation.` | 정책이 컴파일되지 않음 (`:validate`와 같은 검사, 4.6) |
| 422 | `validation_failed` (`errors[].code` `enum`) | `combining "majority" is not supported; ...` | 정책 세트 `combining`이 허용 값이 아님 |
| 422 | `validation_failed` (`errors[].code` `max_length`, `max_items`) | | 문자열 길이나 목록 개수가 명세의 상한을 넘음. `errors[].path`가 그 항목 |

주의:

- Apply는 정책을 저장하기 전에 `:validate`와 같은 정책 검사(Rego 문법, `decision` 규칙, 속성 이름)를 합니다. 통과하지 못하면 아무것도 저장하지 않고 `422`와 `errors[]`(`path`는 요청 본문 위치, `message`에 줄 번호)를 돌려줍니다. 이미 저장된 정책을 내용 그대로 다시 보내는 것은 검사하지 않습니다.
- 한 요청은 **하나의 트랜잭션**입니다. 리소스를 앞에서부터 차례로 처리하고, 하나라도 오류가 나면 아무것도 저장하지 않습니다. 정책과 그 정책을 가리키는 정책 세트를 함께 보낼 때는 정책을 앞에 두세요.
- 정책 세트 `ztop-base`를 보낼 때는 먼저 조회해 `policies` 목록을 그대로 두고 새 이름만 더하세요. `ztop-base-actions`를 빼면 읽기 허용도 사라집니다.
- 적용만으로는 판단이 바뀌지 않습니다. 정책 세트를 **게시**(4.8)해야 PDP에 반영됩니다.

### 4.5 `Delete` - `DELETE /mgmt/v1/{kind}/{id}`

| 항목 | 값 |
|---|---|
| 목적 | 리소스 하나를 지운다 |
| 쿼리 | `version` (선택): 기대하는 `metadata.version`. 주면 다를 때 `409` |
| 응답 | `204`(본문 없음). 결재가 필요한 설치본은 `200` + `phase: InReview` |
| 오류 | `401`, `403`, `404`, `409` |

```bash
curl -sS -X DELETE "$ZTOP_ADMIN_URL/mgmt/v1/policies/quickstart-rules?version=1" -H "Authorization: Bearer $TOKEN"
```

오류 (실측):

| HTTP | 코드 | `detail` | 원인 |
|---|---|---|---|
| 404 | `not_found` | `Policy no-such` | 이름 없음 |
| 409 | `version_conflict` | `version must equal the stored version 1` | `version`이 다름 |
| 409 | `in_use` (`errors[].path` `/policy-sets/<이름>`) | `The policy is used by a policy set; remove it from the set first.` | 정책 세트가 쓰는 정책 |
| 409 | `in_use` | `A published policy set cannot be deleted; publish another set first.` | 게시된 정책 세트 |

- 정책을 지우려면 먼저 정책 세트의 `policies`에서 빼고(적용), 게시한 뒤 지웁니다.
- 지운 리소스의 이력은 `ListVersions`로 볼 수 있습니다.

### 4.6 `Validate` - `POST /mgmt/v1:validate`

| 항목 | 값 |
|---|---|
| 목적 | 적용하지 않고 문법·스키마·참조를 검사한다 |
| 요청 | `{"resources": [봉투, ...]}` - Apply와 같은 본문 |
| 응답 | **문제가 있어도 `200`.** `{"valid": bool, "results": [{kind, name, valid, issues[]}]}` |
| 오류 | `400`(본문 형식), `401`, `403` |

| 필드 | 설명 |
|---|---|
| `valid` | 모든 리소스가 통과하면 `true` |
| `results[].issues[].path` | 요청 본문 안 JSON Pointer (예 `/resources/0/spec/source/inline`) |
| `results[].issues[].code` | 문제 코드 (아래) |
| `results[].issues[].severity` | `error`(게시 불가) 또는 `warning` |
| `results[].issues[].message` | 설명. Rego 오류는 `line N:`으로 시작 |

자주 보는 `code` (실측):

| `code` | 뜻 | 예 |
|---|---|---|
| `rego_parse` | Rego 문법 오류 | `line 3: unexpected if keyword: non-terminated object` |
| `no_decision_rule` | `decision` 규칙이 없음 | `the policy defines no decision rule ...; it would never apply` |
| `not_found` | 정책 세트가 없는 정책을 가리킴 | `policy no-such-policy does not exist` |
| `required_context_dynamic` | 정책이 읽는 속성 이름을 정적으로 알 수 없음 | [정책 작성 가이드 8절](policy-guide.md) |
| `engine_unavailable` | 지원하지 않는 엔진(`cedar`·`xacml`) | |

```json
{"valid": false, "results": [{"kind": "Policy", "name": "bad", "valid": false, "issues": [
  {"path": "/resources/0/spec/source/inline", "code": "rego_parse", "severity": "error",
   "message": "line 3: unexpected if keyword: non-terminated object"}]}]}
```

정책 세트 `combining`이 [데이터 모델 2.2](data-model.md#22-policyset-정책-세트)의 네 값이 아니면 `/resources/N/spec/combining`에 `error` 문제가 붙습니다(`valid: false`).

### 4.7 `Simulate` - `POST /mgmt/v1:simulate`

| 항목 | 값 |
|---|---|
| 목적 | 게시하지 않고 판단을 미리 본다. ① 판 미리보기 ② 저장 안 한 초안 미리보기 ③ 지난 결정 다시 보기 ④ 영향 검토 |
| 응답 | `200`, `{"results": [결정...], "replay": {...}, "impact": {...}}` |
| 오류 | `400`, `401`, `403`, `404`(정책 세트·결정 없음), `422`(초안 검증 실패) |

요청 필드:

| 필드 | 타입 | 필수 | 설명 |
|---|---|---|---|
| `policy_set` | string | 예 | 정책 세트 이름 (보통 `ztop-base`) |
| `version` | integer | 아니오 | 판단할 정책 세트 판. 빼면 최신 판. `draft`와 함께면 초안을 얹을 바탕 |
| `requests[]` | array | ①② | 판단 요청 (3.1 요청과 같은 형식) |
| `draft.policy_set` | object | 아니오 | 저장 안 한 정책 세트 `spec`(`policies`, `combining`) |
| `draft.policies[]` | array | 아니오 | 저장 안 한 정책 `{name, spec}`(최대 100). 같은 이름은 바꿔 끼우고 새 이름은 더함 |
| `decision_id` | string(UUID) | ③ | 다시 볼 지난 결정 |
| `impact.start_time` | string(RFC 3339) | ④ | 이 시각 뒤의 결정을 다시 판단 |
| `impact.end_time`, `impact.filter`, `impact.baseline_version` | | 아니오 | 끝 시각, 결정 이벤트 필터, 비교 기준 판(기본 게시 판) |
| `impact.max_requests` | integer | 아니오 | 1~10000, 기본 1000 |

① 초안 미리보기 (정책을 저장하기 전에 결과 확인):

```json
{
  "policy_set": "ztop-base",
  "draft": {"policy_set": {"policies": ["ztop-base-actions", "doc-probe-rules"], "combining": "deny-overrides"}},
  "requests": [
    {"subject": {"type": "user", "id": "lee", "properties": {"acr": "loa1", "groups": ["staff", "approvers"]}},
     "resource": {"type": "document", "id": "/doc/expense-001"}, "action": {"name": "approve"}}
  ]
}
```

```json
{"results": [{"decision": true, "context": {"decision_id": "01a2056a-0a66-70d2-90a9-38fdeba57b77", "result": "permit_conditional",
  "reason_codes": ["ALLOW_POLICY"], "obligations": [{"type": "watermark", "params": {"text": "CONFIDENTIAL"}}],
  "policy_revision": "sandslab:ztop-base@15", "ttl": 120}}]}
```

③ 지난 결정 다시 보기:

```json
{"policy_set": "ztop-base", "decision_id": "01a2056a-c7f1-70d7-8c22-883cafbeea48"}
```

```json
{"results": [], "replay": {"decision_id": "01a2056a-c7f1-70d7-8c22-883cafbeea48", "policy_revision": "sandslab:tenant@18",
  "request_summary": {"action": "approve", "subject": {"id": "lee", "type": "user"}, "resource": {"id": "/doc/expense-001", "type": "document"}},
  "reevaluable": false}}
```

`reevaluable: false`는 근거 묶음이 없거나 지나 다시 판단할 수 없다는 뜻입니다.

④ 영향 검토 응답의 `impact`: `evaluated`(다시 판단한 수), `changed`, `permit_to_deny`, `deny_to_permit`, `obligations_changed`, `not_reevaluable`, `samples[]`(바뀐 결정 최대 100건, `before`·`after`).

오류 예 - 초안 문법 오류 (`422`):

```json
{"type": ".../validation_failed.md", "title": "검증에 실패했습니다", "status": 422, "detail": "The draft does not pass validation.",
 "errors": [{"path": "/draft/policies/0/spec/source/inline", "code": "rego_parse", "message": "line 2: unexpected eof token"}]}
```

- 미리보기는 판단 API의 PDP와 같은 방식으로 판단합니다: 테넌트에 게시된 정책 모델·사이트와 다른 정책 세트로 테넌트 번들을 만들고, 미리 볼 정책 세트(판 또는 초안)를 그 자리에 넣어 정책 모델 단계(강제 조건·추가 인증) → 정책 세트 순서로 판단합니다. 그래서 `acr`이 없으면 `pending`, 공개 데모의 S 등급은 `DENY_DEVICE`처럼 판단 API와 같은 결과가 나옵니다. 상황 정보(위험 점수·기기 상태)는 넣지 않고 판단합니다.
- 결과의 `decision_id`는 기록용이 아니라 미리보기 안에서만 의미가 있습니다.
- 공개 데모에서 기관 정책을 바꿀 때는 **`:simulate`(초안) → `:apply` → `:validate` → `:publish`** 순서를 권장합니다.

### 4.8 `PublishPolicy` - `POST /mgmt/v1:publish`

| 항목 | 값 |
|---|---|
| 목적 | 정책 세트의 한 판을 게시해 PDP에 내보낸다. 예전 판을 주면 롤백 |
| 요청 | `{"policy_set": "ztop-base", "version": 16}` |
| 응답 | `200` `{policy_set, version, bundle_revision, phase: "Published"}`. 결재가 켜진 설치본은 `202` + `approval_request` |
| 오류 | `400`, `401`, `403`, `404`, `409`, `422` |

요청 필드:

| 필드 | 타입 | 필수 | 설명 |
|---|---|---|---|
| `policy_set` | string | 예 | 정책 세트 이름 |
| `version` | integer | 예 | 게시할 정책 세트 판 (Apply 응답의 `version`) |
| `target` | string | 아니오 | [초안] 배포 대상. 보내지 않음 |

응답 필드:

| 필드 | 설명 |
|---|---|
| `version` | 게시한 판 |
| `bundle_revision` | 만든 번들 판 `<테넌트>:<정책 세트>@<n>` |
| `phase` | `Published` |

```json
{"policy_set": "ztop-base", "version": 16, "bundle_revision": "sandslab:ztop-base@17", "phase": "Published"}
```

오류 (실측):

| HTTP | 코드 | `detail` | 원인 |
|---|---|---|---|
| 400 | `invalid_request` | `policy_set and version are required` | 필수 필드 빠짐 |
| 404 | `not_found` | `PolicySet no-such-set` / `PolicySet ztop-base version 66` | 정책 세트·판이 없음 |
| 422 | `validation_failed` | `The policy set does not pass validation.` (`errors[].path` `/policies/<이름>/spec/source/inline`) | 들어 있는 정책에 문법 오류 등 |
| 422 | `validation_failed` (`errors[].code` `never_published`) | `Version 3 was never published, so it cannot be a rollback target.` | 롤백하려는 예전 판이 게시된 적 없음 |

- 게시하면 PDP가 **약 10초 안에** 새 번들을 받습니다. 바로 판단하면 이전 정책으로 답할 수 있으니, 판단 응답의 `policy_revision`이 올라갈 때까지 1~2초 간격으로 다시 시도하세요(최대 60초).
- `version`이 지금 판과 같으면: 정책 세트와 그 세트가 가리키는 정책들의 **지금 내용**으로 번들을 만들어 게시합니다. 정책만 고친 뒤 같은 판을 다시 게시해도 새 번들이 나갑니다.
- `version`이 지금 판보다 낮으면 **롤백**: 그 판을 게시했던 때의 번들 내용 그대로 되돌립니다(그 사이 고친 정책 내용은 들어가지 않음). 게시한 적 없는 판이면 `422 never_published`. 정책 세트의 `metadata.version`은 그대로이고 새 `bundle_revision`이 붙습니다.
- `version`이 지금 판보다 높으면 `404`.

### 4.9 `GetProductInfo` - `GET /mgmt/v1/about`

| 항목 | 값 |
|---|---|
| 목적 | 제품·판·빌드와 구성요소 판을 본다 [초안] |
| 응답 | `200`, `{product, version, build, components: [{name, version, build, digest}]}` |
| 오류 | `401`, `403` |

```json
{"product": "K-ZTOP", "version": "0.9.0-dev+0eb0cb1adad1889d", "build": "2026-11-22T10:17:06.024Z",
 "components": [{"name": "ztop-manager", "version": "0.9.0-dev+0eb0cb1adad1889d", "build": "2026-11-22T10:17:06.024Z", "digest": "sha256:583b..."},
                {"name": "postgresql", "version": "18.7"}, ...]}
```

문의·검수 보고서에 서버 판을 적을 때 씁니다. 명세상 관리자 전용이라 설치본에 따라 `403`일 수 있습니다.

---

## 5. 오류 코드 전체 표

정책 관리 API의 problem `type` 코드 (`problems/codes.yaml`):

| 코드 | HTTP | 뜻 | 할 일 |
|---|---|---|---|
| `invalid_request` | 400 | 요청 형식 오류(JSON, `apiVersion`, 필수 필드, 필터 문법) | `errors[].path`가 가리키는 곳을 고침 |
| `unauthenticated` | 401 | 토큰 없음·만료·서명 오류 | 토큰을 다시 받음 |
| `forbidden` | 403 | 그 종류·작업 권한 없음(`missing_permission` `Kind:verb`) | 공개 데모는 Policy·PolicySet·PolicyModel만 |
| `tenant_mismatch` | 403 | `metadata.tenant_id`가 다른 테넌트 | 자기 테넌트 이름 |
| `not_found` | 404 | 이름·판·kind·결정이 없음 | 이름·판 확인 |
| `version_conflict` | 409 | `metadata.version` 빠짐·다름 | 다시 조회해 판을 넣음 |
| `in_use` | 409 | 다른 리소스가 가리키고 있어 지울 수 없음 (정책 세트가 쓰는 정책, 게시된 정책 세트) | `errors[].path`가 가리키는 쪽을 먼저 바꿈 |
| `cursor_expired` | 410 | `page_token`이 오래됨 | 첫 페이지부터 다시 |
| `payload_too_large` | 413 | 본문이 너무 큼 | 나눠 보냄 |
| `validation_failed` | 422 | 스키마·정책 검사 실패, `tenant_id` 빠짐 | `errors[]` 확인, `:validate`로 점검 |
| `unknown_sample` | 422 | 등록되지 않은 샘플 | (샘플 설치 기능용) |
| `approval_required` | 202 | 결재 대기 | 결재 뒤 다시 (공개 데모는 결재 끔) |
| `rate_limited` | 429 | 요청 한도 초과 | `Retry-After`초 기다림 (본문은 문자열일 수 있음) |
| `internal_error` | 500 | 내부 오류 | `request_id`와 함께 문의 |
| `unsupported_function` | 501 | 지원하지 않는 함수 | |
| `unavailable` | 503 | 일시 사용 불가 | 잠시 뒤 다시 |

`errors[].code`로 오는 값: `required`, `const`, `enum`, `max_length`, `max_items`, `tenant_mismatch`, `version_conflict`, `in_use`, `missing_permission`, `granting_role`, `invalid_filter`, `rego_parse`, `no_decision_rule`, `not_found`.

판단 API 오류 문자열과 원인은 [3.1](#31-evaluate--post-accessv1evaluation)의 상태 코드 표를, 사유 코드(거부 이유)는 [데이터 모델 5.1](data-model.md#51-사유-코드-reason_codes)을 보세요.

---

## 6. 함수 한눈에 보기

| API | 함수 | 메서드·경로 | 인증 | 공개 데모 |
|---|---|---|---|---|
| 토큰 | 토큰 발급 | `POST /realms/ztop/protocol/openid-connect/token` | Basic | ○ |
| 판단 | `Evaluate` | `POST /access/v1/evaluation` | mTLS | ○ |
| 판단 | `Evaluations` | `POST /access/v1/evaluations` | mTLS | ○ |
| 판단 | `GetAuthzenConfiguration` | `GET /.well-known/authzen-configuration` | 없음 | ○ |
| 판단 | `GetDecisionTokenKeys` | `GET /.well-known/jwks.json` | 없음 | ○ |
| 판단 | gRPC `AccessService.Evaluate`·`Evaluations` | `ztop.access.v1.AccessService` | mTLS | - (가짜 플랫폼) |
| 판단 | `SearchSubject`·`SearchResource`·`SearchAction` | `POST /access/v1/search/*` | mTLS | - |
| 판단 | `RevokeDecisionTokens` | `POST /access/v1/token-revocations` | 구성요소 mTLS | - |
| 관리 | `Get` | `GET /mgmt/v1/{kind}/{id}` | Bearer | ○ |
| 관리 | `List` | `GET /mgmt/v1/{kind}` | Bearer | ○ |
| 관리 | `ListVersions` | `GET /mgmt/v1/{kind}/{id}/versions` | Bearer | ○ |
| 관리 | `Apply` | `POST /mgmt/v1:apply` | Bearer | ○ |
| 관리 | `Delete` | `DELETE /mgmt/v1/{kind}/{id}` | Bearer | ○ |
| 관리 | `Validate` | `POST /mgmt/v1:validate` | Bearer | ○ |
| 관리 | `Simulate` | `POST /mgmt/v1:simulate` | Bearer | ○ |
| 관리 | `PublishPolicy` | `POST /mgmt/v1:publish` | Bearer | ○ |
| 관리 | `GetProductInfo` | `GET /mgmt/v1/about` | Bearer | ○ |

언어별 호출 예: bash·Python은 이 폴더의 `quickstart.sh`·`quickstart.py`, Java는 `samples/api-quickstart/java`, C는 `samples/api-quickstart/c`를 보세요.
