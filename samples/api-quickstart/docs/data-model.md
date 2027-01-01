# K-ZTOP 데이터 모델 레퍼런스

K-ZTOP data model reference - resources, access requests and decisions, events and catalogs

API가 주고받는 데이터의 필드를 한곳에 모았습니다. 함수별 사용법은 [API 레퍼런스](api-reference.md)를 보세요.

- 근거: K-ZTOP spec 공개판 0.9 초안의 JSON Schema(`data-model/*.v1.schema.json`, `events/*.v1.schema.json`)와 카탈로그(`data-model/catalog/*.yaml`). 표가 스키마와 다르면 스키마가 맞습니다.
- 표의 "필수"는 스키마의 `required`입니다. "서버"는 서버만 쓰는 필드(보내도 무시)입니다.
- `[초안]`은 명세에서 아직 바뀔 수 있다고 표시한 필드입니다.

## 목차

1. [리소스 봉투](#1-리소스-봉투)
2. [정책 리소스](#2-정책-리소스)
3. [판단 요청과 결정](#3-판단-요청과-결정)
4. [이벤트](#4-이벤트)
5. [카탈로그](#5-카탈로그)
6. [열거형 모음](#6-열거형-모음)

---

## 1. 리소스 봉투

정책 관리 API의 모든 리소스는 같은 봉투에 담깁니다(스키마 `resource_envelope.v1`). 봉투 키(`apiVersion`·`kind`)만 camelCase이고 나머지는 snake_case입니다.

| 필드 | 타입 | 필수 | 설명 |
|---|---|---|---|
| `apiVersion` | string | 예 | 언제나 `kr.ztop/v1` |
| `kind` | string | 예 | 리소스 종류 (`Policy`·`PolicySet`·`PolicyModel` 등) |
| `metadata` | ObjectMeta | 예 | 1.1 |
| `spec` | object | 예 | 종류별 내용 (2장) |
| `status` | ResourceStatus | 서버 | 1.2 |

### 1.1 ObjectMeta (`metadata`)

| 필드 | 타입 | 필수 | 제약 | 설명 |
|---|---|---|---|---|
| `tenant_id` | string | 예 | `^[a-z][a-z0-9-]{2,31}$` | 테넌트. 요청 호스트의 테넌트와 같아야 함(다르면 `403 tenant_mismatch`). 플랫폼 기본 리소스는 `platform` |
| `name` | string | 예 | `^[a-z0-9]([a-z0-9._-]{0,251}[a-z0-9])?$` | 종류 안에서 테넌트마다 유일한 이름 |
| `uid` | string(UUID) | 서버 | UUIDv7 | 서버가 붙이는 ID |
| `version` | integer | 고칠 때 | 0 이상 | 판 번호(낙관적 잠금). 고칠 때 지금 판과 같아야 함(다르면 `409`) |
| `labels` | object<string,string> | 아니오 | | 자유 라벨. 목록 필터에 씀(`metadata.labels.owner="hr"`) |
| `created_at`, `updated_at` | string(date-time) | 서버 | | 만든·고친 시각 |
| `created_by`, `updated_by` | string | 서버 | | 만든·고친 주체 ID (`system:defaults`는 설치 기본값) |

### 1.2 ResourceStatus (`status`)

| 필드 | 타입 | 설명 |
|---|---|---|
| `phase` | string | 수명 단계 (1.3) |
| `message` | string | 사람이 읽는 메모 (예 `published: sandslab:ztop-base@16`) |
| `observed_version` | integer | 이 상태가 가리키는 `metadata.version` |
| `approval_request` | string(UUID) | 이 변경의 결재 요청 (결재 켠 설치본) |

### 1.3 수명 단계 (`status.phase`)

| 값 | 뜻 |
|---|---|
| `Draft` | 저장됨, 게시 전 |
| `InReview` | 결재 대기 (공개 데모에서는 생기지 않음) |
| `Approved` | 결재 승인, 게시 전 |
| `Rejected` | 결재 반려 |
| `Published` | 게시됨 (정책 세트는 PDP에 나감) |
| `Retired` | 쓰지 않음 |

---

## 2. 정책 리소스

판단은 **정책 모델 → 정책 세트 → 정책**의 세 층으로 이루어집니다. 관계와 판단 순서는 [정책 작성 가이드 2장](policy-guide.md#2-판단이-내려지는-순서)에 있습니다.

### 2.1 Policy (정책)

정책 하나 = 정책 언어 모듈 하나. 경로 이름 `policies`.

| 필드 | 타입 | 필수 | 값 | 설명 |
|---|---|---|---|---|
| `spec.engine` | string | 예 | `opa`·`cedar`·`xacml`·`external` | 평가 엔진. **0.9에서 쓸 수 있는 것은 `opa`**(Rego)와 `external`(외부 엔진, 자체 설치본) |
| `spec.language` | string | 예 | `rego` 등 | 정책 언어 |
| `spec.source.inline` | string | 둘 중 하나 | | 정책 원문 |
| `spec.source.git` | object | 둘 중 하나 | `{repo(URI), ref, path}` | [초안] Git 원본 위치 |
| `spec.profile` | string | 아니오 | | 적용 프로파일 이름 |

```yaml
apiVersion: kr.ztop/v1
kind: Policy
metadata: {tenant_id: kisa, name: hr-approval}
spec:
  engine: opa
  language: rego
  source:
    inline: |
      package kisa.hr.approval
      import rego.v1
      decision := {"allow": true, "reason_codes": ["ALLOW_POLICY"], "obligations": [], "ttl": 300} if {
        input.action.name == "approve"
        "approvers" in object.get(input.subject, ["properties", "groups"], [])
      }
```

### 2.2 PolicySet (정책 세트)

정책을 묶고 결합 규칙을 정합니다. 게시 단위입니다. 경로 이름 `policy-sets`.

| 필드 | 타입 | 필수 | 설명 |
|---|---|---|---|
| `spec.policies` | array<string> | 예 (1개 이상) | 정책 이름 목록. **순서가 의미 있음**(`first-applicable`) |
| `spec.combining` | string (enum) | 예 | 결합 규칙: 아래 네 값만 (명세 `PolicySetCombining`). 다른 값은 검증에서 `error`, 적용에서 `422` |
| `spec.profile_chain` | array<string> | 아니오 | 프로파일 적용 순서 (공통 → 분야 → 기관 → 사이트) |

`combining` 값 (참조 구현의 동작):

| 값 | 동작 |
|---|---|
| `deny-overrides` | 하나라도 거부하면 그 거부. 거부가 없고 허용이 있으면 허용(사유·의무는 합치고 `ttl`은 가장 짧은 값). 해당 정책이 없으면 `DENY_NO_POLICY` |
| `permit-overrides` | 하나라도 허용하면 그 허용. 없으면 처음 나온 거부 |
| `first-applicable` | `policies` 순서대로 보다가 처음 해당하는 정책의 결정 |
| `all-must-permit` | 모든 정책이 해당하고 허용해야 허용. 하나라도 해당하지 않거나 거부하면 거부 |

공개 데모 테넌트의 판단에 쓰이는 정책 세트는 정책 모델이 가리키는 **`ztop-base`** 하나입니다(정책 모델의 `allow.policy_set`).

```yaml
apiVersion: kr.ztop/v1
kind: PolicySet
metadata: {tenant_id: kisa, name: ztop-base, version: 3}
spec:
  policies: [ztop-base-actions, hr-approval]
  combining: deny-overrides
```

### 2.3 PolicyModel (정책 모델)

최소 접근 조건 표(매트릭스) + 허용 정책 세트 + 대응 규칙. 플랫폼 기본 모델 `n2sf`·`nist`·`kzta`는 읽기 전용이고, 공개 데모 테넌트는 `n2sf`로 판단합니다. 경로 이름 `policy-models`. [초안]

| 필드 | 타입 | 필수 | 설명 |
|---|---|---|---|
| `spec.title` | LocalizedText | 아니오 | `{ko, en}` |
| `spec.framework` | string | 예 | `n2sf`·`nist`·`kzta`·`custom` |
| `spec.model_version` | integer | 예 | 모델 판(게시한 판은 바뀌지 않음) |
| `spec.base` | `{name, model_version}` | 아니오 | 복사해 온 원본 모델 |
| `spec.read_only` | boolean | 아니오 | 플랫폼 기본 모델은 `true` |
| `spec.levels[]` | `{name, title, n2sf_grades[]}` | 예 | 등급 축(높은 것부터). 예 `C`·`S`·`O` |
| `spec.subject_classes[]` | `{name, title, kind, match}` | 예 | 주체 유형 축. `kind`: `human`·`workload`. `match`: `subject_types`·`groups`·`roles`·`orgs`·`attributes` |
| `spec.default_class` | string | 아니오 | 어느 유형에도 맞지 않는 주체의 유형 |
| `spec.matrix` | 유형 → 등급 → 칸 | 예 | 최소 접근 조건 (아래 칸 표) |
| `spec.allow` | `{policy_set, combining}` | 예 | 작업 권한을 정하는 정책 세트와 결합 규칙 |
| `spec.response` | `{detection_rules[], response_rules[]}` | 아니오 | 대응 규칙 이름 |
| `spec.decision_ttl_max` | integer | 아니오 | 모든 결정 `ttl`의 상한(초) |
| `spec.mapping[]` | `{item, standard, clause, strength, note}` | 아니오 | 표준 대응표 |

매트릭스 칸(`MatrixCell`)의 키 - 빠진 키는 조건 없음:

| 키 | 타입 | 못 맞추면 |
|---|---|---|
| `deny` | boolean | `DENY_CELL` (이 유형은 이 등급에 접근 불가) |
| `min_clearance` | string(등급 이름) | `DENY_GRADE` |
| `min_loa` | `loa1`~`loa3` | 추가 인증 (`STEP_UP_REQUIRED`) |
| `phishing_resistant` | boolean | 추가 인증 (amr에 `hwk`·`phr`·`phrh` 필요) |
| `device` | `{trust, max_patch_age_days, antivirus, disk_encryption}` | `DENY_DEVICE` (추가 인증으로 안 풀림). `trust`: `none`·`registered`·`managed`·`compliant` |
| `network` | `{zones[], remote}` | `DENY_NETWORK`. `remote`: `allow`·`deny` |
| `session` | `{max, idle}` (초) | 결정 `ttl` 상한 |
| `reauth` | `{period, on_actions[]}` | 추가 인증 (`max_age`) |
| `risk` | `{step_up, deny}` (0~100) | 추가 인증 / `DENY_RISK` |
| `risk_unavailable` | `deny`·`open` | 위험 점수가 없을 때 `deny`면 `EVAL_ATTRIBUTE_MISSING` |
| `max_sessions` | integer | `DENY_CONCURRENCY` |
| `failsafe` | `deny`·`allow`·`cache` | PDP에 닿지 못할 때 PEP 동작 |
| `obligations[]` | Obligation | 이 칸의 모든 허용에 붙는 의무 |
| `decision_ttl_max` | integer | 이 칸의 `ttl` 상한 |
| `workload` | `{identity[], token_ttl_max, paths[]}` | 워크로드 유형 조건 |
| `restricted` | `{when[], actions[], obligations[]}` | 기기·네트워크 조건을 못 맞춰도 의무를 붙여 제한 허용 (`ALLOW_RESTRICTED`) |

기본 모델 `n2sf`의 일반 사용자(`user`) 칸:

| 등급 | 최소 조건 (요약) |
|---|---|
| `O` 공개 | `min_loa: loa1`, 기기 조건 없음, 세션 24시간·무활동 30분 |
| `S` 민감 | `loa2`, 관리 기기(`managed`), 위험 40 이상 추가 인증·70 이상 거부, 위험 점수 없으면 거부, failsafe deny |
| `C` 기밀 | 인가 등급 `C`, `loa3`, 피싱 저항 인증, 준수 기기, 내부망만(원격 거부), 1시간 재인증·`download`·`delete` 때 재인증, 동시 세션 1, `ttl` 최대 300초 |

전체 값은 platform 저장소 `policies/models/n2sf.yaml`에 있습니다.

---

## 3. 판단 요청과 결정

### 3.1 판단 요청 (`access_evaluation_request.v1`)

| 필드 | 타입 | 필수 | 스키마 |
|---|---|---|---|
| `subject` | AccessSubject | 예 | `access_subject.v1` |
| `resource` | AccessResource | 예 | `access_resource.v1` |
| `action` | AccessAction | 예 | `access_action.v1` |
| `context` | AccessContext | 아니오 | `access_context.v1` |

AccessSubject:

| 필드 | 타입 | 필수 | 설명 |
|---|---|---|---|
| `type` | string | 예 | `user`·`service`·`device`·`workload` |
| `id` | string | 예 | 1자 이상. 사람·서비스는 IdP `sub`. `(properties.issuer, id)`가 주체를 구별 |
| `properties.issuer` | string(URI) | K-ZTOP에서 사람·서비스는 필수 권장 | 인증한 IdP |
| `properties.acr` | string | 사실상 필수 | 인증 강도 `loa1`·`loa2`·`loa3` |
| `properties.amr` | array<string> | 아니오 | 인증 수단 (RFC 8176) |
| `properties.groups` | array<string> | 아니오 | 그룹 |
| `properties.roles` | array<string> | 아니오 | 역할 |
| `properties.org` | string | 아니오 | 소속 기관 |
| `properties.device_id` | string | 아니오 | 기기 ID |
| `properties.device_id_kind` | string | 아니오 | `mac`: `device_id`가 MAC 주소 |
| `properties.clearance` | string | 아니오 | 인가 등급 |
| `properties.auth_time` | integer | 아니오 | 마지막 인증 시각(epoch 초) [초안] |

AccessResource:

| 필드 | 타입 | 필수 | 설명 |
|---|---|---|---|
| `type` | string | 예 | 카탈로그 자원 종류 (`web_page`·`file`·`server`·`database`) 또는 기관이 정한 종류 |
| `id` | string | 예 | 1자 이상 |
| `properties.n2sf_grade` | string | 아니오 | `C`·`S`·`O`, 없으면 `O` |
| `properties.owner_org` | string | 아니오 | 소유 기관 |
| `properties.classification` | string | 아니오 | 데이터 분류 라벨 |
| `properties.zone` | string | 아니오 | 위치 구역 |
| `properties.labels` | object | 아니오 | 자유 라벨 |
| `properties.allowed_actions` | array<string> | 아니오 | (기본 정책 `ztop-base-actions`가 읽는 비표준 키) |

AccessAction: `name`(string, 필수, 1자 이상), `properties`(object, 표준 키 없음).

AccessContext:

| 필드 | 타입 | 설명 |
|---|---|---|
| `time` | string(date-time) | 요청 시각 |
| `network_zone` | string | 네트워크 구역 |
| `ip` | string | 클라이언트 IP |
| `geo` | string | 위치 [초안] |
| `pep_id` | string | 묻는 PEP. 인증서의 PEP ID와 같아야 함(다르면 `403`) |
| `session_id` | string | 사용자 세션 |
| `risk` | object | 요청 시점 위험 점수 사본 |
| `session_expires_at` | string(date-time) | 세션이 끝나는 시각 → `ttl` 상한 [초안] |
| `reauth_expires_at` | string(date-time) | 재인증해야 하는 시각 → `ttl` 상한 [초안] |

**속성 계약 주의**: 각 PEP에는 보낼 수 있는 속성 목록(속성 계약)이 등록됩니다. 계약 밖의 속성은 C·S 등급 판단에 쓰이지 않습니다. O 등급 판단과 정책 규칙에는 그대로 들어갑니다.

### 3.2 결정 (`decision.v1`)

| 필드 | 타입 | 필수 | 설명 |
|---|---|---|---|
| `decision` | boolean | 예 | `true` = 허용 |
| `context.decision_id` | string(UUIDv7) | 예 | 결정 ID |
| `context.reason_codes` | array<string> | 예 | 사유 코드 (5.1) |
| `context.obligations` | array<Obligation> | 아니오 | 의무 (3.3) |
| `context.policy_revision` | string | 예 | `<테넌트>:<번들>@<n>` |
| `context.ttl` | integer | 아니오 | 캐시해도 되는 초. 허용은 정책 `ttl`·세션 남은 시간·재인증까지·속성 유효 기간·칸과 모델 상한 중 **가장 작은 값**. 거부·pending·error는 0 |
| `context.decision_token` | string(JWT) | 아니오 | 결정 토큰 (3.4) |
| `context.result` | string | 아니오 | `permit`·`permit_conditional`·`pending`·`deny`·`error` |
| `context.context_snapshot_id` | string | 아니오 | 판단이 읽은 상황 정보 묶음 [초안] |
| `context.context_revisions[]` | `{entity_type, entity_id, revision}` | 아니오 | 대상별 상황 정보 판. PEP는 이미 본 무효화 판보다 오래된 결정을 캐시하지 않음 [초안] |

`result`와 `decision`의 관계:

| `result` | `decision` | 의무 | 뜻 |
|---|---|---|---|
| `permit` | `true` | 없음 | 허용 |
| `permit_conditional` | `true` | 있음 | 의무를 수행하는 조건으로 허용 |
| `pending` | `false` | `step_up` 또는 사유 `APPROVAL_REQUIRED` | 추가 인증·승인 뒤 다시 묻기 |
| `deny` | `false` | (정책이 넣으면 있을 수 있음) | 거부 |
| `error` | `false` | 없음 | 판단 불가 → 거부로 처리 |

### 3.3 Obligation (의무)

| 필드 | 타입 | 필수 | 설명 |
|---|---|---|---|
| `type` | string | 예 | `^[a-z][a-z0-9_]*$`, 카탈로그 종류 (5.2) |
| `params` | object | 아니오 | 종류별 매개변수. 예 `step_up` → `{acr_values, max_age}` |

규칙: PEP는 **허용에 붙은 의무를 모두 수행할 수 있을 때만** 허용을 씁니다. 하나라도 처리기가 없거나 실패하면 거부(`DENY_OBLIGATION_UNSUPPORTED`)합니다(XACML 3.0과 같은 규칙).

### 3.4 결정 토큰 클레임 (`decision_token_claims.v1`)

허용 결정에 붙는 JWT입니다. PEP가 자원 서버에 결정을 증명하거나 오프라인으로 다시 확인할 때 씁니다. **서명만 맞다고 믿지 말고 모든 클레임을 확인**해야 합니다(검증 프로파일). [초안]

| 클레임 | 타입 | 필수 | 확인할 것 |
|---|---|---|---|
| `iss` | URI | 예 | 테넌트 PDP `https://<테넌트>.<서버>/pdp` (= `policy_decision_point`) |
| `sub` | string | 예 | 요청 주체 `subject.id` |
| `ztop_idp` | URI | 예 | 주체 IdP (`subject.properties.issuer`) |
| `sid` | string | 아니오 | 세션 ID |
| `aud` | string | 예 | 보호 자원 식별자 |
| `ztop_res` | `{type, id}` | 예 | 자원이 지금 요청과 같은지 |
| `ztop_act` | string | 예 | 작업이 지금 요청과 같은지 |
| `acr`, `amr` | string, array | 예 | 인증 강도·수단 |
| `auth_time` | integer | 아니오 | `max_age` 확인 |
| `decision_id` | UUID | 예 | 결정 ID |
| `policy_rev` | string | 예 | 번들 판 |
| `rev_gen` | integer | 예 | 폐기 목록 세대. 가진 폐기 목록보다 새로우면 다시 판단 |
| `obl` | array<string> | 아니오 | 의무 종류 요약 |
| `ztop_obl` | array<Obligation> | 아니오 | 의무와 `params` (서명됨) |
| `iat`, `nbf`, `exp` | integer | 예 | 시각. `exp - iat` = 결정 `ttl` |
| `jti` | UUID | 예 | 토큰 ID (폐기 대상) |
| `cnf.x5t#S256` | string | 예 | 제시자 mTLS 인증서의 SHA-256 지문 - 토큰을 낸 PEP 인증서와 같아야 함 |

서명 키는 `/.well-known/jwks.json`, 허용 알고리즘은 ES256·ES384·EdDSA·RS256·PS256입니다.

### 3.5 다건 판단 요청·응답

| 스키마 | 필드 |
|---|---|
| `access_evaluations_request.v1` | 기본값 `subject`·`action`·`resource`·`context`, `evaluations[]`(각 항목 같은 네 필드 중 일부), `options.evaluations_semantic`(`execute_all` 기본·`deny_on_first_deny`·`permit_on_first_permit`) |
| `access_evaluations_response.v1` | `evaluations[]`: 결정(3.2) - 요청 순서대로 |

---

## 4. 이벤트

K-ZTOP 구성요소는 판단·집행·인증·변경을 **CloudEvents 1.0 구조화 JSON** 이벤트로 남깁니다. 공개 데모에서 기관이 이벤트를 직접 받지는 않지만, 자체 설치본과 SIEM 연동, PEP SDK의 집행 이벤트 보내기(`Events`)가 이 형식을 씁니다.

### 4.1 봉투 (`events/envelope.v1`)

| 속성 | 타입 | 필수 | 설명 |
|---|---|---|---|
| `specversion` | string | 예 | `1.0` |
| `id` | UUIDv7 | 예 | 이벤트 ID. 중복 제거 키 |
| `source` | string | 예 | `/ztop/<테넌트>/<구성요소>/<인스턴스>` (예 `/ztop/default/pdp/pdp-0`) |
| `type` | string | 예 | `kr.ztop.<유형>.v1` |
| `time` | date-time | 예 | 발생 시각 (UTC) |
| `dataschema` | URI | 예 | `https://github.com/k-ztop/spec/blob/main/events/<유형>.v1.schema.json` |
| `tenantid` | string | 예 | 테넌트 (`data.tenant_id`와 같음) |
| `sequence` | string | 예 | 소스별 순번, 20자리 0 채움 |
| `data` | object | 예 | 유형별 내용 |
| `subject` | string | 아니오 | 대상 자원·주체 ID |
| `datacontenttype` | string | 아니오 | `application/json` |
| `requestid` | string | 요청에서 생긴 이벤트는 예 | 원래 요청의 `X-Request-ID` |
| `sessionid` | string | 아니오 | 사용자 세션 |
| `decisionid` | UUID | decision·enforcement·violation은 예 | 결정 ID |
| `policyrev` | string | decision은 예 | 번들 판 |
| `pepid` | string | enforcement·sync는 예 | 집행 지점 |
| `traceparent` | string | 아니오 | W3C Trace Context |

이벤트 유형:

| `type` | 내용 |
|---|---|
| `kr.ztop.decision.v1` | PDP 판단 |
| `kr.ztop.enforcement.v1` | PEP 집행 결과 |
| `kr.ztop.violation.v1` | 정책 위반 |
| `kr.ztop.authn.v1` | 인증 |
| `kr.ztop.signal.v1` | 위험 신호 |
| `kr.ztop.change.v1` | 관리 변경 (적용·게시·삭제) |
| `kr.ztop.sync.v1` | 동기화 |
| `kr.ztop.context.v1` | 상황 정보 변경 |

개인정보 속성(카탈로그 `pii: true`)은 `hmac-sha256:<kid>:<base64url>`로 가려 남깁니다.

### 4.2 결정 이벤트 `data` (`events/decision.v1`)

| 필드 | 타입 | 필수 | 설명 |
|---|---|---|---|
| `tenant_id` | string | 예 | 테넌트 |
| `actor` | `{type, id}` | 예 | 주체 |
| `target` | `{type, id}` | 아니오 | 자원 |
| `action` | string | 예 | 작업 |
| `outcome` | string | 예 | 결과 요약 (`allow`·`deny` 등) |
| `reason_codes` | array | 아니오 | 사유 코드 |
| `severity` | string | 예 | 심각도 |
| `n2sf_grade` | string | 아니오 | 자원 등급 |
| `request` | object | 예 | 요청 요약 `{subject, resource, action, context}` (개인정보 가림) |
| `decision` | boolean | 예 | 허용 여부 |
| `obligations` | array | 아니오 | 의무 |
| `latency_us` | integer | 예 | PDP 처리 시간(마이크로초) |
| `decision_token_jti` | string | 아니오 | 발급한 결정 토큰 `jti` |
| `trust_exceptions` | array | 아니오 | 적용된 신뢰도 예외 이름 |
| `trigger` | string | 예 | `initial`·`reevaluation` |
| `trigger_event_id` | UUID | 아니오 | 재평가를 일으킨 이벤트 |
| `sample_rate` | number | 아니오 | 표본 비율 |
| `result` | string | 아니오 | 4상태 결과 |
| `model` | `{name, model_version}` | 아니오 | 판단한 정책 모델 판 |
| `site` | string | 아니오 | 자원이 속한 사이트 |
| `matrix_cell` | `{subject_classes[], level}` | 아니오 | 쓴 매트릭스 칸 |
| `stages[]` | `{stage, passed, reason_codes}` | 아니오 | 단계별 결과 (`attributes`·`mandatory`·`risk`·`permission`·`step_up`·`result`) |
| `aggregate` | `{count, first_time, last_time, window_s}` | 아니오 | 같은 단순 허용 여러 건을 묶은 경우 |

예 (명세 `examples/events/decision.json`, 줄임):

```json
{
  "specversion": "1.0", "id": "0192f3a0-7c1e-7b2a-9c3d-4e5f60718301", "source": "/ztop/default/pdp/pdp-0",
  "type": "kr.ztop.decision.v1", "time": "2026-10-16T09:00:00.012Z",
  "dataschema": "https://github.com/k-ztop/spec/blob/main/events/decision.v1.schema.json",
  "tenantid": "default", "sequence": "00000000000000018234", "requestid": "7f3c2a10-0000-4000-8000-000000000001",
  "decisionid": "0192f3a1-7c2e-7d4b-9a11-3c5e7f901234", "policyrev": "default:ps-main@42", "pepid": "pep-web-01",
  "data": {
    "tenant_id": "default", "actor": {"type": "user", "id": "u-1024"}, "target": {"type": "web_page", "id": "/demo/secret"},
    "action": "read", "outcome": "deny", "reason_codes": ["STEP_UP_REQUIRED"], "severity": "low", "n2sf_grade": "C",
    "request": {"subject": {"type": "user", "id": "u-1024", "properties": {"acr": "loa2", "groups": "hmac-sha256:default-mask-01:q1Zk..."}}, ...},
    "decision": false, "obligations": [{"type": "step_up", "params": {"acr_values": "loa3", "max_age": 300}}],
    "latency_us": 820, "trigger": "initial"
  }
}
```

나머지 유형의 필드는 명세 `events/<유형>.v1.schema.json`과 `examples/events/`를 보세요.

---

## 5. 카탈로그

카탈로그는 명세가 정한 코드 목록입니다(`data-model/catalog/*.yaml`, 모두 `draft`). 정책·PEP·이벤트가 같은 코드를 씁니다.

### 5.1 사유 코드 (`reason_codes`)

| 분류 | 코드 | 뜻 |
|---|---|---|
| 허용 | `ALLOW_POLICY` | 정책에 따라 허용 |
| 허용 | `ALLOW_RESTRICTED` | 기기·네트워크 조건은 못 맞췄지만 셀의 제한 접근으로 의무(내려받기 차단 등)와 함께 허용 |
| 허용 | `ALLOW_FAILSAFE` | PDP 통신 단절 시 집행 정책 allow 적용 (C·S 등급 자원에는 쓰지 않음) |
| 허용 | `TRUST_EXCEPTION` | 승인·게시된 신뢰도 예외로 위험·기기 단계를 건너뛰고 허용 (등급 단계는 건너뛰지 않음) |
| 정책·모델 거부 | `DENY_NO_POLICY` | 적용할 정책 없음 |
| 정책·모델 거부 | `DENY_CELL` | 정책 매트릭스에서 이 주체 유형은 이 등급에 접근할 수 없어 거부 |
| 정책·모델 거부 | `DENY_GRADE` | N2SF 등급 조건 불충족으로 거부 |
| 정책·모델 거부 | `DENY_GRADE_DISCONNECTED` | 중앙과 단절된 PDP는 C·S 등급 자원을 판단하지 않아 거부 (O 등급은 갖고 있는 번들로 판단) |
| 정책·모델 거부 | `DENY_DEVICE` | 기기 조건(등록·관리·준수) 미충족으로 거부. 추가 인증으로 풀리지 않음 |
| 정책·모델 거부 | `DEVICE_NOT_MANAGED` | PEP가 본 기기 MAC이 관리 기기 목록(device.posture mac_addresses)에 없거나 두 기기에 있어 기기를 알 수 없음 (DENY_DEVICE와 함께) |
| 정책·모델 거부 | `DEVICE_ID_WEAK` | MAC으로만 식별한 기기라 신뢰도가 낮아 C 자원의 기기 조건을 채우지 못함 (DENY_DEVICE와 함께) |
| 정책·모델 거부 | `DENY_NETWORK` | 허용된 네트워크 구역·원격 접속 조건 밖이라 거부 |
| 정책·모델 거부 | `DENY_RISK` | 위험점수 임계치 초과로 거부 |
| 정책·모델 거부 | `DENY_CONCURRENCY` | 동시 세션 수 제한을 넘어 거부 |
| 정책·모델 거부 | `DENY_NO_MODEL` | 번들에 정책 모델도 그 등급의 등급 규칙도 없어 C·S 자원을 거부(판단 근거 없음 = 닫힘) |
| 정책·모델 거부 | `DENY_TIME` | 허용 시간대(업무 시간 등) 밖이라 거부 |
| 정책·모델 거부 | `DENY_URL_CATEGORY` | 이동하려는 주소의 분류(URL 분류)가 막혀 있어 거부 |
| 정책·모델 거부 | `DENY_TOKEN_INVALID` | PEP가 보낸 주체 토큰이 신뢰하는 발급자의 것으로 확인되지 않아(서명·발급자·대상·기간·sub 불일치) 거부 |
| 추가 조건(pending) | `STEP_UP_REQUIRED` | 추가 인증 필요 (decision=false + step_up 의무) |
| 추가 조건(pending) | `APPROVAL_REQUIRED` | 승인을 받은 뒤 다시 평가해야 함 (완료 전 불허) |
| 평가 오류(닫힘) | `EVAL_ATTRIBUTE_MISSING` | 판단에 필요한 속성을 알 수 없어(값 없음·PIP 연결 안 됨) 거부 |
| 평가 오류(닫힘) | `EVAL_ATTRIBUTE_EXPIRED` | 판단에 필요한 속성의 유효 기간이 지나 거부 |
| 평가 오류(닫힘) | `EVAL_POLICY_ERROR` | 정책 평가 오류(실행 오류·판단 계약 위반)로 거부 |
| 평가 오류(닫힘) | `POLICY_CONTEXT_INCOMPLETE` | 판단에 필요한 정보의 출처·품질 근거가 모자라 거부 |
| PEP가 붙이는 코드 | `DENY_PDP_UNAVAILABLE` | PDP 통신 단절 시 집행 정책 deny 적용 |
| PEP가 붙이는 코드 | `DENY_BLOCKED` | F5 명령으로 차단된 주체·기기라 PEP가 거부 |
| PEP가 붙이는 코드 | `DENY_OBLIGATION_UNSUPPORTED` | 허가에 붙은 의무를 PEP가 수행하지 못해(처리기 없음·실패) PEP가 거부 |
| 테넌트 수용(로그인 단계) | `DENY_LOA` | 테넌트 수용 최소 보증 수준(min_loa) 미달로 거부 |
| 테넌트 수용(로그인 단계) | `DENY_GROUP` | 테넌트 수용 허용 그룹(allowed_groups)에 없어 거부 |
| 테넌트 수용(로그인 단계) | `DENY_EXPIRED` | 테넌트 수용 기한(valid_until)이 지나 거부 |
| 속성·정보원 근거·기타 | `NEW_DEVICE` | 처음 보는 기기 (위험점수 근거) |
| 속성·정보원 근거·기타 | `NO_SOURCE` | 속성을 줄 소스가 없음 |
| 속성·정보원 근거·기타 | `AMBIGUOUS_ALIAS` | 별칭이 서로 다른 두 엔터티에 붙어 있어(연결 충돌) 그 별칭으로는 찾지 않음 |
| 속성·정보원 근거·기타 | `EXPIRED` | 속성 값의 유효 기간(위험점수 ttl·속성 TTL)이 지나 쓰지 않음 |
| 속성·정보원 근거·기타 | `STALE` | 관측이 정책이 허용하는 나이(max_age)보다 오래됨 |
| 속성·정보원 근거·기타 | `UNKNOWN_ATTRIBUTE` | 카탈로그에 없는 속성 |
| 속성·정보원 근거·기타 | `QUALITY_INSUFFICIENT` | 값의 품질이 정책이 요구하는 수준보다 낮음 |
| 속성·정보원 근거·기타 | `VALUE_CONFLICT` | 같은 시각의 서로 다른 값이 충돌해 고를 수 없음 |
| 속성·정보원 근거·기타 | `RETRACTED` | 같은 출처의 값이 철회된 시각 이전의 관측이라 반영하지 않음(삭제된 값이 되살아나지 않음) |
| 속성·정보원 근거·기타 | `SOURCE_UNAVAILABLE` | 값을 줄 정보원이 지금 응답하지 않음 |
| 속성·정보원 근거·기타 | `EGRESS_BLOCKED` | 격리 브라우저의 바깥 연결이 egress 규칙으로 막힘(내부 대역·메타데이터·루프백 주소로 풀리거나 허용 밖 포트, 예외 목록 밖) |

정책이 거부할 때 넣는 사유 코드는 이 표의 코드를 우선 쓰세요. 표에 맞는 것이 없으면 대문자·숫자·`_`로 된 기관 코드를 써도 판단은 되지만(`^[A-Z][A-Z0-9_]*$`), 다른 기관·도구가 뜻을 모릅니다.

### 5.2 의무 종류 (`obligation_types`)

| 종류 | 뜻 | `params` |
|---|---|---|
| `step_up` | 추가 인증 요구 (OIDC acr_values·max_age) | `acr_values`(string), `max_age`(integer) |
| `session_ttl` | 세션 유지 시간 제한 | 정의 없음(정책이 정함) |
| `mask` | 화면·응답 일부 가림 | 정의 없음(정책이 정함) |
| `watermark` | 워터마크 표시 | 정의 없음(정책이 정함) |
| `record` | 세션 녹화 | 정의 없음(정책이 정함) |
| `clipboard_block` | 클립보드 차단 | 정의 없음(정책이 정함) |
| `download_block` | 내려받기 차단 | 정의 없음(정책이 정함) |
| `upload_block` | 올리기(파일 업로드) 차단 | 정의 없음(정책이 정함) |
| `print_block` | 인쇄 차단 | 정의 없음(정책이 정함) |

### 5.3 작업 (`actions`)

| 코드 | 뜻 |
|---|---|
| `read` | 읽기 |
| `write` | 쓰기 |
| `delete` | 삭제 |
| `execute` | 실행 |
| `connect` | 접속 |
| `download` | 내려받기 |
| `upload` | 올리기 |
| `print` | 인쇄 |

정책이 다른 작업 이름(`approve` 등)을 써도 판단은 됩니다. 기관끼리 맞출 이름은 이 표를 먼저 쓰세요.

### 5.4 엔터티 종류 (`entity_types`)

| 코드 | 쓰임 | 뜻 |
|---|---|---|
| `user` | subject | 사용자 |
| `service` | subject | 서비스 |
| `device` | subject | 기기 |
| `workload` | subject | 워크로드 |
| `group` | principal | 그룹 (테넌트 할당) |
| `web_page` | resource | 웹 페이지 |
| `file` | resource | 파일 |
| `server` | resource | 서버 |
| `database` | resource | 데이터베이스 |
| `session` | session | 사용자 세션 |

### 5.5 속성 (`attributes`)

상황 정보 허브(PCH)가 주고 정책이 `input.attributes["이름"]`으로 읽는 속성입니다. 공개 데모에는 이 정보원이 연결되어 있지 않습니다.

| 이름 | 대상 | 값 형 | 개인정보 | 뜻 |
|---|---|---|---|---|
| `risk.score` | user | object | 아니오 | 위험점수 (0~100, 높을수록 위험) |
| `device.posture` | device | object | 아니오 | 기기 자세 |
| `n2sf.clearance` | user | string | 아니오 | 보안 인가 등급 (O·S·C, PDP N2SF 등급 단계가 PEP가 보낸 값 대신 씀) |
| `hr.department` | user | string | 예 | 인사 부서 |
| `authn.last_login_ip` | user | string | 예 | 마지막 로그인 주소 (authn 이벤트) |
| `authn.last_acr` | user | string | 아니오 | 마지막 로그인의 인증 수준 (loa1~loa3) |

---

## 6. 열거형 모음

| 열거형 | 값 | 스키마 |
|---|---|---|
| N2SF 등급 | `C`(기밀), `S`(민감), `O`(공개) | `n2sf_grade.v1` |
| 인증 강도(LoA) | `loa1`, `loa2`, `loa3` (NIST AAL과 같지 않음) | `loa.v1` |
| 결정 결과 | `permit`, `permit_conditional`, `pending`, `deny`, `error` | `decision.v1` `DecisionResult` |
| 다건 판단 방식 | `execute_all`, `deny_on_first_deny`, `permit_on_first_permit` | `access_evaluations_request.v1` |
| 수명 단계 | `Draft`, `InReview`, `Approved`, `Rejected`, `Published`, `Retired` | `resource_phase.v1` |
| 정책 엔진 | `opa`, `cedar`, `xacml`, `external` | `policy.v1` `PolicyEngine` |
| 결합 규칙 | `deny-overrides`, `permit-overrides`, `first-applicable`, `all-must-permit` | `policy_set.v1`, `policy_model.v1` |
| 모델 계열 | `n2sf`, `nist`, `kzta`, `custom` | `policy_model.v1` `ModelFramework` |
| 기기 신뢰 | `none`, `registered`, `managed`, `compliant` | `policy_model.v1` `DeviceTrust` |
| failsafe | `deny`, `allow`, `cache` | `policy_model.v1` |
| 판 이력 작업 | `apply`, `delete` | `resource_version_list.v1` |
| 검증 심각도 | `error`, `warning` | `validate_response.v1` |
