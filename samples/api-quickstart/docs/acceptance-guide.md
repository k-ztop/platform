# K-ZTOP 공개 데모 검수 가이드

K-ZTOP public demo acceptance guide - scenarios, expected results, scripts, checklist and report format

기관이 **자기 연동이 K-ZTOP 표준 API와 맞게 동작하는지** 스스로 확인하고, 같은 형식으로 결과를 보고하는 방법입니다.

- 검수는 두 부분입니다. ① **공통 시나리오**: 검수 스크립트가 기관 테넌트에서 표준 API의 동작을 자동으로 확인합니다(38개). ② **기관 연동 확인**: 기관이 만든 PEP·앱·정책이 정책대로 결과를 받는지 기관이 확인해 적습니다.
- 공통 시나리오는 시험 서버에서 bash판·Python판 모두 38개 통과를 확인했습니다.
- API 필드는 [API 레퍼런스](api-reference.md), 정책은 [정책 작성 가이드](policy-guide.md)를 보세요.

## 목차

1. [준비](#1-준비)
2. [검수 스크립트 실행](#2-검수-스크립트-실행)
3. [공통 시나리오와 기대 결과](#3-공통-시나리오와-기대-결과)
4. [기관 연동 확인](#4-기관-연동-확인)
5. [testkit으로 판단 API 적합성 시험 (자체 설치본)](#5-testkit으로-판단-api-적합성-시험-자체-설치본)
6. [체크리스트](#6-체크리스트)
7. [결과 보고](#7-결과-보고)
8. [실패했을 때](#8-실패했을-때)

---

## 1. 준비

| 항목 | 내용 |
|---|---|
| 접속 정보 | [이용 가이드 1절](usage-guide.md#1-접속-정보-받기)의 묶음. 환경 변수로 둡니다(`env.example`) |
| bash판 | bash, `curl`, `jq` (Linux, macOS, WSL) |
| Python판 | Python 3.9 이상 (표준 라이브러리만, Windows 그대로 가능) |
| 시간 | 약 1~2분 (게시 반영 대기 포함) |
| 테넌트 상태 | 정책 세트 `ztop-base`가 게시된 상태여야 롤백 시나리오(P-02)가 돕니다. 빠른 시작 샘플을 돌렸다면 `--cleanup`으로 정리한 뒤 돌리는 것을 권장합니다 |

```bash
cd samples/api-quickstart
cp env.example .env       # 값 채우기 (저장소에 올리지 말 것)
set -a; . ./.env; set +a
```

검수 스크립트가 하는 일:

1. 검수 정책 `acceptance-rules`(`acceptance/acceptance-rules.rego`)를 `ztop-base`에 더해 적용·게시합니다.
2. 3장의 시나리오를 차례로 돌립니다.
3. 이전 판으로 롤백(P-02)한 뒤, 검수 정책을 정책 세트에서 빼고 게시하고 지웁니다(`--keep`이면 남김).
4. 요청 한도(L-01)를 확인합니다. 기관 주소에 순간적으로 40건을 보냅니다.
5. 보고서 `acceptance-report-<기관>-<시각>.md`를 씁니다.

기관이 `ztop-base`에 넣어 둔 정책은 그대로 둡니다. 다만 검수 도중에는 검수 정책이 함께 판단에 쓰이므로, 기관 서비스가 공개 데모에 붙어 있다면 그 시간을 피하세요.

검수 정책 내용:

| 규칙 | 내용 | 시나리오 |
|---|---|---|
| A1 | `approvers` 그룹은 `/acceptance/docs/` 자원 결재(`approve`) 허용 + 의무 `watermark`, ttl 60 | E-02 |
| A2 | `interns` 그룹은 `/acceptance/private/` 자원 거부 `DENY_ACCEPTANCE_PRIVATE` (기본 읽기 허용보다 우선) | E-04 |
| A3 | `/acceptance/docs/` 삭제는 `loa2` 이상만. 모자라면 추가 인증(`step_up loa2`) | E-06, E-07 |

## 2. 검수 스크립트 실행

```bash
./acceptance/acceptance.sh                 # bash판
python3 acceptance/acceptance.py           # Python판 (Windows: py acceptance\acceptance.py)
```

| 옵션 | 뜻 |
|---|---|
| `--out 파일` | 보고서 파일 이름 |
| `--skip-rate-limit` | 요청 한도 시나리오(L-01)를 뺌 (보고서에 SKIP) |
| `--keep` | 끝나고 검수 정책을 빼지 않음 (정책을 살펴볼 때) |

| 환경 변수 (선택) | 기본값 | 뜻 |
|---|---|---|
| `ZTOP_WAIT_SECONDS` | 60 | 게시 반영을 기다리는 최대 초 |
| `ZTOP_OTHER_TENANT` | 목록에서 자기 기관이 아닌 첫 기관 | 격리 시나리오(X-01~03)에 쓸 다른 기관 코드 |
| `ZTOP_POLICY_SET` | `ztop-base` | 정책 세트 이름 (자체 설치본용) |

실행 예 (줄임):

```text
K-ZTOP 검수 acceptance/1.0 - 테넌트 kisa, 2026-11-22 22:55:27 UTC

== 정책 관리 API
  M-01  PASS  토큰 발급  — HTTP 200 expires_in 300
  M-02  PASS  틀린 비밀 값으로 토큰 발급  — HTTP 401 unauthorized_client
  ...
== 게시 반영
  P-01  PASS  게시가 판단에 반영됨 (60초 안)  — 6초, kisa:tenant@9 → kisa:tenant@10
== 판단 API
  E-02  PASS  의무를 붙인 허용 (approvers 결재 + watermark)  — HTTP 200 true/permit_conditional/ALLOW_POLICY 의무 watermark
  ...
== 테넌트 격리
  X-03  PASS  내 인증서로 다른 기관(sandslab) 판단 API  — 연결 거절 (SSLError: TLSV1_ALERT_UNKNOWN_CA)
== 롤백
  P-02  PASS  롤백 (이전 판 11 게시)  — HTTP 200 10초
== 정리
  acceptance-rules를 정책 세트에서 빼고 게시: HTTP 200
  정책 acceptance-rules 삭제: HTTP 204
== 요청 한도
  L-01  PASS  동시 20개로 40건 판단  — 200 20건, 429 15건, Retry-After 1

결과: PASS 38 / FAIL 0 / SKIP 0 (테넌트 kisa)
보고서: acceptance-report-kisa-20261123-0755.md
```

종료 코드는 FAIL이 없으면 0, 있으면 1입니다(CI에 넣을 수 있음).

## 3. 공통 시나리오와 기대 결과

### 3.1 정책 관리 API

| ID | 시나리오 | 호출 | 기대 결과 |
|---|---|---|---|
| | 토큰 발급 | `POST` 토큰 주소, `grant_type=client_credentials` | `200`, `access_token`, `expires_in` |
| | 틀린 비밀 값 | 같은 호출, 틀린 비밀 값 | `401`, OAuth 오류(`error`) |
| | 정책 세트 조회 | `GET /mgmt/v1/policy-sets/ztop-base` | `200`, `metadata.version` |
| | 토큰 없음 | `GET /mgmt/v1/policies` (토큰 없이) | `401 unauthenticated` |
| | 권한 없는 종류 | `GET /mgmt/v1/peps` | `403 forbidden` (공개 데모는 게이트웨이가 먼저 막아 본문 없는 `403`도 통과) |
| | 목록·페이지 | `GET /mgmt/v1/policies?page_size=1` | `200`, `items` 1개 이하 |
| | 검증 통과 | `POST /mgmt/v1:validate` (검수 정책) | `200`, `valid: true` |
| | 검증 실패 | `POST /mgmt/v1:validate` (문법 오류 정책) | **`200`**, `valid: false`, `rego_parse` |
| | 초안 미리보기 (정책 모델 단계 포함) | `POST /mgmt/v1:simulate` (`draft`) | `200`, E-02·E-04·E-05와 같은 결정 (`acr` 없는 요청은 `pending`) |
| | 판 번호 빠짐 | `POST /mgmt/v1:apply` (기존 정책 세트, `metadata.version` 없이) | `409 version_conflict` |
| | 적용 | `POST /mgmt/v1:apply` (정책 + 정책 세트) | `200`, `results` 2개 |
| | 게시 | `POST /mgmt/v1:publish` | `200`, `phase: Published`, `bundle_revision` |
| | 없는 판 게시 | `POST /mgmt/v1:publish` (판 +100) | `404 not_found` |
| | 문법 오류 정책 적용 | `POST /mgmt/v1:apply` (문법 오류 정책) | `422 validation_failed`, `errors[].code` `rego_parse`, 저장되지 않음 |
| | 허용 밖 결합 규칙 | `POST /mgmt/v1:validate` (정책 세트 `combining: majority`) | `200`, `valid: false`, 문제 경로 `/resources/0/spec/combining` |
| | 쓰이는 정책 삭제 | `DELETE /mgmt/v1/policies/acceptance-rules` (정책 세트에 들어 있음) | `409 in_use`, `errors[].path` `/policy-sets/ztop-base` |

### 3.2 게시 반영·롤백

| ID | 시나리오 | 기대 결과 |
|---|---|---|
| P-01 | 게시가 판단에 반영됨 | 60초 안에 E-02가 허용으로 바뀌고 `context.policy_revision`이 올라감 (시험 서버 2~10초) |
| P-02 | 롤백 | 이전 판을 `:publish` → `200`, 60초 안에 E-02가 다시 거부 |

### 3.3 판단 API - 결정

모든 판단은 `200`이고 `decision_id`·`policy_revision`이 있어야 합니다.

| ID | 시나리오 | 요청 (주체 그룹 · 자원 · 작업 · acr) | `decision` | `result` | 사유 코드 | 의무 |
|---|---|---|---|---|---|---|
| E-01 | 읽기 허용 (기본 정책) | staff · `/acceptance/docs/notice` · read · loa1 | true | `permit` | `ALLOW_POLICY` | |
| E-02 | 의무를 붙인 허용 | staff, approvers · `/acceptance/docs/expense-001` · approve · loa1 | true | `permit_conditional` | `ALLOW_POLICY` | `watermark` |
| E-03 | 정책 없음 거부 | staff · `/acceptance/docs/expense-001` · approve · loa1 | false | `deny` | `DENY_NO_POLICY` | |
| E-04 | 거부 우선 | interns · `/acceptance/private/salary` · read · loa1 | false | `deny` | `DENY_ACCEPTANCE_PRIVATE` | |
| E-05 | 추가 인증 (정책 모델) | staff · `/acceptance/docs/notice` · read · **없음** | false | `pending` | `STEP_UP_REQUIRED` | `step_up` |
| E-06 | 추가 인증 (정책) | staff · `/acceptance/docs/old` · delete · loa1 | false | `pending` | `STEP_UP_REQUIRED` | `step_up` |
| E-07 | 추가 인증 뒤 허용 | staff · `/acceptance/docs/old` · delete · loa2 | true | `permit` | `ALLOW_POLICY` | |
| E-08 | 등급 조건 (S) | staff · `/acceptance/docs/s1` (`n2sf_grade: S`) · read · loa2 | false | `deny` | `DENY_DEVICE` | |
| E-09 | 다건 `execute_all` | kim: read · approve · read | `[true, false, true]` | | | |
| E-10 | 다건 `deny_on_first_deny` | E-09와 같음 | `[true, false]` (첫 거부에서 멈춤) | | | |
| E-11 | 메타데이터 | `GET /.well-known/authzen-configuration` | `200`, `access_evaluation_endpoint` | | | |
| E-12 | 결정 토큰 키 | `GET /.well-known/jwks.json` | `200`, `keys` 1개 이상 | | | |

E-08은 공개 데모에 기기 정보원이 없어서 나오는 결과입니다(정책 모델 n2sf의 S 등급은 관리 기기를 요구). 자체 설치본에서는 기기 정보에 따라 달라집니다.

### 3.4 오류 처리

| ID | 시나리오 | 기대 결과 |
|---|---|---|
| R-01 | JSON 형식 오류 | `400`, 문자열 본문 (`body is not a JSON object`) |
| R-02 | 필수 필드(`action`) 빠짐 | `400` (`action.name is required`) |
| R-03 | 클라이언트 인증서 없음 | `401` (`client certificate required`) |
| R-04 | `context.pep_id`가 인증서와 다름 | `403` |

(도 오류 시나리오입니다.)

### 3.5 테넌트 격리

| ID | 시나리오 | 기대 결과 |
|---|---|---|
| X-01 | 자기 관리 API에 다른 기관 `tenant_id`로 적용 | `403 tenant_mismatch` |
| X-02 | 자기 토큰으로 다른 기관 관리 API | `401` 또는 `403` |
| X-03 | 자기 PEP 인증서로 다른 기관 판단 API | TLS 단계 거절, 또는 `401`·`403` |

X-02·X-03은 다른 기관의 데이터를 읽거나 바꾸지 않습니다(조회 한 번, 판단 한 번이 거절되는 것을 확인).

### 3.6 요청 한도

| ID | 시나리오 | 기대 결과 |
|---|---|---|
| L-01 | 판단 API에 동시 20개로 40건 | 일부 `429`, `Retry-After` 헤더 (시험 서버: 200 20건 안팎, 429 15~19건, `Retry-After: 1`) |

## 4. 기관 연동 확인

공통 시나리오는 API 자체를 확인합니다. 기관이 만든 연동(PEP·앱·게이트웨이)과 정책은 기관이 아래 항목을 확인해 보고서 끝 표에 적습니다.

| # | 확인할 것 | 방법 | 통과 기준 |
|---|---|---|---|
| C-1 | 기관 정책 게시 | `:validate` → `:apply` → `:publish` | `valid: true`, `Published` |
| C-2 | 기관 정책의 허용 경우 | 기관 PEP에서 실제 요청 | `decision: true`, 기관이 정한 사유 코드 |
| C-3 | 기관 정책의 거부 경우 | 같은 PEP에서 거부돼야 할 요청 | `decision: false`, PEP가 막음 |
| C-4 | 추가 인증 처리 | `acr`을 낮춰 요청 → `pending` + `step_up` | PEP가 재인증으로 보내고, 높은 `acr`로 다시 물어 허용 |
| C-5 | 의무 처리 | 의무가 붙는 요청 | PEP가 의무를 수행, 수행 못 하는 의무면 거부 |
| C-6 | 오류 처리 | 판단 API가 `4xx`·`5xx`·시간 초과 | PEP가 닫힌 쪽(거부)으로 처리, 무한 재시도 없음 |
| C-7 | 캐시 | 허용 결정을 `ttl` 안에서 재사용, 거부·`ttl: 0`은 재사용 안 함 | 같은 요청 반복 시 PDP 호출 수 확인 |
| C-8 | 로그 | 판단마다 `decision_id`, 오류마다 `X-Request-ID`를 PEP 로그에 남김 | 로그 예시 첨부 |

기관 정책 시나리오는 `:simulate`(초안)로 미리 표를 만들어 두고, 게시 뒤 판단 API로 같은 표를 다시 돌리면 편합니다([정책 작성 가이드 9절](policy-guide.md#9-시험하는-법)).

## 5. testkit으로 판단 API 적합성 시험 (자체 설치본)

platform 저장소의 `testkit`은 K-ZTOP 구성요소를 공개 API로만 시험하는 적합성 시험 모음입니다(시험 목록 `testkit/CASES.md`). 판단 API 분류는 `T-AZN`(AuthZEN 1.0: 메타데이터·단건·다건·오류·`X-Request-ID`·판단 표·`step_up`)입니다.

testkit의 값 확인 시험은 대상 PDP가 **시험용 고정 정책**(`testkit/fixtures`)을 읽은 상태를 전제로 합니다. 공개 데모 테넌트에는 이 고정 정책이 없으므로, testkit은 **기관이 자체 설치한 K-ZTOP**이나 기관이 만든 판단 API 구현을 시험할 때 쓰고, 공개 데모 검수는 2장의 검수 스크립트로 합니다.

```bash
cd platform/testkit
go run ./cmd/ztop-testkit list -md | grep T-AZN           # 판단 API 시험 목록
go run ./cmd/ztop-testkit run -only T-AZN -fixture \
  -pdp https://<테넌트>.<자기 서버> -cert pep.pem -key pep.key -ca ca.pem \
  -format md -out testkit-report.md
```

- 결과는 `PASS`·`FAIL`·`NOTIMPL`(대상에 그 기능이 없음)·`SKIP`(이번 실행에 설정 안 됨)입니다.
- 대상 PDP는 `testkit fixture bundle`로 만든 고정 정책 번들을 읽고 있어야 합니다(`ztop-pdp -bundle-file`, 서명 없는 시험 번들이므로 `-bundle-allow-stub`). 자세한 것은 `testkit/README.md`.
- 기관이 판단 API를 직접 구현한 경우(예: 자체 PDP를 K-ZTOP 형식으로 노출) `T-AZN` 결과를 보고서에 함께 붙이면 상호운용 근거가 됩니다.

## 6. 체크리스트

연동을 마쳤다고 보고하기 전에 확인하세요.

**접속·인증**

- [ ] 토큰 발급에 설치 CA(`ZTOP_CA_FILE`)를 시스템 CA에 **더해** 씀 (기관 주소 호출이 깨지지 않음)
- [ ] 토큰 만료 전에 새로 받음 (`expires_in` 300초)
- [ ] 판단 API는 PEP 클라이언트 인증서로만 부름 (Bearer 토큰 안 씀)
- [ ] 비밀 값·개인 키가 코드·저장소·로그에 없음

**판단 요청**

- [ ] `subject.type`·`id`, `resource.type`·`id`, `action.name`을 언제나 보냄
- [ ] `subject.properties.acr`을 보냄 (없으면 `pending`)
- [ ] `context.pep_id`는 보내지 않거나 인증서와 같은 값
- [ ] 실제 개인정보를 넣지 않음 (시험 ID 사용)

**판단 결과 처리**

- [ ] 거부를 `200` + `decision: false`로 처리 (오류와 구분)
- [ ] `permit_conditional`이면 의무를 모두 수행, 못 하면 거부
- [ ] `pending` + `step_up`이면 `acr_values`·`max_age`로 재인증 뒤 다시 물음
- [ ] `error`·`4xx`·`5xx`·시간 초과는 거부로 처리 (failsafe deny)
- [ ] `ttl` 안에서만 캐시, `ttl: 0`은 캐시 안 함
- [ ] `429`면 `Retry-After`초 기다림, 동시 요청 수 제한

**정책**

- [ ] 정책을 `ztop-base`에 더함 (다른 정책 세트 아님), `ztop-base-actions` 유지
- [ ] `:validate`를 거쳐 적용, 게시 뒤 `policy_revision` 변화를 확인
- [ ] 허용·거부·값 없음 경우를 모두 시험 (`:simulate` 표)
- [ ] 정책 원문을 기관 저장소에 보관

**검수**

- [ ] 검수 스크립트 PASS (FAIL 0)
- [ ] 기관 연동 확인 C-1~C-8 기록
- [ ] 보고서 제출

## 7. 결과 보고

검수 스크립트가 만든 보고서(`acceptance-report-<기관>-<시각>.md`)의 끝 표 "기관 연동 확인"을 채워 보냅니다.

| 항목 | 내용 |
|---|---|
| 보낼 곳 | `sga-zt-platform@sgacorp.kr` (제목: `[K-ZTOP 검수] <기관 코드> <날짜>`) |
| 보낼 것 | ① 보고서 md 파일 ② 기관 정책 원문(또는 요약) ③ C-1~C-8 근거(로그 일부·화면) ④ (자체 구현이 있으면) testkit 보고서 |
| 보내지 말 것 | 클라이언트 비밀 값, 개인 키, 접근 토큰, 실제 개인정보 |

보고서 형식:

```markdown
# K-ZTOP 공개 데모 검수 결과 - kisa

| 항목 | 값 |
|---|---|
| 기관 (테넌트) | `kisa` |
| 시각 | 2026-11-23 07:58:51 ~ 07:59:07 (KST) |
| 정책 관리 API | `https://kisa-admin.kztop.kr` |
| 판단 API | `https://kisa.kztop.kr/access/v1/evaluation` |
| 서버 판 | `0.9.0-dev+...` |
| 검수 도구 | `acceptance/1.0` (`samples/api-quickstart/acceptance/acceptance.sh`) |
| 결과 | **PASS 38 / FAIL 0 / SKIP 0** (전체 38) |

## 시나리오별 결과

| ID | 분류 | 시나리오 | 기대 | 실제 | 결과 |
|---|---|---|---|---|---|
| M-01 | 정책 관리 | 토큰 발급 | 200, access_token | HTTP 200 expires_in 300 | PASS |
| ... | | | | | |

## 기관 연동 확인 (기관이 적음)

| 항목 | 내용 |
|---|---|
| 연동한 PEP·앱 | 예: 사내 결재 포털(Spring Boot) 게이트웨이 필터 |
| 쓴 언어·SDK | 예: Java 21, PEP SDK(Java) |
| 기관 정책 (이름·요약) | 예: kisa-approval — 결재는 approvers, 야간 ERP 거부 |
| 기관 시나리오 결과 (허용·거부·추가 인증 각 1건 이상) | 예: C-1~C-8 모두 확인, decision_id 첨부 |
| 발견한 문제·문의 (`X-Request-ID`·`decision_id`) | 없음 |
```

## 8. 실패했을 때

| 실패 | 흔한 원인 | 할 일 |
|---|---|---|
| | 비밀 값·ID 틀림, `ZTOP_CA_FILE` 없음 (`SSL certificate problem`) | 접속 정보 확인, CA 파일 지정 |
| | 관리 주소 틀림 | `ZTOP_ADMIN_URL` = `https://<기관>-admin.kztop.kr` |
| | 다른 사람이 같은 테넌트에서 정책 세트를 바꿈(`409`) | 잠시 뒤 다시 실행 |
| P-01 | 게시 반영이 늦음 | `ZTOP_WAIT_SECONDS=120`으로 다시. 계속 실패하면 문의 |
| E-01~E-07 | 기관 정책이 검수 정책과 겹침 (예: 기관 정책이 `/acceptance/` 자원을 거부) | 보고서의 실제 값을 보고 기관 정책 조건 확인 |
| R-03 | (Windows curl) 인증서를 읽지 못함 | Python판 사용 |
| X-03 | 인증서 설정 오류로 자기 기관 호출도 실패 | E-01이 PASS인지 먼저 확인 |
| L-01 | 동시 연결이 적어 한도에 닿지 않음 (프록시 등) | `--skip-rate-limit`로 다시, 보고서에 사유 기록 |
| 정리 실패 | 도중에 멈춤 | `GET /mgmt/v1/policy-sets/ztop-base`로 `acceptance-rules`가 남았는지 보고 빼서 게시, `DELETE /mgmt/v1/policies/acceptance-rules` |

문의할 때는 보고서 파일과 실패한 시나리오의 시각을 함께 보내 주세요.
