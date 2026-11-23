# K-ZTOP 정책 작성 가이드

K-ZTOP policy authoring guide - Rego decision contract, combining, obligations, testing and examples

기관이 자기 업무 규칙을 K-ZTOP 정책(Rego)으로 쓰고, 시험하고, 게시하는 방법입니다. 리소스 필드는 [데이터 모델 2장](data-model.md#2-정책-리소스), API 호출법은 [API 레퍼런스 4장](api-reference.md#4-정책-관리-api)을 보세요.

- 이 문서의 예제 정책은 모두 공개 데모와 같은 판의 시험 서버에서 `:simulate`로 돌려 결과를 확인했습니다(각 예제의 "결과" 표).
- 정책 언어는 OPA Rego v1 문법(`import rego.v1`)입니다. Rego 자체는 [OPA 문서](https://www.openpolicyagent.org/docs/latest/policy-language/)를 보세요.

## 목차

1. [한눈에 보기](#1-한눈에-보기)
2. [판단이 내려지는 순서](#2-판단이-내려지는-순서)
3. [판단 계약: decision 규칙](#3-판단-계약-decision-규칙)
4. [input 구조](#4-input-구조)
5. [결합 규칙](#5-결합-규칙)
6. [의무와 ttl](#6-의무와-ttl)
7. [예제](#7-예제)
8. [흔한 오류](#8-흔한-오류)
9. [시험하는 법](#9-시험하는-법)
10. [게시와 롤백](#10-게시와-롤백)

---

## 1. 한눈에 보기

```rego
package kisa.hr.approval          # 패키지 이름은 자유. 정책마다 다르게

import rego.v1

roles := object.get(input.subject, ["properties", "roles"], [])

# 해당하면 decision을 정의한다. 해당하지 않으면 정의하지 않는다.
decision := {"allow": true, "reason_codes": ["ALLOW_POLICY"], "obligations": [], "ttl": 300} if {
	startswith(input.resource.id, "/hr/")
	input.action.name == "approve"
	"hr-manager" in roles
}
```

1. 정책 하나 = Rego 모듈 하나 = `Policy` 리소스 하나.
2. 판단에 쓰이려면 정책 이름을 정책 세트 **`ztop-base`의 `policies`에 더하고** 정책 세트를 게시합니다.
3. 순서: `:simulate`(초안 미리보기) → `:validate` → `:apply` → `:publish` → 판단 API로 확인.

---

## 2. 판단이 내려지는 순서

```
판단 요청 ─▶ ① 정책 모델(n2sf)의 최소 접근 조건 ─▶ ② 정책 세트 ztop-base의 정책들(결합 규칙) ─▶ ③ 추가 인증 ─▶ ④ 결과(의무·ttl)
              자원 등급·주체 유형별 칸                기관이 쓰는 곳                              인증 강도 부족 등
```

| 단계 | 하는 일 | 못 맞추면 |
|---|---|---|
| ① 강제 조건 | 자원 등급(`resource.properties.n2sf_grade`, 없으면 `O`)과 주체 유형(일반·관리자·외부·워크로드)으로 매트릭스 칸을 고르고 기기·네트워크·인가 등급·위험 조건을 봄 | `DENY_DEVICE`·`DENY_NETWORK`·`DENY_GRADE`·`DENY_CELL`·`DENY_RISK`, 정보가 없으면 `EVAL_ATTRIBUTE_MISSING` |
| ② 작업 권한 | 정책 세트 `ztop-base`의 정책을 결합 규칙(기본 `deny-overrides`)으로 평가 | 정책이 거부하면 그 사유, 허용하는 정책이 없으면 `DENY_NO_POLICY` |
| ③ 추가 인증 | 칸의 최소 인증 강도(`min_loa`, O 등급은 `loa1`)·피싱 저항·재인증 | `pending` + `STEP_UP_REQUIRED` + 의무 `step_up` |
| ④ 결과 | 칸의 의무 + 정책의 의무를 합치고, PEP가 수행할 수 있는지 확인, `ttl` 상한 적용 | `DENY_OBLIGATION_UNSUPPORTED` |

정리:

- **기관 정책이 정하는 것은 ②(작업 권한)입니다.** 정책으로 ①의 강제 조건을 풀 수는 없습니다(정책이 허용해도 S 등급 기기 조건을 못 맞추면 거부).
- 정책 모델이 가리키는 정책 세트는 `ztop-base` 하나입니다. **다른 이름의 정책 세트를 만들어 게시해도 판단에 쓰이지 않습니다.**
- `ztop-base`에는 처음부터 플랫폼 기본 정책 `ztop-base-actions`가 들어 있습니다: 읽기(`read`)·접속(`connect`)은 누구나 허용, 그 밖의 작업은 `resource.properties.allowed_actions`에 있을 때만 허용. 이 정책을 빼면 읽기 허용도 사라집니다.
- 기본 결합이 `deny-overrides`라서, 기관 정책은 보통 **"이 경우 허용"을 더하거나 "이 경우 거부"를 더하는** 두 가지로 씁니다.

---

## 3. 판단 계약: `decision` 규칙

모든 정책 모듈은 `decision`이라는 규칙 하나로 결과를 냅니다.

```rego
decision := {"allow": <bool>, "reason_codes": [<문자열>...], "obligations": [<의무>...], "ttl": <초>}
```

| 키 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `allow` | boolean | **예** | `true` 허용, `false` 거부. 빠지거나 불이 아니면 `EVAL_POLICY_ERROR` |
| `reason_codes` | array<string> | 아니오 | 사유 코드. 비우면 허용은 `ALLOW_POLICY`, 거부는 `DENY_NO_POLICY`가 붙음 |
| `obligations` | array<object> | 아니오 | 의무 `{"type": ..., "params": {...}}` (6장) |
| `ttl` | integer | 아니오 | 허용 결정을 캐시해도 되는 초. 0 이하나 빠지면 **300**. 거부는 언제나 0으로 바뀜 |

규칙:

1. **해당하지 않으면 `decision`을 정의하지 않습니다.** 정의되지 않은 정책은 그 요청에 관여하지 않습니다(결합에서 빠짐).
2. 한 모듈에 `decision` 규칙을 여러 개 써도 됩니다. 단 **같은 요청에서 두 규칙이 서로 다른 값을 내면 실행 오류**(`EVAL_POLICY_ERROR`, `result: error`)입니다. 조건이 겹치지 않게 쓰거나 `else`로 우선순위를 줍니다(7.7).
3. `decision`이 없는 모듈은 검증에서 `no_decision_rule` 오류입니다.
4. 사유 코드는 [카탈로그](data-model.md#51-사유-코드-reason_codes)에서 고르세요. 맞는 코드가 없으면 대문자·숫자·`_`로 된 기관 코드도 됩니다(예 `DENY_BLOCKLIST`).
5. 패키지 이름은 정책마다 다르게 하세요. `ztop.`으로 시작하는 이름은 플랫폼 기본 정책이 씁니다.

---

## 4. input 구조

`input`은 판단 요청 본문에 PDP가 몇 가지를 더한 것입니다.

| 경로 | 내용 | 언제 |
|---|---|---|
| `input.subject` | 요청의 `subject` 그대로 (`type`, `id`, `properties`) | 언제나 |
| `input.resource` | 요청의 `resource` 그대로 | 언제나 |
| `input.action` | 요청의 `action` 그대로 (`name`, `properties`) | 언제나 |
| `input.context` | 요청의 `context` 그대로 (보낸 경우만) | 보냈을 때 |
| `input.attributes["이름"]` | 상황 정보 허브가 준 속성 값 (예 `risk.score`) | 정보원이 있을 때. 공개 데모에는 없음 |
| `input.entity_attributes.subject["이름"]`, `.device["이름"]` | 대상별 속성 값 | 위와 같음 |
| `input.ztop` | `{model, site, level, subject_classes}` - 판단한 정책 모델·사이트·등급·주체 유형 | 정책 모델로 판단할 때 (판단 API, `:simulate`) |
| `input.trust_exception.skip_steps` | 적용된 신뢰도 예외가 건너뛴 단계 | 예외가 있을 때 |

예 - 아래 요청이 오면

```json
{"subject": {"type": "user", "id": "kim", "properties": {"acr": "loa1", "groups": ["staff"]}},
 "resource": {"type": "document", "id": "/doc/a"}, "action": {"name": "write"}, "context": {"network_zone": "internal"}}
```

정책 안에서 `input.subject` = `{"id": "kim", "properties": {"acr": "loa1", "groups": ["staff"]}, "type": "user"}`, `input.context` = `{"network_zone": "internal"}`입니다(시험 서버에서 의무 `params`로 꺼내 확인).

### 4.1 없는 값 다루기

PEP마다 보내는 속성이 다릅니다. 없는 경로를 읽으면 Rego에서 **정의되지 않음**이 되고, 그 규칙 본문은 거짓이 됩니다(오류가 아님).

| 쓰는 법 | 예 | 비고 |
|---|---|---|
| `object.get(객체, 경로, 기본값)` | `object.get(input.subject, ["properties", "groups"], [])` | 권장. **첫 인자는 `input.subject`·`input.resource`·`input.context`처럼 하위 객체** |
| `default` 규칙 | `default zone := "unknown"` 다음 `zone := input.context.network_zone` | `context`가 통째로 없을 때도 안전 |
| `not` | `not "interns" in groups` | 없으면 참이 되므로 거부 규칙에 쓸 때 주의 |

**주의**: `object.get(input, ...)`처럼 `input` 전체를 넘기면 검증에서 `required_context_dynamic` 오류가 납니다(PDP가 어떤 속성을 가져와야 할지 알 수 없기 때문). `input.attributes`도 `input.attributes["risk.score"]`처럼 **이름을 글자 그대로** 써야 합니다. 이름을 계산해야 하면 정책 머리에 메타데이터로 밝힙니다.

```rego
# METADATA
# custom:
#   required_context:
#     - {name: hr.department, required: true}
#     - {name: device.posture, entity: device, max_age_seconds: 60}
package kisa.hr.dept
```

`required: true`인 속성이 없으면 정책을 돌리기 전에 `EVAL_ATTRIBUTE_MISSING`으로 거부됩니다.

---

## 5. 결합 규칙

정책 세트의 `spec.combining`이 여러 정책의 결과를 합칩니다. 공개 데모의 `ztop-base`는 `deny-overrides`입니다.

| 규칙 | 결과 |
|---|---|
| `deny-overrides` | 한 정책이라도 거부 → 그 거부(그 정책의 사유·의무). 거부가 없고 허용이 하나 이상 → 허용(사유 합집합, 의무 모두, `ttl`은 가장 짧은 값). 해당 정책 없음 → `DENY_NO_POLICY` |
| `permit-overrides` | 한 정책이라도 허용 → 그 허용. 허용이 없고 거부가 있음 → 처음 나온 거부 |
| `first-applicable` | `policies` 순서대로 보다가 처음으로 `decision`을 정의한 정책의 결과 |
| `all-must-permit` | 모든 정책이 해당하고 허용해야 허용. 하나라도 해당하지 않으면 `DENY_NO_POLICY`, 거부하면 그 거부 |

`deny-overrides`에서의 예:

| `ztop-base-actions` | 기관 정책 | 결과 |
|---|---|---|
| 허용 (read) | 정의 안 함 | 허용 |
| 허용 (read) | 거부 `DENY_BLOCKLIST` | 거부 `DENY_BLOCKLIST` |
| 정의 안 함 (approve) | 허용 | 허용 |
| 정의 안 함 (approve) | 정의 안 함 | 거부 `DENY_NO_POLICY` |
| 허용 (read, ttl 300) | 허용 + 의무 watermark (ttl 60) | 허용, 의무 watermark, ttl 60 |

---

## 6. 의무와 ttl

### 6.1 의무

의무(obligation)는 "허용하되 PEP가 이것을 해야 한다"는 조건입니다. 의무가 붙은 허용은 `result: permit_conditional`입니다.

```rego
"obligations": [
	{"type": "watermark", "params": {"text": sprintf("%s %s", [input.subject.id, input.resource.id])}},
	{"type": "record"},
]
```

- `type`은 [의무 카탈로그](data-model.md#52-의무-종류-obligation_types)에서 고릅니다: `step_up`, `session_ttl`, `mask`, `watermark`, `record`, `clipboard_block`, `download_block`, `upload_block`, `print_block`.
- `params`는 의무별로 기관과 PEP가 맞춥니다(`step_up`만 `acr_values`·`max_age`가 정해져 있음).
- **PEP는 받은 의무를 모두 수행할 수 있을 때만 허용을 씁니다.** 하나라도 못 하면 거부해야 하므로, 연동하는 PEP가 처리할 수 있는 의무만 넣으세요. PEP의 수행 능력이 등록된 설치본에서는 PDP가 미리 `DENY_OBLIGATION_UNSUPPORTED`로 거부합니다.
- 거부 결정에 넣은 의무도 응답에 실립니다. 단 `step_up` 의무와 함께 거부하면 결과가 `pending`(추가 인증)이 됩니다(7.6).

### 6.2 ttl

- 허용 `ttl`(초) 동안 PEP가 결정을 캐시합니다. 권한을 빨리 거둬야 하는 자원일수록 짧게 주세요(예 민감 작업 60).
- 최종 `ttl` = min(정책 `ttl`, 정책 모델 칸·모델 상한, 세션 남은 시간, 재인증까지, 속성 유효 기간). 여러 정책이 허용하면 가장 짧은 값.
- `ttl`을 빼거나 0을 주면 300초가 됩니다. "캐시하지 말라"는 뜻으로 0을 쓰지 마세요. 짧은 값(예 1)을 주세요.

---

## 7. 예제

모든 예제는 `ztop-base` = `[ztop-base-actions, <예제 정책>]`, `deny-overrides`로 시험 서버 `:simulate`에서 돌린 결과입니다. 요청의 주체에는 모두 `acr: loa1`이 있습니다.

### 7.1 역할 기반 허용

인사(`/hr/`) 자원의 쓰기·결재는 `hr-manager` 역할만.

```rego
package example.role

import rego.v1

roles := object.get(input.subject, ["properties", "roles"], [])

decision := {"allow": true, "reason_codes": ["ALLOW_POLICY"], "obligations": [], "ttl": 300} if {
	startswith(input.resource.id, "/hr/")
	input.action.name in {"write", "approve"}
	"hr-manager" in roles
}
```

| 주체 역할 | 자원 | 작업 | 결과 |
|---|---|---|---|
| `hr-manager` | `/hr/pay/2026-11` | approve | 허용 `ALLOW_POLICY`, ttl 300 |
| `staff` | `/hr/pay/2026-11` | approve | 거부 `DENY_NO_POLICY` |
| `hr-manager` | `/fin/x` | approve | 거부 `DENY_NO_POLICY` |

### 7.2 업무 시간 제한 (거부 추가)

ERP(`/erp/`)는 평일 09~18시(한국 시간)에만. 그 밖에는 읽기도 거부합니다.

```rego
package example.time

import rego.v1

# 요청 시각: context.time, 없으면 지금
now_ns := time.parse_rfc3339_ns(input.context.time) if input.context.time
else := time.now_ns()

clock := time.clock([now_ns, "Asia/Seoul"])
weekday := time.weekday([now_ns, "Asia/Seoul"])

business_hours if {
	clock[0] >= 9
	clock[0] < 18
	not weekday in {"Saturday", "Sunday"}
}

decision := {"allow": false, "reason_codes": ["DENY_TIME"], "obligations": [], "ttl": 0} if {
	startswith(input.resource.id, "/erp/")
	not business_hours
}
```

| `context.time` (UTC) | 한국 시간 | 작업 | 결과 |
|---|---|---|---|
| `2026-11-23T01:00:00Z` | 월 10:00 | read | 허용 `ALLOW_POLICY` (기본 정책) |
| `2026-11-23T12:00:00Z` | 월 21:00 | read | 거부 `DENY_TIME` |
| `2026-11-22T01:00:00Z` | 일 10:00 | read | 거부 `DENY_TIME` |

- 이 정책은 허용을 만들지 않고 거부만 더합니다. 업무 시간의 허용은 `ztop-base-actions`(읽기)나 다른 정책이 줍니다.
- 허용된 결정은 `ttl`(기본 300초) 동안 캐시되므로 18시 직전 허용이 18시 이후까지 쓰일 수 있습니다. 경계가 중요하면 업무 시간 자원의 허용 `ttl`을 짧게 하세요.

### 7.3 네트워크 구역 조건

내려받기·인쇄는 내부망(`context.network_zone = internal`)에서만.

```rego
package example.net

import rego.v1

default zone := "unknown"

zone := input.context.network_zone

decision := {"allow": false, "reason_codes": ["DENY_NETWORK"], "obligations": [], "ttl": 0} if {
	input.action.name in {"download", "print"}
	zone != "internal"
}

decision := {"allow": true, "reason_codes": ["ALLOW_POLICY"], "obligations": [], "ttl": 300} if {
	input.action.name in {"download", "print"}
	zone == "internal"
}
```

| `context.network_zone` | 작업 | 결과 |
|---|---|---|
| `internal` | download | 허용 `ALLOW_POLICY` |
| `external` | download | 거부 `DENY_NETWORK` |
| (보내지 않음) | download | 거부 `DENY_NETWORK` (`default`로 `unknown`) |

### 7.4 차단 목록 (거부 우선)

특정 사용자는 무엇이든 거부. `deny-overrides`라 기본 정책의 읽기 허용보다 우선합니다.

```rego
package example.block

import rego.v1

blocked_users := {"mallory", "trudy"}

decision := {"allow": false, "reason_codes": ["DENY_BLOCKLIST"], "obligations": [], "ttl": 0} if {
	input.subject.id in blocked_users
}
```

| 주체 | 작업 | 결과 |
|---|---|---|
| `mallory` | read | 거부 `DENY_BLOCKLIST` |
| `kim` | read | 허용 `ALLOW_POLICY` |

목록이 자주 바뀌면 정책을 고쳐 다시 게시합니다. 목록을 정책 밖 데이터로 두는 기능(번들 데이터)은 공개 데모에서 열지 않았습니다.

### 7.5 의무를 붙인 허용

보고서(`/reports/`) 내려받기는 허용하되 워터마크와 녹화를 요구하고 1분만 캐시.

```rego
package example.obl

import rego.v1

decision := {
	"allow": true,
	"reason_codes": ["ALLOW_POLICY"],
	"obligations": [
		{"type": "watermark", "params": {"text": sprintf("%s %s", [input.subject.id, input.resource.id])}},
		{"type": "record"},
	],
	"ttl": 60,
} if {
	input.action.name == "download"
	startswith(input.resource.id, "/reports/")
}
```

결과 (`kim`, `/reports/q3.pdf`, download):

```json
{"decision": true, "context": {"result": "permit_conditional", "reason_codes": ["ALLOW_POLICY"],
 "obligations": [{"type": "watermark", "params": {"text": "kim /reports/q3.pdf"}}, {"type": "record"}], "ttl": 60, ...}}
```

### 7.6 민감 작업에 추가 인증 요구

삭제는 인증 강도 `loa2` 이상일 때만. 모자라면 추가 인증을 요구합니다.

```rego
package example.stepup

import rego.v1

acr := object.get(input.subject, ["properties", "acr"], "")

decision := {"allow": false, "reason_codes": ["STEP_UP_REQUIRED"],
	"obligations": [{"type": "step_up", "params": {"acr_values": "loa2", "max_age": 300}}], "ttl": 0} if {
	input.action.name == "delete"
	not acr in {"loa2", "loa3"}
}

decision := {"allow": true, "reason_codes": ["ALLOW_POLICY"], "obligations": [], "ttl": 120} if {
	input.action.name == "delete"
	acr in {"loa2", "loa3"}
}
```

| `acr` | 작업 | 결과 |
|---|---|---|
| `loa1` | delete | `pending`, `STEP_UP_REQUIRED`, 의무 `step_up {acr_values: loa2, max_age: 300}` |
| `loa2` | delete | 허용 `ALLOW_POLICY`, ttl 120 |

PEP는 `step_up`을 받으면 IdP에 `acr_values=loa2`, `max_age=300`으로 다시 인증을 요청하고, 새 `acr`로 같은 판단을 다시 묻습니다.

### 7.7 규칙 충돌과 `else`

같은 요청에 두 `decision` 규칙이 다른 값을 내면 오류입니다.

```rego
# 잘못된 예: interns 그룹의 write 요청이면 두 규칙이 모두 참
decision := {"allow": true,  "reason_codes": ["ALLOW_POLICY"], "obligations": [], "ttl": 300} if input.action.name == "write"
decision := {"allow": false, "reason_codes": ["DENY_GROUP"],   "obligations": [], "ttl": 0}   if "interns" in input.subject.properties.groups
```

결과: `decision: false`, `result: error`, `EVAL_POLICY_ERROR`.

`else`로 우선순위를 주면 해결됩니다(위에서부터 처음 참인 것).

```rego
package example.priority

import rego.v1

decision := {"allow": false, "reason_codes": ["DENY_GROUP"], "obligations": [], "ttl": 0} if {
	"interns" in input.subject.properties.groups
} else := {"allow": true, "reason_codes": ["ALLOW_POLICY"], "obligations": [], "ttl": 300} if {
	input.action.name == "write"
}
```

| 주체 그룹 | 작업 | 결과 |
|---|---|---|
| `interns` | write | 거부 `DENY_GROUP` |
| `staff` | write | 허용 `ALLOW_POLICY` |

(빠른 시작 샘플 정책 `policy/quickstart-rules.rego`도 같은 방식의 예입니다.)

---

## 8. 흔한 오류

| 증상 | 원인 | 고치는 법 |
|---|---|---|
| 판단 `result: error`, `EVAL_POLICY_ERROR` | 한 모듈의 `decision` 규칙들이 다른 값을 냄 / `allow`가 없거나 불이 아님 / 실행 오류 | 조건을 겹치지 않게, `else` 사용(7.7), `allow` 키 확인 |
| `:validate` `no_decision_rule` | `decision` 규칙이 없음(`allow` 같은 다른 이름만 있음) | 규칙 이름을 `decision`으로 |
| `:validate` `rego_parse` | 문법 오류. `message`에 `line N:` | 그 줄 확인. `import rego.v1`이면 규칙 본문 앞에 `if` 필요 |
| `:validate` `required_context_dynamic` | `object.get(input, ...)`, `input.attributes[x]`(계산된 이름), `input` 통째 사용 | 하위 객체(`input.subject` 등)를 넘기고 속성 이름을 글자 그대로. 4.1 |
| 정책을 게시했는데 판단에 안 쓰임 | `ztop-base`가 아닌 정책 세트에 넣음 / 게시 안 함 / PDP 반영 전(~10초) | `ztop-base`의 `policies`에 더하고 게시. 판단 응답 `policy_revision` 확인 |
| 읽기까지 막힘 | `ztop-base`를 보낼 때 `ztop-base-actions`를 뺌 | 먼저 조회해 목록 유지 |
| 거부해야 할 요청이 허용 | 거부 규칙이 정의되지 않음(없는 경로 → 본문 거짓) | 없는 값의 기본값을 `object.get`·`default`로 주고 시험에 "값 없음" 경우를 넣음 |
| 모든 요청이 `pending` | 요청에 `subject.properties.acr` 없음 (정책 모델 단계) | PEP가 `acr`을 보내게 함 |
| S·C 등급 자원이 늘 거부 | 공개 데모에 기기·위험 정보원 없음 (정책 모델 단계) | 공개 데모 시험은 O 등급으로 |

---

## 9. 시험하는 법

### 9.1 서버에서: `:simulate` (권장)

저장하지 않은 초안을 시험 요청으로 돌려 봅니다. 테넌트 상태를 바꾸지 않으므로 몇 번이든 부를 수 있습니다.

```bash
jq -n --rawfile rego my-policy.rego '{
  policy_set: "ztop-base",
  draft: {
    policy_set: {policies: ["ztop-base-actions", "my-policy"], combining: "deny-overrides"},
    policies: [{name: "my-policy", spec: {engine: "opa", language: "rego", source: {inline: $rego}}}]
  },
  requests: [
    {subject: {type: "user", id: "park", properties: {acr: "loa1", roles: ["hr-manager"]}},
     resource: {type: "document", id: "/hr/pay/2026-11"}, action: {name: "approve"}}
  ]}' > sim.json
curl -sS -X POST "$ZTOP_ADMIN_URL/mgmt/v1:simulate" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' --data-binary @sim.json | jq '.results[] | {decision, r: .context.result, why: .context.reason_codes}'
```

- 초안에 문법 오류가 있으면 `422`와 `errors[]`(줄 번호)가 옵니다.
- `:simulate`는 판단 API와 같은 순서(① 정책 모델 → ② 정책 세트 → ③ 추가 인증)로 판단합니다. `acr`을 빼면 `pending`, 공개 데모의 S 등급은 `DENY_DEVICE`로 판단 API와 같게 나옵니다. 위험 점수·기기 상태 같은 상황 정보는 넣지 않고 판단합니다.
- 요청 목록을 파일로 두고(허용 기대·거부 기대를 모두), 정책을 고칠 때마다 다시 돌리면 회귀 시험이 됩니다. [검수 가이드](acceptance-guide.md)의 스크립트가 같은 방식입니다.

### 9.2 내 PC에서: `ztop-policytool`

platform 저장소의 정책 도구로 서버 없이 검사·판단할 수 있습니다. Go가 필요합니다.

```bash
cd platform/runtime/toolchain
go build -o ztop-policytool ./cmd/ztop-policytool
./ztop-policytool version      # {"engine":"opa","version":"ztop-policytool/0.9.0-dev opa-v1.21"}
```

검사 (`validate`) - 표준 입력에 정책 `spec`:

```bash
jq -n --rawfile rego my-policy.rego \
  '{resource: {kind: "Policy", spec: {engine: "opa", language: "rego", source: {inline: $rego}}}, base: "/resources/0"}' \
  | ./ztop-policytool validate
# {"issues":[]}   (문제가 있으면 issues에 path·code·message·severity)
```

판단 (`simulate`) - 표준 입력에 번들 내용과 요청:

```bash
jq -n --rawfile base ztop-base-actions.rego --rawfile mine my-policy.rego '{
  revision: "local:ztop-base@1",
  content: {
    policy_set: {policies: ["ztop-base-actions", "my-policy"], combining: "deny-overrides"},
    policies: {
      "ztop-base-actions": {version: 1, spec: {engine: "opa", language: "rego", source: {inline: $base}}},
      "my-policy":         {version: 1, spec: {engine: "opa", language: "rego", source: {inline: $mine}}}
    }
  },
  requests: [ {subject: {type: "user", id: "kim", properties: {acr: "loa1", groups: ["interns"]}},
               resource: {type: "document", id: "/quickstart/private/salary"}, action: {name: "read"}} ]
}' | ./ztop-policytool simulate
# {"decisions":[{"context":{..."reason_codes":["DENY_GROUP"],"result":"deny","ttl":0},"decision":false}]}
```

- `ztop-base-actions.rego`는 platform 저장소 `policies/allow/ztop-base.yaml`의 `source.inline` 내용입니다.
- 이 예처럼 `content`에 정책 세트만 넣으면 정책 세트(②)만 판단합니다. 정책 모델 단계까지 보려면 `content`를 테넌트 번들 형식(`policy_sets`·`policies`·`models`·`sites`, 명세 `data-model/bundle_content.v1.schema.json`)으로 줍니다. 정책 모델은 platform 저장소 `policies/models/n2sf.yaml`의 `spec`을 `models.n2sf`에, 사이트는 `sites: {"default": {"default": true, "model_ref": {"name": "n2sf"}}}`로 넣습니다(기본 사이트가 없으면 `bundle has models but no default site` 오류). 이렇게 하면 `acr` 없는 요청이 `pending`이 되는 것까지 확인할 수 있습니다. 서버 `:simulate`(9.1)는 이것을 자동으로 합니다.
- 종료 코드: 0 성공, 1 실행 오류, 2 입력·사용법 오류.
- 빠른 시작 샘플의 기대 결과는 `runtime/toolchain/policy`의 `TestAPIQuickstartSample`이 이 방식으로 확인합니다. 기관 정책도 같은 형태의 Go 시험이나 위 명령의 스크립트로 자동화할 수 있습니다.

### 9.3 Rego만 따로: `opa`

OPA CLI(`opa eval`, `opa test`)로 규칙 단위 시험도 됩니다. `input`을 4장 형태로 만들어 `data.<패키지>.decision`을 확인하세요. K-ZTOP의 결합·정책 모델 단계는 들어가지 않습니다.

```bash
opa eval -d my-policy.rego -i input.json 'data.example.role.decision'
```

---

## 10. 게시와 롤백

1. `GET /mgmt/v1/policy-sets/ztop-base`로 지금 `policies`와 `metadata.version`을 읽습니다.
2. `:validate`로 정책과 정책 세트(새 이름을 더한 목록)를 검사합니다.
3. `:apply`로 정책(앞)과 정책 세트(뒤, `metadata.version` 포함)를 함께 보냅니다. 응답의 정책 세트 `version`을 기억합니다.
4. `:publish {"policy_set": "ztop-base", "version": <3의 판>}`.
5. 판단 API를 1~2초 간격으로 불러 `context.policy_revision`이 바뀌고 기대 결과가 나오는지 봅니다(최대 60초).

되돌리기:

- 바로 이전 상태로: `ListVersions`(`GET /mgmt/v1/policy-sets/ztop-base/versions`)에서 이전에 게시한 판을 골라 `:publish`. 그 판을 게시했던 때의 내용 그대로 돌아갑니다.
- 정책 하나만 빼기: `policies`에서 이름을 빼서 적용·게시한 뒤, 필요하면 `DELETE /mgmt/v1/policies/<이름>`.
- 정책 원문은 기관 저장소(Git 등)에 두고 관리하세요. 공개 데모 데이터는 예고 뒤 초기화될 수 있습니다.
