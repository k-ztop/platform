# ztop-toolchain

정책 검증·번들 도구 (M5 검증·M6 시뮬레이션 위임 대상, B2)  
Policy toolchain (validate, bundle)

- 성숙도: `development` (`metadata.yaml`)
- 실행 형태: 라이브러리 `policy` + CLI `ztop-policytool` (KR-7, 안).

## 동작 (2026-10-18)

- `policy/`: 판단 핵심 - PDP와 시뮬레이션이 같은 코드로 판단합니다. 번들 적재(OPA rego, 판단 계약 KR-1), Trust Algorithm, 정규 JSON(관리 서버 `Canonical`과 바이트 단위로 같음), 번들 서명(ES256).
  - 정책 모델(RT-05·06): 번들에 `models`가 있으면(테넌트 번들, spec `bundle_content.v1`) 자원 → 사이트 → 모델 → 칸(주체 유형별 칸을 가장 엄격하게 합침, 사이트 덮어쓰기는 더 엄격하게만)을 고른 뒤 판정 공식 ⓪속성 ①강제 조건(칸 거부·인가 등급·기기·네트워크·동시 세션·워크로드) ②위험 ③작업 권한(정책 세트 결합: deny-overrides·first-applicable·all-must-permit) ④추가 인증(LoA·피싱 저항·재인증·민감 작업·위험 구간) ⑤결과(의무 + PEP 능력 확인, TTL = 남은 시간 최솟값)를 따릅니다. 결과는 4상태(`Result.Outcome`). 칸에 `restricted`(제한 접근, KR-35 안)가 있으면 기기·네트워크 조건을 못 맞춘 요청 중 그 작업(기본 read)은 거부 대신 의무(내려받기 차단 등)를 붙인 조건부 허용(`ALLOW_RESTRICTED`)으로 나머지 공식을 계속 따르며, PEP가 그 의무를 수행할 수 있다고 보고하지 않았으면 원래 거부(DENY_DEVICE·DENY_NETWORK)입니다(NIST SP 1800-35 C-6·H-6). N2SF C 등급 칸의 기기에는 쓸 수 없고, 칸에 더하면 완화로 봅니다. 모델이 없는 번들은 예전 단계(Profile 등급 규칙)로 판단하되 등급 자원은 닫힌 쪽으로 둡니다(KR-38 안, fail-closed): C·S 자원은 그 등급의 등급 규칙이 없으면 `DENY_NO_MODEL`, 있으면 메타정책 바닥값(C: 인가 등급 C·loa3·준수 기기, S: 인가 등급 S·loa2)이 Profile 값보다 우선합니다. 공개·등급 없는 자원만 정책대로. `Model.Check`(축·칸·계층), `Relaxed`·`RelaxedModel`(메타정책 "더 엄격하게만")은 관리 서버 M5 검증에도 씁니다.
- 프로파일(RT-07, KR-2): 번들 `profiles`의 `thresholds`(risk_deny·risk_step_up·risk_unavailable·decision_ttl_max)·`grade_rules`(O·S·C별 min_clearance·min_acr)는 spec에 정의한 키만 받고 값 범위를 확인(아니면 번들 적재 실패). `parent`는 조상부터 적용하고 자기 키가 마지막, 등급 규칙은 칸별로 합침, 순환이면 적재 실패.
- `ztop-policytool`(MS-6, KR-7): 관리 서버가 프로세스로 실행 - `digest`·`validate`·`simulate`·`build`·`version`, stdin JSON → stdout JSON. 서명 키는 `ZTOP_BUNDLE_SIGNING_KEY`(PEM 파일)이며 ztop-crypto(B6)로 옮깁니다.
- 시험: `policytool/conformance_test.go`(testkit T-CON - 정규 JSON 벡터는 `testkit/fixtures/contract/canonical.json`).

## required_context (2026-10-21, 설계 pch/01 7절, RFC 0001 3.14)

정책이 읽는 속성 목록입니다. PDP는 이 목록대로 PCH에 대상마다 필요한 이름만 묻습니다(`/context/v1/query`의 `entity_types`).

- 모으기(`policy/reqctx.go`): 정규식이 아니라 Rego AST에서 읽습니다.
  - `input.attributes["이름"]`: 주체 값(기기 자세·위험·대응 상태는 기기 값과 합친 값). 주체에게 묻고, `device.posture`·`risk.score`·`response.*`는 기기에도 묻습니다.
  - `input.entity_attributes.subject["이름"]`, `input.entity_attributes.device["이름"]`: 그 대상의 값만(PCH-T21). 기기 쪽 이름은 기기에게만 묻습니다.
  - `object.get(input.attributes, "이름", 기본값)`, `object.get(input.attributes, ["이름", "필드"], 기본값)`도 셉니다. 주석·문자열 안의 글자는 세지 않습니다.
- 계산된 키: `input.attributes[x]`, 맵을 통째로 넘기기(`a := input.attributes`, `some v in input.entity_attributes.device`), `input` 통째·가져오기(import)는 PDP가 무엇을 물어야 할지 모릅니다. 정책 메타데이터로 이름을 밝혀야 합니다. 밝히지 않으면 `validate`는 `required_context_dynamic` 오류, `build`는 거부, PDP 적재는 경고만 남깁니다(이미 게시된 번들 보호).

  ```rego
  # METADATA
  # custom:
  #   required_context:
  #     - {name: hr.zone, required: true}                      # entity 기본값 attributes
  #     - {name: net.zone, entity: device, max_age_seconds: 60}
  ```

  `entity`: `attributes`·`subject`·`device`. `required: true`이면 값이 없을 때(없음·만료·STALE·품질 모자람·충돌) 정책을 돌리기 전에 평가 오류로 거부합니다: `EVAL_ATTRIBUTE_MISSING`(만료면 `EVAL_ATTRIBUTE_EXPIRED`) 다음에 PCH 이유 코드. 밝히지 않은 속성은 지금처럼 Rego에서 정의되지 않음입니다(`not` 같은 쓰임 유지). `max_age_seconds`는 조회의 `max_age_seconds`(PDP 설정과 짧은 쪽).
- 카탈로그 검사(`build`의 `catalog`, 관리 서버가 테넌트 CatalogEntry spec 목록을 넘김): 이름이 카탈로그에 있어야 하고(spec 표준 이름·PDP 상태 이름은 카탈로그에 없어도 기본 항목으로 봄), 읽는 대상이 `entity_type`·`allowed_entity_types` 안이어야 하며(기기 전용 속성을 `input.attributes`로 읽으면 오류), 쓰임이 `value_type`과 같아야 합니다. 쓰임: 비교 상대 상수(문자열·숫자·참거짓), `in` 집합의 원소 형, 뒤의 필드(object)·첨자(list), 문자열 함수(string)·산술(number). 다르면 게시 전 `build` 오류(exit 2, 관리 서버 422).
