# ztop-toolchain

정책 검증·번들 도구 (M5 검증·M6 시뮬레이션 위임 대상, B2)  
Policy toolchain (validate, bundle)

- 성숙도: `development` (`metadata.yaml`)
- 실행 형태: 라이브러리 `policy` + CLI `ztop-policytool`.

## 동작 (2026-10-18)

- `policy/`: 판단 핵심 - PDP와 시뮬레이션이 같은 코드로 판단합니다. 번들 적재(OPA rego, 판단 계약), Trust Algorithm, 정규 JSON(관리 서버 `Canonical`과 바이트 단위로 같음), 번들 서명(ES256).
  - 정책 모델(06): 번들에 `models`가 있으면(테넌트 번들, spec `bundle_content.v1`) 자원 → 사이트 → 모델 → 칸(주체 유형별 칸을 가장 엄격하게 합침, 사이트 덮어쓰기는 더 엄격하게만)을 고른 뒤 판정 공식 ⓪속성 ①강제 조건(칸 거부·인가 등급·기기·네트워크·동시 세션·워크로드) ②위험 ③작업 권한(정책 세트 결합: deny-overrides·first-applicable·all-must-permit) ④추가 인증(LoA·피싱 저항·재인증·민감 작업·위험 구간) ⑤결과(의무 + PEP 능력 확인, TTL = 남은 시간 최솟값)를 따릅니다. 결과는 4상태(`Result.Outcome`). 칸에 `restricted`(제한 접근)가 있으면 기기·네트워크 조건을 못 맞춘 요청 중 그 작업(기본 read)은 거부 대신 의무(내려받기 차단 등)를 붙인 조건부 허용(`ALLOW_RESTRICTED`)으로 나머지 공식을 계속 따르며, PEP가 그 의무를 수행할 수 있다고 보고하지 않았으면 원래 거부(DENY_DEVICE·DENY_NETWORK)입니다(NIST SP 1800-35 C-6·H-6). N2SF C 등급 칸의 기기에는 쓸 수 없고, 칸에 더하면 완화로 봅니다. 모델이 없는 번들은 예전 단계(Profile 등급 규칙)로 판단하되 등급 자원은 닫힌 쪽으로 둡니다( fail-closed): C·S 자원은 그 등급의 등급 규칙이 없으면 `DENY_NO_MODEL`, 있으면 메타정책 바닥값(C: 인가 등급 C·loa3·준수 기기, S: 인가 등급 S·loa2)이 Profile 값보다 우선합니다. 공개·등급 없는 자원만 정책대로. `Model.Check`(축·칸·계층), `Relaxed`·`RelaxedModel`(메타정책 "더 엄격하게만")은 관리 서버 M5 검증에도 씁니다.
- 프로파일: 번들 `profiles`의 `thresholds`(risk_deny·risk_step_up·risk_unavailable·decision_ttl_max)·`grade_rules`(O·S·C별 min_clearance·min_acr)는 spec에 정의한 키만 받고 값 범위를 확인(아니면 번들 적재 실패). `parent`는 조상부터 적용하고 자기 키가 마지막, 등급 규칙은 칸별로 합침, 순환이면 적재 실패.
- `ztop-policytool`: 관리 서버가 프로세스로 실행 - `digest`·`validate`·`simulate`·`build`·`version`, stdin JSON → stdout JSON. 서명 키는 `ZTOP_BUNDLE_SIGNING_KEY`(PEM 파일)이며 ztop-crypto(B6)로 옮깁니다.
- 시험: `policytool/conformance_test.go`(testkit T-CON - 정규 JSON 벡터는 `testkit/fixtures/contract/canonical.json`).
