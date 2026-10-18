# ztop-toolchain

정책 검증·번들 도구 (M5 검증·M6 시뮬레이션 위임 대상, B2)  
Policy toolchain (validate, bundle)

- 성숙도: `development` (`metadata.yaml`)
- 실행 형태: 라이브러리 `policy` + CLI `ztop-policytool`.

## 동작 (2026-10-18)

- `policy/`: 판단 핵심 - PDP와 시뮬레이션이 같은 코드로 판단합니다. 번들 적재(OPA rego, 판단 계약), Trust Algorithm, 정규 JSON(관리 서버 `Canonical`과 바이트 단위로 같음), 번들 서명(ES256).
- 프로파일: 번들 `profiles`의 `thresholds`(risk_deny·risk_step_up·risk_unavailable·decision_ttl_max)·`grade_rules`(O·S·C별 min_clearance·min_acr)는 spec에 정의한 키만 받고 값 범위를 확인(아니면 번들 적재 실패). `parent`는 조상부터 적용하고 자기 키가 마지막, 등급 규칙은 칸별로 합침, 순환이면 적재 실패.
- `ztop-policytool`: 관리 서버가 프로세스로 실행 - `digest`·`validate`·`simulate`·`build`·`version`, stdin JSON → stdout JSON. 서명 키는 `ZTOP_BUNDLE_SIGNING_KEY`(PEM 파일)이며 ztop-crypto(B6)로 옮깁니다.
- 시험: `policytool/conformance_test.go`(testkit T-CON - 정규 JSON 벡터는 `testkit/fixtures/contract/canonical.json`).
