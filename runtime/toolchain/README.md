# ztop-toolchain

정책 검증·번들 도구 (M5 검증·M6 시뮬레이션 위임 대상, B2)  
Policy toolchain (validate, bundle)

- 성숙도: `development` (`metadata.yaml`)
- 실행 형태: 라이브러리 `policy` + CLI `ztop-policytool`.

## 동작 (2026-10-18)

- `policy/`: 판단 핵심 - PDP와 시뮬레이션이 같은 코드로 판단합니다. 번들 적재(OPA rego, 판단 계약), Trust Algorithm, 정규 JSON(관리 서버 `Canonical`과 바이트 단위로 같음), 번들 서명(ES256).
- `ztop-policytool`: 관리 서버가 프로세스로 실행 - `digest`·`validate`·`simulate`·`build`·`version`, stdin JSON → stdout JSON. 서명 키는 `ZTOP_BUNDLE_SIGNING_KEY`(PEM 파일)이며 ztop-crypto(B6)로 옮깁니다.
- 시험: `policytool/conformance_test.go`(testkit T-CON - 정규 JSON 벡터는 `testkit/fixtures/contract/canonical.json`).
