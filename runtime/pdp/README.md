# ztop-pdp

정책 결정 지점 (OPA 내장, F1 AuthZEN)  
Policy Decision Point

- 성숙도: `development` (`metadata.yaml`)
- 이미지: `ztop-pdp` - 보류(최종 연차)

## 빌드 / Build

```bash
make go-test C=runtime/pdp     # 시험
make go-build C=runtime/pdp    # bin/ztop-pdp
make image C=runtime/pdp       # (보류) 컨테이너 이미지
```

## 동작 (2026-10-18)

| 경로 | 내용 |
|---|---|
| `POST /access/v1/evaluation` · `/access/v1/evaluations` | F1 AuthZEN 1.0 (거부 = 200 + `decision:false`, 오류는 문자열 400·401·403·500). 다건 `execute_all`·`deny_on_first_deny`·`permit_on_first_permit` |
| `GET /.well-known/authzen-configuration` | 메타데이터 (`policy_decision_point` = `<public-base>/pdp`) |
| `GET /.well-known/jwks.json` | 결정 토큰 공개키 |

- 판단: `runtime/toolchain/policy` - 번들(관리 서버 정책 세트 내용 + `profiles`) → Trust Algorithm ①정책 규칙(OPA, 판단 계약) ②N2SF 등급 ③위험 임계치 ④의무. C·S 자원은 **PEP 속성 계약 밖 속성을 지우고** 판단.
- PEP 신원 = mTLS 클라이언트 인증서(URI SAN `urn:ztop:pep:<id>` 또는 CN). `context.pep_id`가 다르면 403. `-insecure`(개발용)만 인증서 없이 받습니다.
- 결정 토큰: 허용 + 클라이언트 인증서가 있을 때만, ES256 인스턴스 키(결정 전 임시), `cnf.x5t#S256` = PEP 인증서.
- F2: `-pip-url`(위험점수 `risk.score`, 인가 등급 `n2sf.clearance`), F3: `-events-url`로 `kr.ztop.decision.v1`(상관키 requestid·decisionid·policyrev·pepid).
- 설정: 플래그 또는 `ZTOP_PDP_<이름>` 환경 변수. `-listen`이 없으면 예전 껍데기처럼 포트 없이 대기(설치기 호환).
- 시험: `server/conformance_test.go`가 testkit T-AZN·T-TOK·T-PERF를 mTLS로 돌림.
- 번들 받기: `-bundle-url`·`-policy-set`이면 관리 서버 `GET /bundles/v1/{set}/latest`를 `If-None-Match`로 주기 조회(10초)하고, `X-Ztop-Bundle-Signatures`를 `-bundle-keys`(PEM 공개키) 키로 검증·본문 digest = ETag 확인 뒤 바꿔 끼움. 실패하면 이전 번들 유지. `stub-hs256`은 `-bundle-allow-stub`(개발용)에서만. 토큰은 `-bundle-token-file`(runtime 역할).
- 남은 것: 결정 캐시·F4 무효화, PEP 계약을 관리 API에서 읽기, 마스킹.
