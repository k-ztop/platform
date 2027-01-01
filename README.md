# K-ZTOP platform (공개판)

K-ZTOP은 NIST SP 800-207을 따르는 한국형 제로트러스트 오픈 플랫폼입니다.
이 저장소는 1차년도(2026) 공개판으로, 정책 결정 지점(PDP)과 정책 도구, PEP가 판단을 묻는
SDK와 예제만 담은 **최소 참조 구현**입니다.

K-ZTOP is a zero trust open platform following NIST SP 800-207. This repository is the
first-year public edition: a minimal reference implementation of the policy decision point,
the policy toolchain, the PEP SDK and caller samples.

## 들어 있는 것

| 경로 | 내용 |
|---|---|
| `runtime/pdp` | 정책 결정 지점. OPA 내장, 판단 API는 AuthZEN 1.0(F1) |
| `runtime/toolchain` | 정책 검증·시뮬레이션·번들 도구 (`ztop-policytool`) |
| `runtime/pepsdk` | PEP가 판단을 묻는 SDK (Go·Java·TypeScript) |
| `samples/pep-callers` | REST·gRPC·NGINX·OPA 호환 방식으로 판단을 묻는 예제 |
| `policies` | 기본 정책 모델과 기본 허용 정책 |
| `testkit` | 표준 API 시험 도구와 시험용 정책 |
| `runtime/internal`, `runtime/providerkit`, `specgen` | 위 구성요소의 빌드에 필요한 공통 코드와 명세 생성 코드 |

표준 명세(판단 API, 정책 관리 API, 이벤트 스키마)는 [k-ztop/spec](https://github.com/k-ztop/spec)에 있습니다.

## 빌드와 실행

Go 1.27 이상이 필요합니다.

```bash
make build      # .build/bin/ztop-pdp, ztop-policytool, ztop-testkit
make test       # 모든 모듈 go vet + go test
make run-pdp    # 시험용 정책으로 PDP를 127.0.0.1:8181 에 띄움 (개발용, 인증서 없이)
```

PDP가 떠 있는 상태에서 판단을 물어봅니다.

```bash
curl -s http://127.0.0.1:8181/access/v1/evaluation \
  -H 'Content-Type: application/json' \
  -d @samples/quickstart/evaluation.request.json
```

정책에 따라 `{"decision": true, ...}` 또는 `{"decision": false, "context": {"reason_codes": [...]}}`가 돌아옵니다.
거부도 HTTP 200입니다(AuthZEN 규칙).

## 데모 사이트로 시험하기

정책 등록부터 판단까지 전체 흐름은 K-ZTOP 데모 사이트에서 API로 시험할 수 있습니다.
참여기관에는 기관별 테넌트와 API 클라이언트를 발급합니다.

1. 토큰 발급 (OAuth 2.0 client credentials)
2. 정책 등록 (`POST /mgmt/v1:apply`, 정책 관리 API)
3. 검증·게시 (`/mgmt/v1:validate`, `/mgmt/v1:publish`)
4. 판단 호출 (`POST /access/v1/evaluation`)

자세한 절차와 주소는 데모 사이트 안내를 따릅니다.

## 참여하기

- 오류·제안: [Issues](https://github.com/k-ztop/platform/issues)
- 코드·문서 수정: [CONTRIBUTING.md](CONTRIBUTING.md)
- 변경 내용과 호환 영향: [CHANGELOG.md](CHANGELOG.md)

## 라이선스

Apache License 2.0. [LICENSE](LICENSE)와 [NOTICE](NOTICE)를 보세요.
보안 취약점은 [SECURITY.md](SECURITY.md)의 절차로 알려 주세요.
