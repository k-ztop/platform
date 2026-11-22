# 호출 샘플 - PEP가 K-ZTOP 판단을 묻는 방법

Caller samples - how a PEP asks K-ZTOP for decisions

> 샘플은 플랫폼 구성요소가 아닙니다. 기관 앱·게이트웨이가 K-ZTOP 판단 API(F1, AuthZEN 1.0)에 붙는 방법마다 실행할 수 있는 예를 둡니다.

## 세 단계를 한 흐름으로

모든 샘플은 같은 시나리오를 씁니다. 같은 사용자가 같은 자원(공개 O·민감 S·기밀 C)에 대해 판단을 요청합니다.

| 단계 | 하는 일 | 보이는 결과 (가짜 플랫폼) |
|---|---|---|
| ① 인증 | ID 토큰을 판단 요청에 넣는다(`subject.properties.id_token`, 게이트웨이는 `Authorization: Bearer`) | 토큰이 없으면 거부 |
| ② 권한 확인 | 공개·민감·기밀을 차례로 묻는다. 추가 인증(의무 `step_up`)이 오면 더 강한 인증의 토큰으로 한 번 더 묻는다 | 공개 허용 → 민감 허용(의무 `mask`) → 기밀 추가 인증 → 기밀 허용(의무 `watermark`·`session_ttl`) |
| ③ 차단 | 민감(S)이 허용인 것을 확인하고 같은 요청을 1초마다 다시 묻는다. 위험 신호가 오면 막힌다 | `DENY_BLOCKED` |

## 방식별 샘플

| # | 방식 | 폴더 | 실행 |
|---|---|---|---|
| P1 | REST 직접 호출 (AuthZEN 1.0) | [rest/](rest/) | 언어 10가지, 아래 표 |
| P2 | PEP SDK (Go) - 앱 안에 PEP | [sdk-go/](sdk-go/) | `go run ./sdk-go` |
| P3 | OPA 호환 호출 (`POST /v1/data/<경로>` `{"input": …}`) | [opa-compat/](opa-compat/) | `bash opa-compat/flow.sh` |
| P4 | OPA 위임 (기관 OPA 정책에서 `http.send`로 K-ZTOP에 물음) | [opa-delegate/](opa-delegate/) | 기관 OPA에 `ztop_delegate.rego`를 올림 |
| P6 | NGINX auth_request | [nginx/](nginx/) | `nginx.conf`(기기 인증서는 `nginx-mtls.conf`) + `bash nginx/flow.sh` |
| P7 | gRPC `ztop.access.v1.AccessService` | [grpc/](grpc/) | `go run ./grpc` |

### 언어별 P1 (REST 직접 호출)

| 언어 | 파일 | 실행 | 필요한 것 |
|---|---|---|---|
| curl | [rest/curl/flow.sh](rest/curl/flow.sh) | `bash rest/curl/flow.sh` | bash, curl, jq |
| Go | [rest/go/main.go](rest/go/main.go) | `go run ./rest/go` | Go (go.mod 판) |
| Java | [rest/java/Flow.java](rest/java/Flow.java) | `java rest/java/Flow.java` | JDK 21 이상 |
| Python | [rest/python/flow.py](rest/python/flow.py) | `python3 rest/python/flow.py` | Python 3.9 이상 |
| TypeScript | [rest/ts/flow.ts](rest/ts/flow.ts) | `node rest/ts/flow.ts` | Node.js 22.18 이상 |
| JavaScript | [rest/js/flow.mjs](rest/js/flow.mjs) | `node rest/js/flow.mjs` | Node.js 18 이상 |
| C# | [rest/csharp/](rest/csharp/) | `dotnet run --project rest/csharp` | .NET 8 SDK |
| PHP | [rest/php/flow.php](rest/php/flow.php) | `php rest/php/flow.php` | PHP 8.1 이상, 확장 curl·json |
| Rust | [rest/rust/](rest/rust/) | `cargo run --release --manifest-path rest/rust/Cargo.toml` | Rust 1.85 이상 |
| PowerShell | [rest/powershell/flow.ps1](rest/powershell/flow.ps1) | `pwsh -File rest/powershell/flow.ps1` | Windows PowerShell 5.1 또는 PowerShell 7 |

- 웹 앱에서는 같은 판단 함수를 미들웨어에서 부르고, 거부면 403, 추가 인증이면 `acr_values`·`max_age`로 다시 로그인시키고, 의무(`mask`·`watermark`·`session_ttl`)는 앱이 집행합니다. 집행하지 못하는 의무가 오면 허가를 쓰지 않습니다([PEP SDK](../../runtime/pepsdk/README.md)의 `Enforcer`와 같음).
- 종료 코드: 0 흐름 끝(③에서 막힘 확인), 1 판단 요청 실패, 2 토큰 없음, 3 제한 시간 안에 안 막힘, 4 민감(S)이 처음부터 허용되지 않아 ③을 볼 수 없음.

## 실행

| 환경 변수 | 뜻 |
|---|---|
| `ZTOP_PEP_URL` | 판단 API 주소 (기본 `http://127.0.0.1:8280`) |
| `ZTOP_GRPC_ADDR` | P7 gRPC 주소 (기본 `127.0.0.1:8281`) |
| `ZTOP_ID_TOKEN` | 사용자 ID 토큰 |
| `ZTOP_ID_TOKEN_STEPUP` | 같은 사용자가 더 강한 인증으로 다시 로그인한 ID 토큰 |
| `ZTOP_DEVICE_ID` | 기기 ID(`subject.properties.device_id`). 게이트웨이 방식(P3, P6)은 머리 `x-ztop-device-id` |
| `ZTOP_GATEWAY_URL` | P6: NGINX를 거쳐 물을 때 그 주소 |
| `ZTOP_WAIT` | ③에서 기다릴 초 (기본 60) |
| `ZTOP_FAKE` | `1`이면 시험용 가짜 플랫폼에서 시험 토큰을 받음 |

- 토큰은 **환경 변수로만** 넘깁니다(명령 인자는 프로세스 목록에 보임).
- PDP가 ID 토큰을 판단에 쓰려면 PDP에 토큰 발급자 목록(`ztop-pdp -idp-file`)이 있어야 합니다. 없으면 `DENY_TOKEN_INVALID`입니다.

## 시험

[시험용 가짜 플랫폼](../fake-platform/)에 붙여 모든 방식의 흐름을 끝까지 돌립니다.

```bash
cd samples/pep-callers && go test ./...
```

- `callers_test.go`: P1(10개 언어), P2, P3, P6, P7은 샘플을 그대로 실행하고 ③ 단계가 시작되면 위험 사건을 보내 차단까지 확인합니다. P4는 OPA 라이브러리(v1.21.2, 플랫폼과 같은 판)로 정책을 평가합니다.
- 언어 실행기(jq·python3·node 22.18+·java 21·php·dotnet·cargo·pwsh)가 없으면 그 샘플만 건너뜁니다.
- `nginx/validate.sh`: NGINX가 있는 서버에서 `nginx.conf`·`nginx-mtls.conf` 문법을 확인합니다.
