# 호출 샘플 - PEP가 K-ZTOP 판단을 묻는 방법 (P1~P7)

Caller samples - how a PEP asks K-ZTOP for decisions

> **샘플은 플랫폼 구성요소가 아니다** (LTS 제외). 기관 앱·게이트웨이가 K-ZTOP에 붙는 방법마다 실행할 수 있는 예를 둔다.

## 세 기능을 한 흐름으로

모든 샘플은 같은 시나리오를 사용한다. 같은 사용자가 같은 자원(공개 O·민감 S·기밀 C)에 대해 판단을 요청한다.

| 단계 | 하는 일 | 보이는 결과 |
|---|---|---|
| ① 인증 | 통합 로그인 ID 토큰을 판단 요청에 넣는다(`subject.properties.id_token`, 게이트웨이는 `Authorization: Bearer`). **PDP가 토큰을 검증**한다 | 토큰 없으면 거부 |
| ② 권한 확인 | 공개·민감·기밀을 차례로 묻는다. 어느 등급이든 **추가 인증**(의무 `step_up`)이 오면 더 강한 인증으로 다시 로그인한 토큰으로 한 번 더 묻는다 | 가짜 플랫폼: 공개 허용 → 민감 허용(의무 mask) → 기밀 추가 인증 → 기밀 허용(의무 watermark·session_ttl). 실제 설치는 아래 [실제 설치판](#실제-설치판에서-돌리기) |
| ③ 차단 | 민감(S)이 허용인 것을 먼저 확인하고, 같은 요청을 1초마다 다시 묻는다. 위험 신호(예: [송신 샘플](../pip-feeds/)의 위험 IP, [생산자 샘플](../context-producers/)의 위험 관측)가 오면 막힌다. 처음부터 허용이 아니면 차단을 볼 수 없으므로 종료 코드 4로 끝낸다 | 가짜 플랫폼 `DENY_BLOCKED`(위험 IP), 실제 설치 `DENY_RISK`(위험 점수 70 이상) |

## 방식별 샘플

| # | 방식 | 폴더 | 실행 | PEP Agent 창구 |
|---|---|---|---|---|
| P1 | REST 직접 호출 (AuthZEN 1.0) | [rest/](rest/) | 언어 10가지, 아래 [언어별 P1](#언어별-p1-rest-직접-호출) | `POST /access/v1/evaluation` (127.0.0.1:8280) |
| P2 | PEP SDK (Go) - 앱 안에 PEP | [sdk-go/](sdk-go/) | `go run ./sdk-go` | 같은 창구 또는 PDP 직접(mTLS). 의무 집행·추가 인증·캐시·failsafe는 SDK. 선택: `ZTOP_EVENTS_URL`(+`ZTOP_CERT`·`ZTOP_KEY`·`ZTOP_CA`·`ZTOP_PEP_ID`)이면 판단마다 F3를 ztop-events로(SDK `Config.Events`) |
| P3 | OPA 호환 호출 | [opa-compat/](opa-compat/) | `bash opa-compat/flow.sh` | `POST /v1/data/<경로>` `{"input": …}` (AuthZEN 입력 또는 Envoy OPA 플러그인 입력) |
| P4 | OPA 위임 (기관 OPA 정책에서 `http.send`) | [opa-delegate/](opa-delegate/) | 기관 OPA에 `ztop_delegate.rego`를 올림 | `POST /access/v1/evaluation`. 기관 규칙과 K-ZTOP 판단이 모두 허용해야 허용, 닿지 않으면 거부 |
| P5 | Envoy ext_authz | [../envoy/](../envoy/) | 설치기가 배치 | `/tenants/<t>/ext_authz` (HTTP·gRPC) |
| P6 | NGINX auth_request | [nginx/](nginx/) | `nginx.conf`(기기 인증서는 `nginx-mtls.conf`) + `bash nginx/flow.sh` | `GET /auth_request` + `X-Original-URI`·`X-Original-Method` → 2xx·401(RFC 9470)·403 (거부 이유는 응답 머리 `X-Ztop-Reason`) |
| P7 | gRPC `ztop.access.v1.AccessService` | [grpc/](grpc/) | `go run ./grpc` | PEP Agent `-envoy-grpc-listen` (127.0.0.1:8281), 테넌트는 메타데이터 `ztop-tenant`. 설치기가 기본으로 켠다(답변 `pepAgent.grpcListen`, 끄려면 `off`). TLS 없는 gRPC라 서버 안(loopback)에서만 듣고 방화벽 포트는 열지 않는다 |

### 언어별 P1 (REST 직접 호출)

같은 흐름을 언어마다 표준 라이브러리 위주로 쓴다. 의존성이 있는 것은 판을 고정했다.

| 언어 | 파일 | 실행 | 필요한 것 | 의존성 |
|---|---|---|---|---|
| curl | [rest/curl/flow.sh](rest/curl/flow.sh) | `bash rest/curl/flow.sh` | bash, curl, jq | - |
| Go | [rest/go/main.go](rest/go/main.go) | `go run ./rest/go` | Go (go.mod 판) | 표준 라이브러리 |
| Java | [rest/java/Flow.java](rest/java/Flow.java) | `java rest/java/Flow.java` | JDK 21 이상 (빌드 없이 한 파일 실행) | 표준 라이브러리 |
| Python | [rest/python/flow.py](rest/python/flow.py) | `python3 rest/python/flow.py` | Python 3.9 이상 | 표준 라이브러리 |
| TypeScript | [rest/ts/flow.ts](rest/ts/flow.ts) | `node rest/ts/flow.ts` | Node.js 22.18 이상 (타입 지우기 실행) | 없음 |
| JavaScript | [rest/js/flow.mjs](rest/js/flow.mjs) | `node rest/js/flow.mjs` | Node.js 18 이상 | 없음 |
| C# | [rest/csharp/](rest/csharp/) | `dotnet run --project rest/csharp` | .NET 8 SDK | 기본 라이브러리(HttpClient·System.Text.Json) |
| PHP | [rest/php/flow.php](rest/php/flow.php) | `php rest/php/flow.php` | PHP 8.1 이상, 확장 curl·json | 없음 |
| Rust | [rest/rust/](rest/rust/) | `cargo run --release --manifest-path rest/rust/Cargo.toml` | Rust 1.85 이상(cargo) | `ureq =3.4.2`(TLS 끔), `serde_json =1.0.154`, `Cargo.lock` 고정. 링크되는 것은 MIT·Apache-2.0 계열 |
| PowerShell | [rest/powershell/flow.ps1](rest/powershell/flow.ps1) | `powershell -ExecutionPolicy Bypass -File rest/powershell/flow.ps1` 또는 `pwsh -File rest/powershell/flow.ps1` | Windows PowerShell 5.1 또는 PowerShell 7 | 없음 (파일은 UTF-8 BOM: 5.1이 한글을 바르게 읽게) |

- 웹 앱에서는 같은 판단 함수를 미들웨어(ASP.NET Core·라라벨·Express 등)에서 부르고, 거부면 403, 추가 인증이면 `acr_values`·`max_age`로 다시 로그인시키고, 의무(`mask`·`watermark`·`session_ttl`)는 앱이 집행한다. 집행하지 못하는 의무가 오면 허가를 쓰지 않는다([PEP SDK](../../runtime/pepsdk/README.md)의 `Enforcer`와 같음).
- 종료 코드: 0 흐름 끝(③에서 막힘 확인), 1 판단 요청 실패, 2 토큰 없음, 3 제한 시간 안에 안 막힘, 4 민감(S)이 처음부터 허용되지 않아 ③을 볼 수 없음.

## 설치기와의 관계

호출 샘플은 **설치 대상이 아니다**. 설치 답변 `samples`에 넣을 수 없고, 설치기(`ztopctl` S18s)는 `samples/*/sample.yaml` 한 단계만 읽으므로 이 폴더 아래 매니페스트를 읽지 않는다. 이유는 둘이다.

- 켜고 끌 것이 없다: 서비스·파일·경로가 없고, 설치된 소스 트리(`/opt/k-ztop/build/src/samples/pep-callers/`)나 받은 소스에서 바로 실행한다.
- 매니페스트의 `pep.obligations`(`mask`·`watermark`·`session_ttl`)는 **호출하는 앱이 스스로 집행하는** 의무다. 설치기가 이것을 읽으면 PEP Agent 게이트웨이 의무 목록(`ZTOP_PEPAGENT_GATEWAY_OBLIGATIONS`)에 들어가, 게이트웨이(Envoy·NGINX)가 아무도 집행하지 않는 의무가 붙은 허용을 통과시킨다. 앱이 의무를 집행한다고 PDP에 알리려면 로컬 명령 경로 `caps`를 쓴다([통합 안내](../../docs/integration.md)).

매니페스트는 spec `sample_manifest.v1`에 맞는지 [demo-portal 시험](../demo-portal/test/manifests.ts)이 확인한다.

## 실행

| 환경 변수 | 뜻 |
|---|---|
| `ZTOP_PEP_URL` | PEP Agent 주소 (기본 `http://127.0.0.1:8280`) |
| `ZTOP_GRPC_ADDR` | P7 gRPC 주소 (기본 `127.0.0.1:8281`) |
| `ZTOP_ID_TOKEN` | 사용자 ID 토큰 (인증 수준 2) |
| `ZTOP_ID_TOKEN_STEPUP` | 같은 사용자가 더 강한 인증(인증 수준 3)으로 다시 로그인한 ID 토큰 |
| `ZTOP_DEVICE_ID` | 기기 id(`subject.properties.device_id`). 실제 설치의 민감·기밀은 기기 상태를 보므로 없으면 `DENY_DEVICE`. 게이트웨이 방식(P3, P6 직접 호출)은 머리 `x-ztop-device-id`로 보낸다(PEP Agent `-gateway-device-header`가 켜져 있을 때만 씀) |
| `ZTOP_GATEWAY_URL` | P6: NGINX를 거쳐 물을 때 그 주소 (없으면 NGINX가 하는 하위 요청을 직접) |
| `ZTOP_GATEWAY_PREFIX` | P3·P6 요청 경로 앞부분 (기본 `/demo/api/pages/`: 설치기 PEP Agent 자원 규칙의 데모 경로. 규칙에 없는 경로는 공개(O)로 판단된다) |
| `ZTOP_WAIT` | ③에서 기다릴 초 (기본 60) |
| `ZTOP_RESOURCE_PREFIX` | 자원 ID 앞부분 (기본 `/demo/pages/`) |

- 토큰은 **환경 변수로만** 넘긴다(명령 인자는 프로세스 목록에 보임).
- 실제 설치: PDP에 토큰 발급자 목록(`-idp-file`)이 있어야 토큰이 온 요청을 판단한다(없으면 `DENY_TOKEN_INVALID`). 자원 등급은 관리 서버에 등록한 자원 또는 `n2sf_grade` 속성. 게이트웨이 경로(P3·P5·P6)는 PEP Agent 자원 규칙(`pep-agent-envoy-rules.json`)이 경로를 등급으로 바꾼다.
- 내장 Keycloak의 ID 토큰 수명은 짧다(5분). 오래 돌리면 `DENY_TOKEN_INVALID`가 나므로 다시 로그인해 받는다.

## 실제 설치판에서 돌리기

0.9 main 설치판(개발 서버, `testSeed`·`demoSeed`, 샘플 `envoy`·`demo`)에서 모든 호출 샘플을 그대로 돌렸다(2026-10-21). 사용자는 가동 시험의 고정 사용자(인가 등급 S, 기기 `e2e-device-ok` 준수), 토큰은 실제 로그인 화면(비밀번호 + OTP)을 거쳐 받았다.

1. 토큰: ID 토큰 두 개(처음 로그인, `acr_values=2`로 다시 로그인)를 받아 `ZTOP_ID_TOKEN`·`ZTOP_ID_TOKEN_STEPUP`에 넣고 `ZTOP_DEVICE_ID=e2e-device-ok`. 개발 서버에서는 [PEP 실험실](../pep-lab/README.md) 7절의 시험 사용자를 쓴다.
2. 위험 신호: [정책 정보 생산자 샘플](../context-producers/README.md)로 그 사용자의 `risk.score` 관측(90)을 PCH에 보내고, 같은 사용자에 `reevaluate` 조치 요청을 보낸다. **관측만으로는 PEP Agent의 허용 캐시(ttl 300초)가 비지 않는다** - 조치 요청(또는 대응 규칙)의 F5 `reevaluate`가 와야 바로 바뀐다.

| 샘플 | ② 공개(O) | ② 민감(S) | ② 기밀(C) | ③ 위험 90 + reevaluate 뒤 민감(S) |
|---|---|---|---|---|
| P1 curl·Go·Java·Python·TypeScript·JavaScript·C#·PHP·Rust·PowerShell | 허용 | 허용 | 거부 `DENY_GRADE` | 거부 `DENY_RISK` (10개 모두) |
| P2 PEP SDK (Go) | 허용 (online) | 허용 | 거부 `DENY_GRADE` | 거부 `DENY_RISK` |
| P3 OPA 호환 (`/demo/api/pages/`, 기기 머리) | 허용 (HTTP 200) | 허용 | 거부 `DENY_GRADE` (403) | 거부 `DENY_RISK` (403) |
| P4 OPA 위임 (OPA v1.21.2 라이브러리로 평가) | 허용 | 허용 (기기 id 없으면 `DENY_DEVICE`) | 거부 `DENY_GRADE` | - (기관 규칙 밖 부서는 `org_policy`) |
| P6 NGINX 하위 요청 직접 (기기 머리) | 허용 (HTTP 200) | 허용 | 거부 `DENY_GRADE` (403) | 거부 `DENY_RISK` (403) |
| P6 실제 NGINX 1.26 (`nginx.conf` 그대로) | 허용 (HTTP 200) | 거부 `DENY_DEVICE` (403) | 거부 `DENY_GRADE` (403) | 볼 수 없음(종료 4) - 기기 인증서를 받지 않는 NGINX는 기기 id를 넘기지 않음 |
| P6 실제 NGINX 1.26 (`nginx-mtls.conf`, 기기 인증서 `e2e-device-ok`, 2026-10-21 다른 설치판) | 허용 (HTTP 200) | 허용 | 거부 `DENY_GRADE` (403) | (재지 않음) - 결과 전체는 [nginx/README.md](nginx/README.md) "실측" |
| P7 gRPC (당시 설치기는 창구를 켜지 않아 손으로 켬, 지금은 기본으로 켜짐) | 허용 | 허용 | 거부 `DENY_GRADE` | 거부 `DENY_RISK` |

- 기밀(C)은 시험 사용자의 인가 등급이 S라 등급 미달(`DENY_GRADE`)이고 추가 인증으로도 열리지 않는다(기본 N2SF형 모델, 예외 불가). 의무는 기본 모델 칸에 없어 허용에 붙지 않는다.
- 추가 인증: 위험 점수가 40~69면 민감(S)이 `STEP_UP_REQUIRED`(`acr_values loa3`, `max_age 300`)가 된다. 샘플은 더 강한 토큰으로 다시 묻지만 내장 Keycloak의 비밀번호 + OTP는 loa2라 열리지 않고, ③은 종료 코드 4다(실측). loa3은 하드웨어 키(`hwk`) 인증이다(기본 인증 수준 대응표).
- 내장 Keycloak 로그인은 `amr`(pwd·otp)를 토큰에 넣어 처음 로그인부터 loa2다(설계대로: 기본 인증 수준 대응표에서 비밀번호 + OTP는 loa2, 비밀번호만은 loa1). 설치기는 모든 클라이언트의 토큰에 `amr`이 실리도록 realm 기본 client scope `basic`에 amr 매퍼를 넣는다. 그래서 가짜 플랫폼의 "민감 허용 → 기밀 추가 인증 → 기밀 허용" 대신 위 표처럼 된다.
- 기기 id가 없으면 민감(S)이 `DENY_DEVICE`라 ③을 볼 수 없다(고치기 전 샘플은 이것을 "차단"으로 잘못 찍었고, 게이트웨이 샘플은 `/demo/pages/` 경로가 자원 규칙에 없어 기밀까지 공개(O)로 허용됐다).

## 시험

[시험용 가짜 플랫폼](../fake-platform/)에 붙여 모든 방식의 흐름을 끝까지 돌린다(`ZTOP_FAKE=1`이면 샘플이 가짜 플랫폼에서 시험 토큰을 받음).

```bash
cd samples/pep-callers && go test ./...
```

- `callers_test.go`: P1(Go·curl·Python·TypeScript·Java·JavaScript·C#·PHP·Rust·PowerShell), P2, P3, P6, P7은 샘플을 그대로 실행하고 ③ 단계가 시작되면 위험 IP 사건을 보내 차단까지 확인. C#·Rust는 먼저 빌드한다(Rust는 `--locked`). P4는 OPA 라이브러리(v1.21.2, 플랫폼과 같은 판)로 정책을 평가(기관 규칙·추가 인증·차단·닿지 않음).
- 언어 실행기(jq·python3·node 22.18+·java 21·php·dotnet·cargo·pwsh, Windows는 powershell)가 없으면 그 샘플만 건너뛴다. 2026-10-21: Rocky Linux 10 개발 서버에서 15개 시험 모두 통과, Windows PC(PowerShell 5.1)에서는 실행기가 있는 시험 모두 통과.
- **실제 PEP Agent를 거친 시험**: [PEP 실험실](../pep-lab/README.md)이 `runtime/pep-agent`를 빌드해 가짜 플랫폼 앞에 두고 P1(REST)·P6(auth_request) 창구로 같은 이야기를 돌린다. 신호 뒤 PEP Agent가 F5 `reevaluate`를 받아 허용 캐시를 비우므로 바로 바뀐다(`cd samples/pep-lab && go test ./...`, 이 PC에서도 됨).
- `nginx/validate.sh`: NGINX가 있는 서버에서 `nginx.conf`·`nginx-mtls.conf` 문법 확인(root로: `sudo bash validate.sh` - NGINX 임시 폴더 권한, 시험 인증서는 임시 폴더에 만들고 지움). 데모 VM(NGINX 1.20)에서 `nginx.conf` 통과, 2026-10-21 NGINX 1.26.3에서 둘 다 통과.
