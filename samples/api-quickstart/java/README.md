# API 빠른 시작 - Java

API quickstart in Java - token, policy, publish and decisions on the K-ZTOP public demo

`quickstart.sh`·`quickstart.py`와 같은 흐름(①~⑤)을 Java로 옮긴 샘플이다. JDK 표준 라이브러리(`java.net.http`)만 쓰고, 판단 호출은 두 가지로 보여 준다.

- **(a) 표준 HttpClient로 직접** `POST /access/v1/evaluation` (기본)
- **(b) K-ZTOP Java PEP SDK**(`runtime/pepsdk/java`)로 - 캐시·failsafe 포함 (`--sdk`)

> 샘플은 플랫폼 구성요소가 아니다. 함수 하나가 API 하나라서 필요한 함수만 자기 제품 코드로 옮겨 쓰면 된다.

## 준비

| 필요한 것 | 비고 |
|---|---|
| JDK 17 이상 | 17·21·25 LTS 어느 것이나. 시험은 JDK 27에서 했다 |
| Gradle 8 이상 (선택) | 없으면 아래 «Gradle 없이» 처럼 `javac`만으로 된다 |
| 접속 정보 | 상위 폴더 `env.example`의 환경 변수 (기관 코드·주소·클라이언트 ID·비밀 값·PEP 인증서·설치 CA) |

외부 라이브러리는 없다. JSON은 샘플 안의 작은 `Json.java`가 읽고 쓴다(자기 제품에 Jackson·Gson이 있으면 그것으로 바꿔도 된다). PEP SDK도 이 저장소의 소스를 함께 컴파일하므로 따로 받을 것이 없다.

## 빌드·실행

```bash
cd samples/api-quickstart
cp env.example .env              # 값 채우기 (저장소에 올리지 말 것)
set -a; . ./.env; set +a

cd java
gradle -q installDist
./build/install/ztop-api-quickstart/bin/ztop-api-quickstart            # ①~⑤, (a) HttpClient
./build/install/ztop-api-quickstart/bin/ztop-api-quickstart --sdk      # ①~⑤, (b) PEP SDK
./build/install/ztop-api-quickstart/bin/ztop-api-quickstart --cleanup  # 샘플 정책 빼고 다시 게시
```

`gradle -q run --args="--sdk"`처럼 Gradle로 바로 돌려도 된다. 정책·요청·기대 결과는 상위 폴더(`policy/`, `requests/`, `expected.tsv`)에서 읽는다. 다른 곳에서 실행하면 `--dir <samples/api-quickstart 경로>`를 준다.

### Gradle 없이

```bash
cd samples/api-quickstart/java
javac --release 17 -encoding UTF-8 -d build/classes \
  $(find src/main/java ../../../runtime/pepsdk/java/src/main/java -name '*.java')
java -cp build/classes kr.ztop.samples.quickstart.Quickstart            # --sdk, --cleanup 도 같음
```

Windows PowerShell에서는 `javac` 인자를 `(Get-ChildItem -Recurse -Filter *.java src\main\java, ..\..\..\runtime\pepsdk\java\src\main\java).FullName`으로 준다.

## 출력 예

공개 데모 기관 테넌트에서 실제로 돌린 결과(2026-11-23):

```text
== 1) 토큰 발급 (OAuth 2.0 client credentials)
  받음: 유효 300초

== 2) 기본 정책 등록 (POST /mgmt/v1:apply, Policy + PolicySet)
  Policy quickstart-rules 판 1 Draft
  PolicySet ztop-base 판 12 Draft

== 3) 검증 (POST /mgmt/v1:validate) 과 게시 (POST /mgmt/v1:publish)
  검증 통과
  게시됨: sandslab:ztop-base@11

== 4) 판단 호출 (POST /access/v1/evaluation, HttpClient) 과 5) 기대 결과 비교
  request                  expect  got     reason           result
  01-read-notice           true    true    ALLOW_POLICY     PASS
  02-approve-by-approver   true    true    ALLOW_POLICY     PASS
  03-approve-by-staff      false   false   DENY_NO_POLICY   PASS
  04-private-by-intern     false   false   DENY_GROUP       PASS
  05-private-by-staff      true    true    ALLOW_POLICY     PASS
  06-delete-by-approver    false   false   DENY_NO_POLICY   PASS

결과: 6/6 통과 (테넌트 sandslab)
```

종료 코드: 0 모두 통과, 1 실패(API 오류·기대 결과 다름), 2 설정 오류(환경 변수·인자).

## 코드 구성

`src/main/java/kr/ztop/samples/quickstart/`

| 파일 | 함수 | 하는 일 · API |
|---|---|---|
| `MgmtApi.java` | `getToken` | ① 토큰 발급, OAuth 2.0 client credentials (ID·비밀 값은 Basic 인증 머리글로) |
| | `get`, `versionOf` | 리소스 조회 `GET /mgmt/v1/{kind}/{name}` (404면 null), 지금 판(`metadata.version`) |
| | `apply` | ② `POST /mgmt/v1:apply` |
| | `validate` | ③ `POST /mgmt/v1:validate` (문제 목록을 돌려줌) |
| | `publish` | ③ `POST /mgmt/v1:publish` (202 = 결재 대기) |
| | `delete` | `DELETE /mgmt/v1/{kind}/{name}` (정리) |
| | `policy`, `policySetWith` | apply 본문 만들기: Policy 리소스, 정책을 넣거나 뺀 PolicySet |
| `EvalApi.java` | `Direct.evaluate` | ④ (a) `POST /access/v1/evaluation`, mTLS |
| | `fromResponse` | 응답의 `decision`·`context.reason_codes` 읽기 |
| `SdkEval.java` | `evaluate`, `toRequest` | ④ (b) PEP SDK `Client.evaluate` (요청 JSON → SDK `Request`) |
| `Quickstart.java` | `run`, `cleanup` | ①~⑤ 흐름, `--cleanup` |
| | `waitForPolicy` | 게시 뒤 PDP 반영까지 3초마다 다시 묻기 (최대 `ZTOP_WAIT_SECONDS`, 기본 60초) |
| | `compare`, `expected` | ⑤ `expected.tsv`와 비교 |
| `Http.java` | `send` | 요청 하나. 429면 `Retry-After`(초)만큼 기다렸다 최대 3번 다시 |
| | `problem` | RFC 9457 problem+json(`title`·`detail`·`errors[]`)을 짧은 글로 |
| `Tls.java` | `context` | `SSLContext` 만들기 (아래) |
| | `trustManagers` | 시스템 CA + `ZTOP_CA_FILE` |
| | `keyManagers`, `readPrivateKey` | PEM 인증서·PKCS#8 키 → 메모리 `KeyStore`(PKCS12) |
| `Json.java` | `parse`, `write` | 작은 JSON 읽기·쓰기 |

### TLS

- **설치 CA를 «더해» 믿기**: `ZTOP_CA_FILE`의 CA를 JDK 기본 CA 목록에 더한 `KeyStore`로 `TrustManager`를 만든다. 토큰 주소(auth)는 설치 CA 인증서를 쓰고 다른 주소는 공인 인증서를 쓸 수 있어서, CA 파일만 믿으면(바꾸면) 다른 쪽이 실패한다.
- **mTLS(판단 API)**: 판단 API는 `Authorization` 머리글 없이 테넌트에 등록된 PEP의 클라이언트 인증서로만 인증한다. `ZTOP_PEP_CERT`(PEM)와 `ZTOP_PEP_KEY`(PKCS#8 PEM, EC·RSA)를 메모리 `KeyStore`에 넣어 `KeyManager`로 쓴다. 키가 옛 형식(`EC PRIVATE KEY`·`RSA PRIVATE KEY`)이면 `openssl pkcs8 -topk8 -nocrypt -in old.key -out new.key`로 바꾼다. 이미 `.p12`·`.jks`가 있으면 `KeyStore.getInstance("PKCS12").load(...)`로 바로 읽어도 된다.
- 관리 API·토큰용 `HttpClient`(서버 인증만)와 판단 API용 `HttpClient`(mTLS)를 따로 만든다. 서버 인증서 확인을 끄지 않는다.

### PEP SDK로 부를 때 (`--sdk`)

```java
HttpClient http = HttpClient.newBuilder().sslContext(Tls.context(ca, pepCert, pepKey)).build();
Client pdp = new Client(Client.Config.of("https://<기관>.kztop.kr", http)   // …/access/v1/evaluation 앞부분
    .withFailsafe(Failsafe.DENY).withTimeout(Duration.ofSeconds(10)));
Decision d = pdp.evaluate(new Request(new Entity("user", "lee", Map.of("groups", List.of("approvers"))),
    new Entity("document", "/quickstart/docs/expense-001"), new Action("approve"), Map.of()));
if (d.decision()) { /* 허용 */ }
```

- SDK는 허용 판단을 `ttl` 동안(최대 300초) 캐시하고, 거부·단계 인증은 캐시하지 않는다.
- PDP가 답하지 못하면(5xx·연결 실패) 예외 대신 failsafe 판단을 돌려준다: `d.source()`가 `offline`, 근거 코드 `DENY_PDP_UNAVAILABLE`(기본 거부). 샘플은 이것을 실패로 표시한다.
- 4xx(요청이 잘못됨·인증서 거절)는 `ClientError`로 던진다.
- 기본 시간 제한 1초는 같은 망의 PDP를 기준으로 한 값이라, 공개 데모처럼 인터넷을 거치면 늘려 준다.

## 자주 막히는 점

| 증상 | 원인 · 조치 |
|---|---|
| `PKIX path building failed` | 서버 인증서를 믿지 못함. `ZTOP_CA_FILE`에 함께 받은 설치 CA 파일을 준다 |
| 판단 호출이 `HTTP401`·`HTTP403` | PEP 인증서·키가 없거나 다른 테넌트 것. `ZTOP_PEP_CERT`·`ZTOP_PEP_KEY` 확인 |
| 토큰 발급 `HTTP 401` `unauthorized_client` | 클라이언트 ID·비밀 값 확인 |
| 적용 `HTTP 409` | 이미 있는 리소스에 `metadata.version`이 없거나 옛 판. 샘플은 `versionOf`로 조회해 넣는다 |
| `60초 안에 새 정책이 판단에 반영되지 않았습니다` | 게시는 됐으나 PDP가 아직 못 받음. 잠시 뒤 다시, 또는 `ZTOP_WAIT_SECONDS`를 늘린다 |
| `요청 한도 초과(429)` | 공개 데모의 요청 한도. 샘플이 `Retry-After`만큼 기다렸다 다시 보낸다 |
| 이름 해석 실패(`UnresolvedAddressException`) | DNS 확인. 시험망에서만 쓰는 이름이면 OS hosts 파일에 넣는다 |

API의 요청·응답 형식과 오류 코드는 상위 폴더 `docs/api-guide.md`에 있다.
