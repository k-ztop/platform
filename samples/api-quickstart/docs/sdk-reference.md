# K-ZTOP PEP SDK 레퍼런스

K-ZTOP PEP SDK reference - Go, Java and TypeScript, function by function

이 문서는 K-ZTOP(제로트러스트 오픈 플랫폼) 공동연구기관 개발자가 자기 앱·게이트웨이를 PEP(정책 집행 지점)로 만들 때 쓰는 PEP SDK(Go·Java·TypeScript)의 레퍼런스입니다. 모든 내용은 platform 저장소 `runtime/pepsdk`의 SDK 소스 코드에서 확인한 것이며, 기본값·시간 초과·상수 값도 코드의 값입니다. 판단 API 자체의 필드는 [API 레퍼런스 3장](api-reference.md#3-판단-api-authzen-10)과 [데이터 모델 3장](data-model.md#3-판단-요청과-결정)을 보세요.

SDK 없이 HTTP로 직접 부르는 예는 이 폴더의 `quickstart.sh`·`quickstart.py`, Java는 `samples/api-quickstart/java`, C는 `samples/api-quickstart/c`에 있습니다.

이 문서에서 쓰는 기능 번호는 다음과 같습니다.

| 번호 | 뜻 |
|---|---|
| F1 | 판단 API (AuthZEN 1.0 `POST /access/v1/evaluation`·`/access/v1/evaluations`) |
| F3 | 이벤트 (집행 이벤트 `kr.ztop.enforcement.v1`을 ztop-events로 보냄) |
| F5 | PEP 연결/명령 (PEP Agent가 받는 제어 명령: `reevaluate`, `revoke_session`, `block_subject`, `quarantine_device`, `release_control` 등) |

---

## 1. 개요

### 1.1 SDK가 하는 일

| 기능 | 내용 |
|---|---|
| 판단 요청(F1) | 테넌트 PDP(또는 같은 호스트의 PEP Agent)에 AuthZEN 1.0 판단을 묻습니다. 단건은 `POST <PDP>/access/v1/evaluation`, 다건은 `POST <PDP>/access/v1/evaluations`(AuthZEN 1.0 7절, execute_all)입니다. |
| mTLS | SDK가 인증서를 직접 읽지 않습니다. 앱이 PEP 클라이언트 인증서를 넣은 HTTP 클라이언트(Go `*http.Client`, Java `HttpClient`의 `SSLContext`, TypeScript `fetch` 함수)를 넘깁니다. |
| 결정 캐시 | 결정의 `ttl`(초) 동안 결정을 보관합니다. 최대 300초로 자릅니다. 거부·추가 인증처럼 `ttl`이 0인 결정은 보관하지 않습니다. |
| failsafe | PDP가 답하지 못할 때(5xx, 연결 실패, 시간 초과, 결정이 아닌 응답) `deny`·`allow`·`cache` 중 설정한 방식으로 SDK가 스스로 결정을 만듭니다. |
| 늦게 온 허용 거절 | PDP가 판단하는 동안 그 요청의 사용자·기기·세션이 무효화되면 그 답은 캐시하지 않고, 허용이면 한 번 더 묻습니다. |
| 의무 집행 | `Enforcer`가 허용 결정의 의무(obligation)를 처리기로 수행하고, 하나라도 수행하지 못하면 허용을 쓰지 않습니다. |
| 추가 인증 | `StepUp`/`stepUp`이 결정에서 `step_up` 의무(`acr_values`, `max_age`)를 꺼냅니다. |
| 결정 토큰 검증 | 결정 토큰(`ztop-dt+jwt`)을 검증 프로파일 전체로 검사합니다. 하나라도 어긋나면 "PDP에 다시 물음"입니다(거부가 아님). |
| 집행 이벤트(F3) | 설정하면 돌려준 판단마다 `kr.ztop.enforcement.v1` 이벤트를 배경에서 묶어 보냅니다. |
| 로컬 명령(F5) | 같은 호스트 PEP Agent의 로컬 명령 경로를 긴 폴링해 `reevaluate` 등을 받아 캐시를 비웁니다. |

### 1.2 언어별 패키지

| 항목 | Go | Java | TypeScript |
|---|---|---|---|
| 이름·좌표 | 모듈 `github.com/k-ztop/platform/runtime/pepsdk` (패키지 `pepsdk`, 하위 패키지 `.../pepsdk/dtoken`, `.../pepsdk/jws`) | Gradle `group = "kr.ztop"`, 프로젝트 이름 `ztop-pepsdk`, `version = "0.9.0-dev"`, 패키지 `kr.ztop.pepsdk` | npm `@k-ztop/pepsdk`, `version` `0.9.0-dev`, ES 모듈(`"type": "module"`), 진입점 `./dist/index.js`·`./dist/index.d.ts` |
| 최소 버전 | `go 1.27` (`toolchain go1.27.4`) | 바이트코드 Java 17 (`options.release = 17`) | Node.js 20 이상 (`"engines": { "node": ">=20" }`), 브라우저(Web Crypto) |
| 외부 의존성 | 없음 (표준 라이브러리만, `go.mod`에 `require` 없음) | 없음 (JDK만) | 없음 (`dependencies` 없음) |
| 빌드·시험 | `go test ./...` | `gradle build` (`check`가 `selfTest` 실행, 일반 `test` 작업은 꺼짐) | `npm run build` (`tsc -p .`), `npm test` (`node --test test/*.test.ts`) |
| mTLS 넣는 곳 | `Config.HTTP` (`*http.Client`) | `Client.Config.http` (`HttpClient`, `SSLContext`에 인증서) | `Config.fetch` (`typeof fetch`) |

### 1.3 성숙도

| 출처 | 값 |
|---|---|
| `metadata.yaml` | `maturity: alpha` |
| Java·TypeScript 버전 | `0.9.0-dev` |

### 1.4 SDK가 부르는 HTTP 경로

| 용도 | 메서드·경로 | 본문 형식 | 쓰는 곳 |
|---|---|---|---|
| 단건 판단(F1) | `POST <PDP>/access/v1/evaluation` | `application/json` | `Evaluate`/`evaluate` |
| 다건 판단(F1) | `POST <PDP>/access/v1/evaluations` (본문 `{"evaluations":[...]}`) | `application/json` | `Evaluations`/`evaluations` |
| 집행 이벤트(F3) | `POST <events URL>/events/v1` | `application/cloudevents-batch+json` | `Events` |
| 명령 받기(F5) | `GET <Agent>/pep/v1/local/commands?app=<앱>&caps=reevaluate[,...]&wait=<초>` | - | `Listen`/`LocalCommands`/`listen` |
| 명령 답 | `POST <Agent>/pep/v1/local/commands/<command_id>/result` | `application/json` | 위와 같음 |
| 앱 떠남 알림 | `DELETE <Agent>/pep/v1/local/apps/<앱>` | - | 위와 같음(끝낼 때) |
| 결정 토큰 키 | `GET <JWKS URL>` (주어진 URL 그대로) | - | `JWKSSource`/`JwksSource` |

**PDP 주소는 base URL입니다.** 세 언어 모두 `PDP` 값의 끝 `/`를 지우고 `/access/v1/evaluation`(다건은 `/access/v1/evaluations`)을 붙입니다. 공개 데모라면 `https://<기관>.kztop.kr`를 주면 SDK가 `https://<기관>.kztop.kr/access/v1/evaluation`을 부릅니다. `.../access/v1/evaluation`까지 넣은 전체 URL을 주면 경로가 두 번 붙어 PDP가 4xx로 답하고, 이것은 failsafe가 아니라 `ClientError`가 됩니다.

---

## 2. 공통 개념

### 2.1 설정 항목

| 항목 | Go `Config` | Java `Client.Config` | TypeScript `Config` | 기본값 | 뜻 |
|---|---|---|---|---|---|
| PDP 주소 | `PDP string` | `pdp` | `pdp` | 없음(필수) | 테넌트 PDP base URL 또는 로컬 PEP Agent 주소 |
| HTTP·mTLS | `HTTP *http.Client` | `http` (`HttpClient`) | `fetch` | Go `http.DefaultClient`, Java `HttpClient.newHttpClient()`, TS `globalThis.fetch` | PEP 인증서가 든 클라이언트 |
| failsafe | `Failsafe string` | `failsafe` (`Model.Failsafe`) | `failsafe` (`"deny"\|"allow"\|"cache"`) | deny | 2.3 참고 |
| 시간 초과 | `Timeout time.Duration` | `timeout` (`Duration`) | `timeoutMs` | 1초 (Go `time.Second`, Java `Duration.ofSeconds(1)`, TS `1000`) | PDP 호출 한 번당 |
| 캐시 끄기 | `NoCache bool` | `noCache` | `noCache` | false | true면 모든 요청을 PDP에 물음 |
| 캐시 크기 | `MaxEntries int` | `maxEntries` | `maxEntries` | 10000 | 살아 있는 항목으로 꽉 차면 새 결정은 보관하지 않음 |
| 집행 이벤트 | `Events *Events` | 생성자 둘째 인자 `Events` | `events` (`Events`) | 없음 | 2.11 참고 |

### 2.2 PDP 응답 처리

| PDP 응답 | 결과 |
|---|---|
| 200, 본문에 불(boolean) `decision`이 있음 | 결정으로 씀 (`Source` = online) |
| 200이지만 결정 모양이 아님 (JSON 아님, `decision`이 불이 아님) | PDP 사용 불가로 보고 failsafe |
| 200이 아닌 2xx·3xx | PDP 사용 불가로 보고 failsafe |
| 4xx | `ClientError` (failsafe 아님). 다건 호출의 404·405만 예외로, PEP Agent처럼 다건 경로가 없는 곳으로 보고 한 건씩 나눠 물음 |
| 5xx | failsafe |
| 연결 실패·시간 초과 | failsafe |

Go는 응답 본문을 최대 1 MiB(`1<<20`)까지만 읽습니다. Java·TypeScript에는 이 제한이 없습니다.

### 2.3 failsafe (PDP가 답하지 못할 때)

| 방식 | Go 상수 | Java | TS | 결정 | `reason_codes` | `result` |
|---|---|---|---|---|---|---|
| deny (기본) | `FailDeny` = `"deny"` | `Failsafe.DENY` | `"deny"` | 거부 | `DENY_PDP_UNAVAILABLE` | `deny` |
| allow | `FailAllow` = `"allow"` | `Failsafe.ALLOW` | `"allow"` | 허용. 단 `resource.properties.n2sf_grade`가 `"C"` 또는 `"S"`면 거부 | 허용 `ALLOW_FAILSAFE`, 거부 `DENY_PDP_UNAVAILABLE` | `permit`/`deny` |
| cache | `FailCache` = `"cache"` | `Failsafe.CACHE` | `"cache"` | 유효한 캐시가 있으면 이미 앞에서 캐시로 답했으므로, 여기까지 오면 거부 | `DENY_PDP_UNAVAILABLE` | `deny` |

SDK가 만든 failsafe 결정의 내용은 다음과 같습니다.

| 필드 | 값 |
|---|---|
| `decision` | 위 표대로 |
| `Source` | `offline` |
| `context.decision_id` | SDK가 새로 만든 UUIDv7 |
| `context.reason_codes` | 위 표의 사유 코드 하나 |
| `context.policy_revision` | 마지막으로 받은 온라인 결정의 `policy_revision` (없으면 비움) |
| `context.result` | `permit` 또는 `deny` |
| `context.ttl` | 0 (캐시하지 않음) |

주의: 캐시는 failsafe 방식과 관계없이 PDP에 묻기 **전에** 항상 먼저 봅니다(`NoCache`가 아니면). 그래서 코드상 `cache` 방식은 `deny` 방식과 같은 결과를 냅니다(만료된 캐시를 연장해 쓰지 않습니다).

### 2.4 결정 캐시

| 항목 | 내용 |
|---|---|
| 키 | 요청 전체에서 `context.time`만 뺀 것. Go·Java는 키를 정렬한 JSON의 SHA-256 16진 문자열, TypeScript는 키를 정렬한 JSON 문자열 자체(`cacheKey`) |
| 보관 조건 | `NoCache`가 아니고 `ttl > 0`이며, 늦게 온 결정이 아니고, 캐시가 살아 있는 항목으로 꽉 차 있지 않을 때 |
| 보관 시간 | `min(ttl, 300초)`. 상수: Go `MaxCacheTTL` = `300 * time.Second`, Java `Client.MAX_CACHE_TTL_SECONDS` = `300`, TS `MAX_CACHE_TTL` = `300` |
| 꽉 찼을 때 | 만료된 항목을 지운 뒤에도 `MaxEntries` 이상이면 새 결정은 보관하지 않고 다음에 PDP에 다시 물음 |
| 캐시에서 준 결정 | `Source` = `cache` |
| 대상 키(무효화용) | 요청마다 세 키를 붙입니다: ① 주체 `"<subject.type>/<subject.id>"` ② 기기 `"device/<subject.properties.device_id>"` (주체 종류가 `device`면 ①과 같음) ③ 세션 `"session/<context.session_id>"` |

| 동작 | Go | Java | TS | 내용 |
|---|---|---|---|---|
| 대상 무효화 | `Invalidate(entityType, id) int` | `invalidate(String, String) int` | `invalidate(entityType, id): number` | `"<entityType>/<id>"`가 위 세 키 중 하나와 같은 결정을 모두 지우고 지운 수를 돌려줌. `entityType`은 `"session"`, 주체 종류(`"user"`, `"service"` 등), `"device"` |
| 전체 비우기 | `Flush()` | `flush()` | `flush()` | 캐시를 모두 지움(새 정책 리비전 등). 지금 PDP에 묻고 있는 결정도 캐시하지 않음 |
| 컨텍스트 리비전 기록 | `NoteContextRevision(entityType, id string, rev int64)` | `noteContextRevision(String, String, long)` | `noteContextRevision(entityType, id, rev: number)` | 대상의 최신 컨텍스트 리비전을 기록. 더 작은 값은 기존 값을 낮추지 않음. `Invalidate`보다 먼저 부름 |

자원(resource)은 무효화 키가 아닙니다. 특정 자원의 결정만 골라 지우는 기능은 없고, `Flush`로 전부 지워야 합니다.

### 2.5 늦게 온 허용 거절

PDP가 판단하는 사이에 그 요청에 해당하는 무효화가 오면, 그 답은 이미 낡은 컨텍스트로 내린 것일 수 있습니다. SDK는 다음처럼 처리합니다.

1. PDP에 묻기 전에 요청의 세 대상 키별 무효화 횟수와 전체 세대(`Flush`가 올림)를 기록합니다.
2. 답을 받은 뒤 그 값이 바뀌었거나, 결정의 `context.context_revisions`에 `NoteContextRevision`으로 기록한 값보다 작은 리비전이 있으면 "늦은 결정"으로 봅니다.
3. 늦은 결정은 캐시하지 않습니다.
4. 늦은 결정이 거부면 그대로 돌려줍니다.
5. 늦은 결정이 허용이면 한 번 더 묻습니다. 두 번째도 늦은 허용이면 쓰지 않고 거부로 바꿉니다.

두 번 늦은 허용을 바꾼 거부 결정:

| 필드 | 값 |
|---|---|
| `decision` | false |
| `Source` | 원래 결정의 값(`online`) |
| `context.decision_id` | 원래 결정의 값 |
| `context.reason_codes` | `POLICY_CONTEXT_INCOMPLETE` (Go 상수 이름 `DenyContextChanged`, Java `Model.POLICY_CONTEXT_INCOMPLETE`, TS `POLICY_CONTEXT_INCOMPLETE`) |
| `context.policy_revision` | 원래 결정의 값 |
| `context.result` | `deny` |
| `context.ttl` | 0 |

다건 호출에서는 늦은 허용을 한 건씩 단건으로 다시 묻습니다(언어별 차이는 7.2).

`NoteContextRevision`·무효화 횟수를 담는 표는 항목이 100000개를 넘으면 비웁니다(무효화 횟수 표를 비울 때는 전체 세대도 올려 진행 중인 결정은 모두 늦은 결정이 됩니다).

### 2.6 결정 결과의 Source

| 값 | 뜻 |
|---|---|
| `online` | PDP가 답한 결정 (두 번 늦은 허용을 바꾼 거부도 `online`) |
| `cache` | SDK 캐시에서 준 결정 |
| `offline` | failsafe로 SDK가 만든 결정 |

Go는 `Decision.Source`(JSON에는 나가지 않음), Java는 `Decision.source()`, TypeScript는 `Decision.source`입니다.

### 2.7 의무 집행 (Enforcer)

| 단계 | 동작 |
|---|---|
| 거부 결정 | 아무 처리기도 부르지 않고 "통과 안 됨"을 돌려줌. 사유는 비어 있음 |
| 허용 결정 | `context.obligations`를 순서대로 처리 |
| `Ignore`에 있는 종류 | 건너뜀(처리기보다 먼저 확인) |
| 처리기가 없는 종류 | 바로 멈추고 통과 안 됨. 사유 `DENY_OBLIGATION_UNSUPPORTED: obligation "<종류>" cannot be carried out here` |
| 처리기가 실패 | 바로 멈추고 통과 안 됨. 사유 `DENY_OBLIGATION_UNSUPPORTED: obligation "<종류>": <오류>` |
| 모두 성공 | 통과 |

주의:

- 앞서 성공한 처리기의 효과는 되돌리지 않습니다.
- 결정 객체 자체에 `DENY_OBLIGATION_UNSUPPORTED`를 넣지 않습니다. 사유는 반환값(Go `error`, Java `Result.reason()`, TS `reason`)에만 있습니다.
- `Handled()`/`handled()`는 처리기 종류와 `Ignore` 종류를 합친 목록으로, 결정 토큰 검증의 `Handled`/`handled`에 그대로 넣을 수 있습니다.

### 2.8 추가 인증 (StepUp)

`StepUp`(Go)·`Enforcer.stepUp`(Java)·`stepUp`(TS)은 결정의 `context.obligations`에서 처음 나오는 `type == "step_up"` 의무를 돌려줍니다. 주석은 "거부 결정의 step_up"이라 하지만 코드는 결정 값(허용·거부)을 보지 않습니다. `params`의 `acr_values`, `max_age`로 사용자를 다시 로그인시킨 뒤 같은 요청을 다시 묻습니다. SDK는 params 값을 해석하지 않습니다.

### 2.9 결정 토큰 검증 (dtoken)

결정 토큰은 JOSE `typ`이 `ztop-dt+jwt`인 compact JWS입니다. 다음을 **모두** 통과해야 F1 호출을 건너뛰고 쓸 수 있습니다. 하나라도 어긋나면 `Rejected`이며, 뜻은 "PDP에 다시 물음"입니다(거부가 아님).

| 순서 | 검사 | 실패 사유(`Rejected`) |
|---|---|---|
| 1 | compact JWS 3부분, base64url·JSON | `not a compact JWS (3 parts)`, (Java·TS) `malformed JWS`, (Go) `header: ...` 등 |
| 2 | 헤더 `typ` = `ztop-dt+jwt` | `typ <값>, want ztop-dt+jwt` |
| 3 | 헤더 `kid` 있음 | `no kid` |
| 4 | 서명 (허용 알고리즘, 같은 kid 키). 실패하면 키를 새로 받아(refresh) 한 번 더 | `signature: ...` (Go), `algorithm "<alg>" is not allowed`, `no key with kid "<kid>"`, `signature does not verify` 등 |
| 5 | `iss` = 기대 발급자 | `iss ..., want ...` |
| 6 | `aud` = 기대 대상(보호 자원) | `aud ..., want ...` |
| 7 | `sub` = 기대 주체, (설정 시) `ztop_idp` = 기대 IdP | `subject does not match` |
| 8 | `sid` = 기대 세션 (세션 없으면 둘 다 빈 값) | `session does not match` |
| 9 | `ztop_res.type`·`ztop_res.id` = 기대 자원 | `resource does not match` |
| 10 | `ztop_act` = 기대 동작 | `action does not match` |
| 11 | `exp`가 있고 `now <= exp + skew` | `expired` |
| 12 | `now + skew >= nbf` 그리고 `now + skew >= iat` | `not yet valid` |
| 13 | `cnf.x5t#S256`이 있고 제시 인증서 지문과 같음 | `cnf does not match the presenter certificate` |
| 14 | (설정 시) `policy_rev`가 기대 리비전보다 오래되지 않음 (`<tenant>:<set>@<n>` 형식, 세트가 다르면 오래된 것으로 봄) | `issued under an older policy revision` |
| 15 | `rev_gen >= 기대 폐기 세대` | `issued before the newest revocation generation` |
| 16 | (설정 시) `jti`가 폐기되지 않음 | `revoked` |
| 17 | (설정 시) `auth_time`이 있고 `now - auth_time <= max_age + skew` | `authentication older than max_age` |
| 18 | `obl`의 모든 의무 종류를 처리할 수 있음 | `obligation "<종류>" cannot be carried out here` |

- 시계 허용 오차(skew) 기본값은 30초입니다.
- 의무 params는 서명된 `ztop_obl`에서 꺼내 씁니다(Go `Claims.Obligations`).
- JWKS 출처(`JWKSSource`/`JwksSource`)는 받은 키 묶음을 보관하고, 모르는 kid로 다시 받기(refresh)는 최소 10초 간격으로만 합니다. 네트워크 오류면 보관한 키 묶음을 그대로 씁니다. 200이 아니면 오류입니다. 대칭 키(`kty: "oct"` 또는 `k`)가 든 JWKS는 오류로 거부합니다.
- 키 출처의 오류(네트워크, JWKS 형식)는 `Rejected`가 아닌 일반 오류로 나옵니다. 이것도 "PDP에 다시 물음"으로 처리하면 됩니다.

### 2.10 jws 허용 알고리즘

| 알고리즘 | 키 | 조건 |
|---|---|---|
| `ES256` | `kty: "EC"`, `crv: "P-256"` | 서명 길이 64바이트 (r‖s) |
| `ES384` | `kty: "EC"`, `crv: "P-384"` | 서명 길이 96바이트 |
| `EdDSA` | `kty: "OKP"`, `crv: "Ed25519"` | 공개 키 32바이트 |
| `RS256` | `kty: "RSA"` | 모듈러스 2048비트 이상, PKCS#1 v1.5 + SHA-256 |
| `PS256` | `kty: "RSA"` | 모듈러스 2048비트 이상, PSS + SHA-256 (소금 길이 32) |

`none`과 HMAC(`HS*`)을 포함해 위에 없는 알고리즘은 모두 거부합니다. 키 고르기: JWKS에서 `kid`가 비었거나 토큰 kid와 같고, `alg`가 비었거나 토큰 alg와 같은 **첫 키**를 씁니다.

### 2.11 집행 이벤트 보내기 (F3)

`Events`를 설정하면 `Evaluate`·`Evaluations`가 돌려준 판단마다(캐시·failsafe 판단 포함) CloudEvents 1.0 이벤트를 하나씩 큐에 넣고, 배경에서 묶어 보냅니다. 앱은 기다리지 않습니다. Go는 `Evaluate`가 오류를 돌려줄 때 이벤트를 만들지 않고, Java·TS는 예외가 나면 이벤트 코드까지 가지 않습니다.

| 항목 | 값 |
|---|---|
| 보내는 곳 | `POST <URL>/events/v1` (끝 `/` 지움), `Content-Type: application/cloudevents-batch+json`, 본문은 이벤트 배열 |
| 보내는 주기 | 1초마다, 또는 큐에 100건이 모이면 |
| 큐 크기 | 4096건. 차면 새 이벤트를 버리고 버린 수를 셈 |
| 한 번 보내기 시간 초과 | 5초 |
| 재시도 | 3번. 실패할 때마다 200ms, 400ms, 600ms 쉼. 3번 모두 실패하면 그 묶음을 버리고 버린 수를 셈 |
| 성공 기준 | HTTP 200 |
| 스풀(디스크 보관) | 없음 |
| `skipOnline` | true면 `Source`가 `online`인 결정은 보내지 않음(PDP가 같은 호스트의 PEP Agent라 Agent가 이미 보내는 경우) |

이벤트 필드:

| 필드 | 값 |
|---|---|
| `specversion` | `"1.0"` |
| `id` | UUIDv7 |
| `source` | `/ztop/<tenant>/pep-sdk/<pepId>` |
| `type` | `kr.ztop.enforcement.v1` |
| `time` | 지금(UTC) |
| `datacontenttype` | `application/json` |
| `dataschema` | `https://github.com/k-ztop/spec/blob/main/events/enforcement.v1.schema.json` |
| `tenantid` | 설정한 테넌트 |
| `sequence` | 1부터 올라가는 20자리 0 채움 문자열 |
| `pepid` | 설정한 PEP id |
| `subject` | `resource.id` |
| `decisionid` | `context.decision_id` (있을 때) |
| `sessionid` | 요청 `context.session_id` (문자열이고 비어 있지 않을 때) |
| `data.tenant_id` | 테넌트 |
| `data.actor` | `{type: subject.type, id: subject.id}` |
| `data.target` | `{type: resource.type, id: resource.id}` |
| `data.action` | `action.name` |
| `data.outcome` | 허용 `allow`, 거부 `deny` |
| `data.severity` | 허용 `info`, 거부 `low` |
| `data.reason_codes` | 결정의 사유 코드 |
| `data.pep_type` | 설정한 PepType (기본 `app`) |
| `data.obligations_applied` | 허용이면 결정의 의무 종류 목록, 거부면 빈 목록 |
| `data.result` | `enforced` |
| `data.mode` | `Source` 값 (`online`·`cache`·`offline`, 비었으면 `online`) |
| `data.n2sf_grade` | `resource.properties.n2sf_grade`가 `O`·`S`·`C`일 때만 |

주의: `obligations_applied`는 `Enforcer` 결과가 아니라 결정에 실린 의무 목록입니다. 이벤트는 `Enforce` 전에 만들어집니다.

### 2.12 로컬 명령 (F5, PEP Agent 로컬 명령 경로)

같은 호스트의 PEP Agent가 받은 F5 명령을 앱이 받아 자기 캐시를 비우는 경로입니다.

| 항목 | 값 |
|---|---|
| 폴링 | `GET <Agent>/pep/v1/local/commands?app=<앱>&caps=<reevaluate,+Ends>&wait=<초>`, 응답 `{"commands":[...]}` |
| `wait` | 기본 5초, 1초 미만이면 1초 (Agent는 최대 8초까지 잡음) |
| 폴링 요청 시간 초과 | `wait + 5`초 |
| 실패 시 | 2초 쉬고 다시 (Agent 재시작·아직 없음) |
| 답 | `POST <Agent>/pep/v1/local/commands/<command_id>/result`, 본문 `{"app","ok","error_code","detail","ended"}`, 시간 초과 5초 |
| 끝낼 때 | `DELETE <Agent>/pep/v1/local/apps/<앱>`, 시간 초과 2초 |
| 인증 | 로컬 토큰을 주면 모든 로컬 경로에 `Authorization: Bearer <토큰>` (설치된 Agent는 없으면 401) |
| 앱 이름 | 1~64자 |

명령별 처리(Go `HandleCommand`, Java `LocalCommands.handle`, TS `handleCommand`):

| 명령 `type` | 처리 | 답 |
|---|---|---|
| `reevaluate` | `params.context_revision` > 0이면 `NoteContextRevision(target_type, target_id, rev)` → `Invalidate(target_type, target_id)` → `OnReevaluate` 호출 | ok, `detail` = `dropped <n> cached decisions of <type>/<id>` |
| `revoke_session`, `block_subject`, `quarantine_device` | `Invalidate(target_type, target_id)` → `OnCommand`가 있으면 그 답 | `OnCommand`가 없으면 ok, `detail` = `cached decisions dropped` |
| `release_control` | **Go만** 처리: `OnCommand`가 있으면 그 답 | Go: `OnCommand`가 없으면 ok, `detail` = `no control kept here`. Java·TS: 아래 "그 밖" |
| 그 밖 | 처리 안 함 | `ok` false, `error_code` = `unsupported_capability`, `detail` = `the application does not take <type>` |

`caps`에는 항상 `reevaluate`가 들어가고, `Ends`(Java `ends`, TS `ends`)에 적은 이름이 덧붙습니다. Agent는 `caps`에 적은 명령만 넘깁니다.

---

## 3. 언어별 레퍼런스: Go

가져오기:

```go
import (
	"github.com/k-ztop/platform/runtime/pepsdk"
	"github.com/k-ztop/platform/runtime/pepsdk/dtoken"
	"github.com/k-ztop/platform/runtime/pepsdk/jws"
)
```

### 3.1 상수

```go
const (
	FailDeny  = "deny"
	FailAllow = "allow"
	FailCache = "cache"
)

const (
	DenyUnavailable = "DENY_PDP_UNAVAILABLE"
	AllowFailsafe   = "ALLOW_FAILSAFE"
	DenyObligation  = "DENY_OBLIGATION_UNSUPPORTED"
)

const MaxCacheTTL = 300 * time.Second

const DenyContextChanged = "POLICY_CONTEXT_INCOMPLETE"
```

| 이름 | 값 | 뜻 |
|---|---|---|
| `FailDeny` | `"deny"` | failsafe 거부 (기본) |
| `FailAllow` | `"allow"` | failsafe 허용 (C·S 자원은 거부) |
| `FailCache` | `"cache"` | failsafe 캐시 (2.3 주의) |
| `DenyUnavailable` | `"DENY_PDP_UNAVAILABLE"` | failsafe 거부 사유 |
| `AllowFailsafe` | `"ALLOW_FAILSAFE"` | failsafe 허용 사유 |
| `DenyObligation` | `"DENY_OBLIGATION_UNSUPPORTED"` | `Enforcer`가 의무를 수행하지 못함(오류 문자열 앞머리) |
| `MaxCacheTTL` | `300 * time.Second` | 캐시 보관 최대 시간 |
| `DenyContextChanged` | `"POLICY_CONTEXT_INCOMPLETE"` | 두 번 늦은 허용을 바꾼 거부의 사유 |

### 3.2 요청·결정 타입

#### Entity

```go
type Entity struct {
	Type       string         `json:"type"`
	ID         string         `json:"id"`
	Properties map[string]any `json:"properties,omitempty"`
}
```

AuthZEN 주체(subject) 또는 자원(resource)입니다.

| 필드 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `Type` | `string` | 예 | 종류 (예: `user`, `service`, `device`, `web_page`) |
| `ID` | `string` | 예 | 식별자 |
| `Properties` | `map[string]any` | 아니요 | 속성. 주체의 `device_id`(문자열)는 캐시 무효화 키, 자원의 `n2sf_grade`(문자열)는 failsafe·이벤트에 씀 |

#### Action

```go
type Action struct {
	Name       string         `json:"name"`
	Properties map[string]any `json:"properties,omitempty"`
}
```

| 필드 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `Name` | `string` | 예 | 동작 이름 (예: `read`) |
| `Properties` | `map[string]any` | 아니요 | 동작 속성 |

#### Request

```go
type Request struct {
	Subject  Entity         `json:"subject"`
	Resource Entity         `json:"resource"`
	Action   Action         `json:"action"`
	Context  map[string]any `json:"context,omitempty"`
}
```

| 필드 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `Subject` | `Entity` | 예 | 주체 |
| `Resource` | `Entity` | 예 | 자원 |
| `Action` | `Action` | 예 | 동작 |
| `Context` | `map[string]any` | 아니요 | K-ZTOP 키(`session_id`, `pep_id`, `time` 등). `session_id`(문자열)는 무효화 키, `time`은 캐시 키에서 뺌 |

#### Obligation

```go
type Obligation struct {
	Type   string         `json:"type"`
	Params map[string]any `json:"params,omitempty"`
}
```

obligation.v1입니다. `Type`은 의무 종류(예: `watermark`, `step_up`), `Params`는 의무별 값입니다.

#### DecisionContext

```go
type DecisionContext struct {
	DecisionID        string            `json:"decision_id,omitempty"`
	ReasonCodes       []string          `json:"reason_codes,omitempty"`
	Obligations       []Obligation      `json:"obligations,omitempty"`
	PolicyRevision    string            `json:"policy_revision,omitempty"`
	TTL               int               `json:"ttl"`
	DecisionToken     string            `json:"decision_token,omitempty"`
	Result            string            `json:"result,omitempty"`
	ContextSnapshotID string            `json:"context_snapshot_id,omitempty"`
	ContextRevisions  []ContextRevision `json:"context_revisions,omitempty"`
	Extra             map[string]json.RawMessage `json:"-"`
}
```

결정의 K-ZTOP 부분(decision_context.v1)입니다.

| 필드 | 타입 | 뜻 |
|---|---|---|
| `DecisionID` | `string` | 결정 id |
| `ReasonCodes` | `[]string` | 사유 코드 |
| `Obligations` | `[]Obligation` | 의무 |
| `PolicyRevision` | `string` | 정책 리비전 |
| `TTL` | `int` | 캐시해도 되는 초 (0 = 캐시 안 함) |
| `DecisionToken` | `string` | 결정 토큰 |
| `Result` | `string` | 네 상태 결과: `permit`, `permit_conditional`, `pending`, `deny`, `error` |
| `ContextSnapshotID` | `string` | 판단이 읽은 정책 컨텍스트(PIP) 스냅숏 id (PDP가 정책 컨텍스트를 읽을 때만) |
| `ContextRevisions` | `[]ContextRevision` | 판단이 읽은 대상별 컨텍스트 리비전 |
| `Extra` | `map[string]json.RawMessage` | SDK가 모르는 키(앞으로의 호환). 응답 파싱 시에만 채워짐, JSON으로는 내보내지 않음 |

주의: 응답 JSON이 위 타입과 맞지 않으면(예: `ttl`이 정수가 아님, `context_revisions[].revision`이 정수가 아님) 결정 전체를 해석하지 못한 것으로 보고 failsafe가 됩니다.

#### ContextRevision

```go
type ContextRevision struct {
	EntityType string `json:"entity_type"`
	EntityID   string `json:"entity_id"`
	Revision   int64  `json:"revision"`
}
```

판단이 읽은 대상 하나와 그 컨텍스트 리비전입니다.

#### Decision

```go
type Decision struct {
	Decision bool            `json:"decision"`
	Context  DecisionContext `json:"context"`
	Source   string          `json:"-"`
}
```

| 필드 | 타입 | 뜻 |
|---|---|---|
| `Decision` | `bool` | 허용(true)/거부(false) |
| `Context` | `DecisionContext` | K-ZTOP 결정 컨텍스트 |
| `Source` | `string` | `online`, `cache`, `offline` (2.6) |

#### func (Decision) Has

```go
func (d Decision) Has(reason string) bool
```

결정의 `ReasonCodes`에 `reason`이 있으면 true입니다.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `reason` | `string` | 예 | 찾을 사유 코드 |

반환: `bool`. 오류 없음.

#### ClientError

```go
type ClientError struct {
	Status int
	Body   string
}

func (e *ClientError) Error() string
```

PDP의 4xx 답입니다. 요청이 잘못된 것이므로 failsafe를 쓰지 않습니다. `Status`는 HTTP 상태 코드, `Body`는 응답 본문(앞뒤 공백 제거)입니다. `Error()`는 `PDP refused the request (<Status>): <Body>`를 돌려줍니다. 다건 호출에서는 `evaluations[<i>]: ...`로 감싸질 수 있으므로 `errors.As`로 꺼냅니다.

### 3.3 Config·Client

#### Config

```go
type Config struct {
	PDP        string
	HTTP       *http.Client
	Failsafe   string
	Timeout    time.Duration
	NoCache    bool
	MaxEntries int
	Events     *Events
}
```

| 필드 | 타입 | 필수 | 기본값 | 뜻 |
|---|---|---|---|---|
| `PDP` | `string` | 예 | - | 테넌트 PDP base URL 또는 로컬 PEP Agent (경로는 SDK가 붙임) |
| `HTTP` | `*http.Client` | 아니요 | `http.DefaultClient` | PEP 인증서(mTLS)가 든 클라이언트 |
| `Failsafe` | `string` | 아니요 | `FailDeny` (`""`일 때) | `deny`·`allow`·`cache` |
| `Timeout` | `time.Duration` | 아니요 | `time.Second` (0일 때) | PDP 호출 한 번당 시간 초과 |
| `NoCache` | `bool` | 아니요 | `false` | 결정 캐시 끄기 |
| `MaxEntries` | `int` | 아니요 | `10000` (0일 때) | 캐시 최대 항목 수 |
| `Events` | `*Events` | 아니요 | `nil` | 설정하면 판단마다 집행 이벤트(F3)를 보냄 |

#### func New

```go
func New(cfg Config) (*Client, error)
```

클라이언트를 만듭니다. `Events`가 있으면 그 이벤트 송신 고루틴을 시작합니다(`Events.HTTP`가 nil이면 `Config.HTTP`를 씀).

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `cfg` | `Config` | 예 | 설정 |

반환: `*Client` (여러 고루틴에서 동시에 써도 안전).

| 오류 (`error`, 문자열) | 언제 |
|---|---|
| `failsafe "<값>": want deny, allow or cache` | `Failsafe`가 빈 값·`deny`·`allow`·`cache`가 아님 (가장 먼저 검사) |
| `PDP URL is required` | `PDP`가 빈 값 |
| `events: URL, tenant and PEP id are required` | `Events`가 있는데 `URL`·`Tenant`·`PepID` 중 하나가 빈 값 |

#### type Client

```go
type Client struct { /* 비공개 필드 */ }
```

PEP와 PDP의 연결입니다. 동시에 써도 안전합니다.

#### func (*Client) Evaluate

```go
func (c *Client) Evaluate(ctx context.Context, req Request) (Decision, error)
```

단건 판단입니다. 캐시 → PDP(`POST <PDP>/access/v1/evaluation`) → failsafe 순으로 답합니다. 늦게 온 허용은 2.5대로 처리합니다.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `ctx` | `context.Context` | 예 | 취소·마감. 여기에 `Config.Timeout`이 더해짐 |
| `req` | `Request` | 예 | 판단 요청 |

반환: `Decision`. PDP를 쓸 수 없으면 오류가 아니라 failsafe 결정(`Source` = `offline`)을 돌려줍니다.

| 오류 | 언제 |
|---|---|
| `*ClientError` | PDP가 4xx로 답함 |
| `encoding/json` 오류 | 요청을 JSON으로 만들 수 없음(예: `Properties`에 함수·채널 값) |

주의: `ctx`가 취소되면 PDP 호출이 실패하므로 failsafe 결정이 나옵니다(오류가 아님).

#### func (*Client) Evaluations

```go
func (c *Client) Evaluations(ctx context.Context, reqs []Request) ([]Decision, error)
```

다건 판단(AuthZEN 1.0 7절, execute_all)을 PDP 호출 한 번(`POST <PDP>/access/v1/evaluations`)으로 합니다. 캐시에 있는 요청은 보내지 않습니다.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `ctx` | `context.Context` | 예 | 취소·마감 |
| `reqs` | `[]Request` | 예 | 판단 요청들 |

반환: `reqs`와 같은 길이·순서의 `[]Decision`. 모두 캐시에 있으면 PDP를 부르지 않습니다.

| 경우 | 동작 |
|---|---|
| PDP가 404·405 | 다건 경로가 없는 곳(PEP Agent)으로 보고 남은 요청을 한 건씩 `Evaluate`와 같은 방식으로 물음 |
| PDP 사용 불가, 또는 응답 개수가 보낸 개수와 다름 | 물은 요청 모두 failsafe 결정 |
| 항목 하나가 결정 모양이 아님 | 그 항목만 failsafe 결정 |
| 늦게 온 허용 | 그 요청만 단건으로 다시 물음. 다시 묻다 오류가 나면 두 번 늦은 허용처럼 `POLICY_CONTEXT_INCOMPLETE` 거부로 바꿈 |

| 오류 | 언제 |
|---|---|
| `*ClientError` | PDP가 404·405가 아닌 4xx로 답함 (결과 슬라이스는 nil) |
| `evaluations[<i>]: <오류>` | `i`번째 요청을 JSON으로 만들 수 없음, 또는 한 건씩 물을 때 그 요청이 4xx (`errors.As`로 `*ClientError`를 꺼낼 수 있음) |

#### func (*Client) NoteContextRevision

```go
func (c *Client) NoteContextRevision(entityType, id string, rev int64)
```

F5 `reevaluate` 명령의 `params.context_revision`처럼 대상의 최신 컨텍스트 리비전을 기록합니다. `Invalidate`보다 먼저 부릅니다. 이후 `ContextRevisions`가 이보다 오래된 리비전을 보이는 결정은 캐시하지 않고, 그런 허용은 한 번 더 묻습니다. 더 작은 값은 기존 값을 낮추지 않습니다.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `entityType` | `string` | 예 | 대상 종류 (`ContextRevision.EntityType`와 비교) |
| `id` | `string` | 예 | 대상 id |
| `rev` | `int64` | 예 | 리비전 |

반환 없음, 오류 없음.

#### func (*Client) Invalidate

```go
func (c *Client) Invalidate(entityType, id string) int
```

대상의 캐시 결정을 지웁니다(2.4). F5 `reevaluate`·`revoke_session`·`block_subject`·`restrict`나 CAEP 신호를 받았을 때 부릅니다. 지금 PDP에 묻고 있는 그 대상의 결정은 늦은 결정이 됩니다.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `entityType` | `string` | 예 | `"session"`, 주체 종류(`"user"`, `"service"` 등), `"device"` |
| `id` | `string` | 예 | 대상 id |

반환: 지운 캐시 항목 수(`int`). 오류 없음.

#### func (*Client) Flush

```go
func (c *Client) Flush()
```

캐시를 모두 지웁니다(새 정책 리비전). 지금 묻고 있는 결정도 캐시하지 않습니다. 반환·오류 없음.

#### func (*Client) SetFailsafe

```go
func (c *Client) SetFailsafe(mode string) error
```

failsafe 방식을 바꿉니다(F5 설정 변경).

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `mode` | `string` | 예 | `deny`·`allow`·`cache` |

| 오류 | 언제 |
|---|---|
| `failsafe "<값>"` | 세 값이 아님 (빈 값도 오류. `New`와 달리 기본값으로 바꾸지 않음) |

### 3.4 Enforcer·StepUp

#### ObligationHandler

```go
type ObligationHandler func(ctx context.Context, o Obligation) error
```

허용된 요청의 의무 하나를 수행합니다. 오류를 돌려주면 수행하지 못한 것이고 요청은 거부됩니다.

#### Enforcer

```go
type Enforcer struct {
	Handlers map[string]ObligationHandler
	Ignore   []string
}
```

| 필드 | 타입 | 필수 | 기본값 | 뜻 |
|---|---|---|---|---|
| `Handlers` | `map[string]ObligationHandler` | 아니요 | nil (처리기 없음) | 의무 종류 → 처리기 |
| `Ignore` | `[]string` | 아니요 | nil | 이 PEP가 건너뛰어도 되는 의무 종류 (예: 다른 곳에서 처리하는 `notify`) |

#### func (*Enforcer) Handled

```go
func (e *Enforcer) Handled() []string
```

`Handlers`의 종류와 `Ignore`를 합친 목록입니다(`dtoken.Expect.Handled`에 넣음). 순서는 정해져 있지 않습니다(맵 순회). 오류 없음.

#### func (*Enforcer) Enforce

```go
func (e *Enforcer) Enforce(ctx context.Context, d Decision) (bool, error)
```

허용 결정의 의무를 수행하고 요청을 통과시켜도 되는지 알려 줍니다(2.7).

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `ctx` | `context.Context` | 예 | 처리기에 그대로 넘김 |
| `d` | `Decision` | 예 | 결정 |

| 반환 | 뜻 |
|---|---|
| `true, nil` | 허용이고 모든 의무를 수행함 → 통과 |
| `false, nil` | 거부 결정 (처리기를 부르지 않음) |
| `false, error` | 허용이지만 쓰지 않음. 오류 문자열은 `DENY_OBLIGATION_UNSUPPORTED: obligation "<종류>" cannot be carried out here` 또는 `DENY_OBLIGATION_UNSUPPORTED: obligation "<종류>": <처리기 오류>` (처리기 오류는 `%w`로 감쌈) |

#### func StepUp

```go
func StepUp(d Decision) (Obligation, bool)
```

결정의 첫 `step_up` 의무를 돌려줍니다(2.8). 없으면 `Obligation{}`, `false`입니다.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `d` | `Decision` | 예 | 결정 |

### 3.5 Events (F3)

#### Events

```go
type Events struct {
	URL        string
	Tenant     string
	PepID      string
	PepType    string
	HTTP       *http.Client
	SkipOnline bool
	// 비공개 필드
}
```

| 필드 | 타입 | 필수 | 기본값 | 뜻 |
|---|---|---|---|---|
| `URL` | `string` | 예 | - | 테넌트 ztop-events base URL (`/events/v1`은 SDK가 붙임) |
| `Tenant` | `string` | 예 | - | 테넌트 id (`tenantid`, `data.tenant_id`) |
| `PepID` | `string` | 예 | - | 등록된 PEP id (`pepid`) |
| `PepType` | `string` | 아니요 | `"app"` | pep.v1 PepType |
| `HTTP` | `*http.Client` | 아니요 | `Config.HTTP` (nil일 때) | PEP 인증서(mTLS)가 든 클라이언트 |
| `SkipOnline` | `bool` | 아니요 | `false` | PDP가 답한 결정(`online`)은 보내지 않음 |

주의:

- `Events`는 `Config.Events`로 `New`에 넘겨야 시작됩니다. 따로 시작하는 공개 함수는 없습니다.
- 송신 고루틴은 멈추는 함수가 없습니다(프로세스가 끝날 때까지 돎).
- 구조체를 복사하지 말고 포인터로 씁니다(내부에 `sync.Once`, 원자 카운터가 있음).

#### func (*Events) Dropped

```go
func (e *Events) Dropped() uint64
```

보내지 못하고 버린 이벤트 수입니다(큐가 참, 3번 실패, JSON 직렬화 실패).

#### func (*Events) Flush

```go
func (e *Events) Flush(ctx context.Context)
```

지금 큐에 있는 이벤트를 보내고 끝날 때까지(또는 `ctx`가 끝날 때까지) 기다립니다. 앱 종료 전에 부릅니다. `New`로 시작하지 않은 `Events`면 바로 돌아옵니다. 반환·오류 없음.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `ctx` | `context.Context` | 예 | 최대 대기 |

### 3.6 로컬 명령 (F5)

#### Command

```go
type Command struct {
	ID              string         `json:"command_id"`
	Type            string         `json:"type"`
	TargetType      string         `json:"target_type"`
	TargetID        string         `json:"target_id"`
	ControlID       string         `json:"control_id,omitempty"`
	ControlRevision int64          `json:"control_revision,omitempty"`
	EffectExpiresAt time.Time      `json:"effect_expires_at,omitzero"`
	ExpiresAt       time.Time      `json:"expires_at,omitzero"`
	Params          map[string]any `json:"params,omitempty"`
}
```

| 필드 | 타입 | 뜻 |
|---|---|---|
| `ID` | `string` | 명령 id (`command_id`) |
| `Type` | `string` | `reevaluate`, `revoke_session`, `block_subject`, `quarantine_device`, `release_control` 등 |
| `TargetType` | `string` | 대상 종류 |
| `TargetID` | `string` | 대상 id |
| `ControlID` | `string` | 통제 id |
| `ControlRevision` | `int64` | 유효한 통제의 리비전 (자기 통제를 따로 두는 앱용) |
| `EffectExpiresAt` | `time.Time` | 통제 효력이 끝나는 시각 (예: 그때까지 `block_subject`) |
| `ExpiresAt` | `time.Time` | 명령 만료 시각 |
| `Params` | `map[string]any` | 명령 params (`context_revision` 등) |

#### func (Command) ContextRevision

```go
func (c Command) ContextRevision() int64
```

`reevaluate` 명령의 `params.context_revision`입니다. 값이 `float64` 또는 `json.Number`일 때만 읽고, 없으면 0입니다.

#### CommandResult

```go
type CommandResult struct {
	OK        bool
	ErrorCode string
	Detail    string
	Ended     int
}
```

| 필드 | 타입 | 뜻 |
|---|---|---|
| `OK` | `bool` | 성공 여부 |
| `ErrorCode` | `string` | pep_ack.v1 `error_code` (예: `unknown_session`) |
| `Detail` | `string` | 설명 |
| `Ended` | `int` | 앱이 끝낸 세션 수 |

#### ListenConfig

```go
type ListenConfig struct {
	Agent        string
	App          string
	HTTP         *http.Client
	OnReevaluate func(ctx context.Context, cmd Command)
	Ends         []string
	OnCommand    func(ctx context.Context, cmd Command) CommandResult
	Wait         time.Duration
	LocalToken   string
}
```

| 필드 | 타입 | 필수 | 기본값 | 뜻 |
|---|---|---|---|---|
| `Agent` | `string` | 예 | - | PEP Agent 루프백 base URL (예: `http://127.0.0.1:8280`, PDP로 Agent를 쓰면 같은 값) |
| `App` | `string` | 예 | - | Agent에 알리는 앱 이름 (1~64자) |
| `HTTP` | `*http.Client` | 아니요 | `http.DefaultClient` | Agent 호출용 |
| `OnReevaluate` | `func(context.Context, Command)` | 아니요 | nil | 캐시를 지우고 리비전을 기록한 뒤 부름. 긴 연결을 다시 판단하는 곳 |
| `Ends` | `[]string` | 아니요 | nil | 받을 세션 종료 명령(`revoke_session`, `block_subject`, `quarantine_device`), 자기 통제를 두는 앱은 `release_control`도 |
| `OnCommand` | `func(context.Context, Command) CommandResult` | 아니요 | nil | `Ends` 명령을 처리하고 답함 |
| `Wait` | `time.Duration` | 아니요 | 5초 (0일 때), 1초 미만이면 1초 | 긴 폴링 시간 (초 단위로 잘려 보냄) |
| `LocalToken` | `string` | 아니요 | `""` (보내지 않음) | Agent 로컬 앱 비밀 값. 로컬 경로에 `Authorization: Bearer`로 보냄 |

#### func (*Client) Listen

```go
func (c *Client) Listen(ctx context.Context, cfg ListenConfig) error
```

`ctx`가 끝날 때까지 PEP Agent에서 F5 명령을 받습니다(2.12). 블록하므로 고루틴으로 돌립니다. 명령은 하나씩 차례로 처리하고 답합니다. `ctx`가 끝나면 Agent에 떠남을 알리고(`DELETE`) `ctx.Err()`를 돌려줍니다.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `ctx` | `context.Context` | 예 | 끝낼 때 취소 |
| `cfg` | `ListenConfig` | 예 | 설정 |

| 오류 | 언제 |
|---|---|
| `listen: agent URL and app name (1-64 characters) are required` | `Agent`·`App`이 빈 값이거나 `App`이 64자 초과 (바로 돌아옴) |
| `ctx.Err()` | 정상 종료 |

주의: Agent 연결 실패·200 아님·JSON 오류는 2초 쉬고 다시 시도하며 오류로 돌려주지 않습니다. 콜백에서 난 panic은 SDK가 잡지 않습니다.

#### func (*Client) HandleCommand

```go
func (c *Client) HandleCommand(ctx context.Context, cfg ListenConfig, cmd Command) CommandResult
```

명령 하나를 `Listen`과 같은 방식으로 처리하고 답을 돌려줍니다(명령을 다른 길로 받는 앱용). 처리 규칙은 2.12 표입니다.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `ctx` | `context.Context` | 예 | 콜백에 넘김 |
| `cfg` | `ListenConfig` | 예 | `OnReevaluate`·`OnCommand`만 씀 |
| `cmd` | `Command` | 예 | 명령 |

반환: `CommandResult`. 오류 없음.

### 3.7 패키지 dtoken

#### 상수 Type

```go
const Type = "ztop-dt+jwt"
```

결정 토큰의 JOSE `typ`입니다.

#### Expect

```go
type Expect struct {
	Issuer     string
	Audience   string
	Subject    string
	SubjectIdP string
	Session    string
	ResType    string
	ResID      string
	Action     string
	CertThumb  string
	PolicyRev  string
	RevGen     int64
	Revoked    func(jti string) bool
	Handled    []string
	MaxAuthAge time.Duration
	Now        time.Time
	Skew       time.Duration
}
```

받는 쪽이 앞의 요청에 대해 아는 것입니다. 정한 필드는 모두 토큰과 맞아야 합니다.

| 필드 | 타입 | 필수 | 기본값·빈 값의 뜻 | 비교 대상 |
|---|---|---|---|---|
| `Issuer` | `string` | 예 | - | `iss` (테넌트 PDP) |
| `Audience` | `string` | 예 | - | `aud` (보호 자원, `resource.id`) |
| `Subject` | `string` | 예 | - | `sub` |
| `SubjectIdP` | `string` | 아니요 | `""` = 검사 안 함 | `ztop_idp` |
| `Session` | `string` | 아니요 | `""` = 요청에 세션 없음 (토큰 `sid`도 비어야 함) | `sid` |
| `ResType` | `string` | 예 | - | `ztop_res.type` |
| `ResID` | `string` | 예 | - | `ztop_res.id` |
| `Action` | `string` | 예 | - | `ztop_act` |
| `CertThumb` | `string` | 예 | - | `cnf.x5t#S256` (제시자 mTLS 인증서의 SHA-256 지문, base64url) |
| `PolicyRev` | `string` | 아니요 | `""` = 검사 안 함 | `policy_rev` |
| `RevGen` | `int64` | 아니요 | 0 | `rev_gen` (이보다 작으면 거부) |
| `Revoked` | `func(jti string) bool` | 아니요 | nil = 검사 안 함 | `jti` |
| `Handled` | `[]string` | 아니요 | nil = 의무가 있는 토큰은 모두 거부 | `obl` |
| `MaxAuthAge` | `time.Duration` | 아니요 | 0 = 검사 안 함 | `auth_time` |
| `Now` | `time.Time` | 아니요 | zero = `time.Now()` | `exp`·`nbf`·`iat` |
| `Skew` | `time.Duration` | 아니요 | 0 = 30초 | 시계 허용 오차 |

#### Claims

```go
type Claims struct {
	Iss         string       `json:"iss"`
	Sub         string       `json:"sub"`
	IdP         string       `json:"ztop_idp"`
	Sid         string       `json:"sid"`
	Aud         string       `json:"aud"`
	Res         Entity       `json:"ztop_res"`
	Act         string       `json:"ztop_act"`
	Acr         string       `json:"acr"`
	Amr         []string     `json:"amr"`
	AuthTime    int64        `json:"auth_time"`
	DecisionID  string       `json:"decision_id"`
	PolicyRev   string       `json:"policy_rev"`
	RevGen      int64        `json:"rev_gen"`
	Obl         []string     `json:"obl"`
	Obligations []Obligation `json:"ztop_obl"`
	Iat         int64        `json:"iat"`
	Nbf         int64        `json:"nbf"`
	Exp         int64        `json:"exp"`
	Jti         string       `json:"jti"`
	Cnf         struct {
		X5t string `json:"x5t#S256"`
	} `json:"cnf"`
}
```

검증 프로파일이 읽는 클레임(decision_token_claims.v1)입니다. 의무를 수행할 때는 서명되지 않은 헤더가 아니라 `Obligations`(`ztop_obl`)의 params를 씁니다. 클레임 JSON 타입이 맞지 않으면(예: `aud`가 배열) `claims: ...` 사유로 `Rejected`입니다.

#### Obligation, Entity

```go
type Obligation struct {
	Type   string         `json:"type"`
	Params map[string]any `json:"params,omitempty"`
}

type Entity struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}
```

`pepsdk.Obligation`·`pepsdk.Entity`와 모양은 비슷하지만 다른 타입입니다(`dtoken.Entity`에는 `Properties`가 없음).

#### Rejected

```go
type Rejected struct{ Reason string }

func (e *Rejected) Error() string
```

토큰을 쓸 수 없는 이유입니다. 받는 쪽은 PDP에 다시 묻습니다. `Error()`는 `decision token not usable: <Reason>`입니다.

#### KeySource

```go
type KeySource interface {
	Keys(ctx context.Context, kid string, refresh bool) (jws.JWKS, error)
}
```

테넌트 PDP의 검증 키를 줍니다. `kid`가 든 JWK 묶음을 돌려주고, `refresh`가 true면 새 사본을 요청합니다(모르는 kid).

#### func Verify

```go
func Verify(ctx context.Context, token string, keys KeySource, want Expect) (*Claims, error)
```

검증 프로파일 전체(2.9)를 적용하고, 써도 되면 클레임을 돌려줍니다.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `ctx` | `context.Context` | 예 | 키 출처에 넘김 |
| `token` | `string` | 예 | compact JWS 결정 토큰 |
| `keys` | `KeySource` | 예 | 검증 키 출처 (보통 `*JWKSSource`) |
| `want` | `Expect` | 예 | 기대 값 |

| 반환·오류 | 언제 |
|---|---|
| `*Claims, nil` | 모든 검사 통과 |
| `*Rejected` | 검사 하나라도 실패 (서명 첫 시도가 실패하면 `refresh=true`로 키를 다시 받아 한 번 더 시도한 뒤) |
| 키 출처 오류 (그대로) | `keys.Keys`가 오류를 돌려줌 (예: `JWKS status <n>`) |

#### JWKSSource

```go
type JWKSSource struct {
	URL        string
	HTTP       *http.Client
	MinRefresh time.Duration
	// 비공개 필드
}

func (s *JWKSSource) Keys(ctx context.Context, _ string, refresh bool) (jws.JWKS, error)
```

테넌트 JWKS(`GET <발급자 base>/.well-known/jwks.json`)를 읽어 보관하는 `KeySource`입니다.

| 필드 | 타입 | 필수 | 기본값 | 뜻 |
|---|---|---|---|---|
| `URL` | `string` | 예 | - | JWKS 전체 URL (그대로 GET) |
| `HTTP` | `*http.Client` | 아니요 | `http.DefaultClient` | 호출용 |
| `MinRefresh` | `time.Duration` | 아니요 | 10초 (0일 때) | 다시 받기 최소 간격 |

`Keys` 동작: 받은 적이 있고 `refresh`가 false이거나 마지막으로 받은 지 `MinRefresh`가 안 됐으면 보관본을 돌려줍니다. 그 밖에는 GET합니다(자체 시간 초과는 없고 `ctx`를 따름).

| 오류 | 언제 |
|---|---|
| 요청 생성·네트워크 오류 | 보관본이 없을 때만 (있으면 보관본을 돌려줌) |
| `JWKS status <n>` | 200이 아님 (보관본이 있어도 오류) |
| JSON 오류 | 본문이 JWKS JSON이 아님 (1 MiB까지만 읽음) |
| `JWKS holds a symmetric key` | 키에 `k`가 있거나 `kty`가 `oct` |

포인터(`*JWKSSource`)로 씁니다. 동시에 써도 안전합니다(뮤텍스).

### 3.8 패키지 jws

#### JWK, JWKS, JWS

```go
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	K   string `json:"k,omitempty"`
}

type JWKS struct {
	Keys []JWK `json:"keys"`
}

type JWS struct {
	Header    map[string]any
	Payload   []byte
	Signed    []byte
	Signature []byte
}
```

| 타입 | 뜻 |
|---|---|
| `JWK` | 공개 JSON Web Key (RFC 7517). `K`는 대칭 키로, JWKS에 있으면 안 됨 |
| `JWKS` | JWK Set |
| `JWS` | 파싱한 compact JWS. `Signed`는 `header.payload` 바이트, `Signature`는 디코딩한 서명 |

#### func ParseJWS

```go
func ParseJWS(s string) (*JWS, error)
```

compact JWS를 나눕니다. 서명은 검증하지 않습니다.

| 오류 | 언제 |
|---|---|
| `not a compact JWS (3 parts)` | `.`으로 나눈 부분이 3개가 아님 |
| `header: ...` | 헤더 base64url·JSON 오류 |
| `payload: ...` | 페이로드 base64url 오류 |
| `signature: ...` | 서명 base64url 오류 |

#### func (*JWS) Alg, Kid

```go
func (j *JWS) Alg() string
func (j *JWS) Kid() string
```

헤더의 `alg`, `kid` 문자열입니다(없거나 문자열이 아니면 `""`).

#### var AllowedAlgs

```go
var AllowedAlgs = map[string]bool{"ES256": true, "ES384": true, "EdDSA": true, "RS256": true, "PS256": true}
```

허용 알고리즘 목록입니다. 패키지 변수라 바꿀 수는 있지만, 다른 알고리즘을 넣어도 서명 검증 코드가 없어 `algorithm "<alg>"` 오류가 납니다. 바꾸지 마십시오.

#### func (*JWS) Verify

```go
func (j *JWS) Verify(set JWKS) error
```

같은 kid의 키로 서명을 검사합니다(2.10).

| 오류 | 언제 |
|---|---|
| `algorithm "<alg>" is not allowed` | 허용 목록 밖 |
| `no key with kid "<kid>"` | 맞는 키 없음 |
| `JWK.Public` 오류 | 고른 키를 공개 키로 바꿀 수 없음 |
| `key type does not match alg` | 키 종류와 알고리즘이 안 맞음 |
| `bad ECDSA signature length` | ECDSA 서명 길이가 틀림 |
| `signature does not verify` 또는 `crypto/rsa` 오류 | 서명 불일치 |

#### func (JWK) Public

```go
func (k JWK) Public() (crypto.PublicKey, error)
```

JWK를 Go 공개 키(`*ecdsa.PublicKey`, `ed25519.PublicKey`, `*rsa.PublicKey`)로 바꿉니다.

| 오류 | 언제 |
|---|---|
| `curve "<crv>"` | EC가 P-256·P-384가 아니거나 OKP가 Ed25519가 아님 |
| `bad EC key`, `bad EC key: ...` | 좌표 길이·값 오류 |
| `bad Ed25519 key` | 길이 오류 |
| `bad or short RSA key` | 디코딩 오류이거나 2048비트 미만 |
| `symmetric key in a JWKS` | `kty`가 `oct` |
| `kty "<kty>"` | 모르는 키 종류 |

---

## 4. 언어별 레퍼런스: Java

패키지는 `kr.ztop.pepsdk`입니다. 요청·결정 타입은 `Model`의 중첩 타입입니다.

```java
import kr.ztop.pepsdk.Client;
import kr.ztop.pepsdk.DecisionToken;
import kr.ztop.pepsdk.Enforcer;
import kr.ztop.pepsdk.Events;
import kr.ztop.pepsdk.LocalCommands;
import kr.ztop.pepsdk.Model.Action;
import kr.ztop.pepsdk.Model.ClientError;
import kr.ztop.pepsdk.Model.Decision;
import kr.ztop.pepsdk.Model.Entity;
import kr.ztop.pepsdk.Model.Failsafe;
import kr.ztop.pepsdk.Model.Obligation;
import kr.ztop.pepsdk.Model.Request;
```

### 4.1 Model

```java
public final class Model
```

AuthZEN 요청·결정 타입을 담는 클래스입니다. 인스턴스를 만들 수 없습니다.

#### 상수

```java
public static final String DENY_PDP_UNAVAILABLE = "DENY_PDP_UNAVAILABLE";
public static final String ALLOW_FAILSAFE = "ALLOW_FAILSAFE";
public static final String POLICY_CONTEXT_INCOMPLETE = "POLICY_CONTEXT_INCOMPLETE";
public static final String DENY_OBLIGATION_UNSUPPORTED = "DENY_OBLIGATION_UNSUPPORTED";
```

| 이름 | 뜻 |
|---|---|
| `DENY_PDP_UNAVAILABLE` | failsafe 거부 사유 |
| `ALLOW_FAILSAFE` | failsafe 허용 사유 |
| `POLICY_CONTEXT_INCOMPLETE` | 두 번 늦은 허용을 바꾼 거부의 사유 |
| `DENY_OBLIGATION_UNSUPPORTED` | `Enforcer`가 의무를 수행하지 못함(사유 문자열 앞머리) |

#### enum Model.Failsafe

```java
public enum Failsafe {
    DENY, ALLOW, CACHE;
    public static Failsafe of(String s)
}
```

failsafe 방식입니다. `of`는 `"deny"`·`"allow"`·`"cache"`를 읽습니다.

| 예외 | 언제 |
|---|---|
| `IllegalArgumentException` (`failsafe <s>: want deny, allow or cache`) | 세 값이 아님 |
| `NullPointerException` | `s`가 null (문자열 switch) |

#### record Model.Entity

```java
public record Entity(String type, String id, Map<String, Object> properties) implements Json.Jsonable {
    public Entity(String type, String id)
    public Object toJson()
}
```

| 구성 요소 | 타입 | 필수 | 기본값 | 뜻 |
|---|---|---|---|---|
| `type` | `String` | 예 | - | 종류 |
| `id` | `String` | 예 | - | 식별자 |
| `properties` | `Map<String, Object>` | 아니요 | 2인자 생성자는 `Map.of()` | 속성 (비었거나 null이면 JSON에서 뺌) |

`toJson()`은 SDK 내부 JSON 직렬화용입니다(`Json`·`Json.Jsonable`은 패키지 전용이라 앱에서 쓸 일은 없습니다).

#### record Model.Action

```java
public record Action(String name, Map<String, Object> properties) implements Json.Jsonable {
    public Action(String name)
    public Object toJson()
}
```

| 구성 요소 | 타입 | 필수 | 기본값 | 뜻 |
|---|---|---|---|---|
| `name` | `String` | 예 | - | 동작 이름 |
| `properties` | `Map<String, Object>` | 아니요 | 1인자 생성자는 `Map.of()` | 동작 속성 |

#### record Model.Request

```java
public record Request(Entity subject, Entity resource, Action action, Map<String, Object> context) implements Json.Jsonable {
    public Object toJson()
}
```

| 구성 요소 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `subject` | `Entity` | 예 | 주체 |
| `resource` | `Entity` | 예 | 자원 |
| `action` | `Action` | 예 | 동작 |
| `context` | `Map<String, Object>` | 아니요 (null 가능) | K-ZTOP 키(`session_id`, `pep_id`, `time` 등) |

주의: SDK의 JSON 직렬화는 `Map`, `List`, `String`, `Boolean`, `Number`, null, SDK 레코드만 구조대로 씁니다. 그 밖의 값(예: `Set`, 배열, `Instant`)은 `toString()` 문자열이 됩니다. 값이 null인 맵 항목은 JSON에서 뺍니다.

#### record Model.Obligation

```java
public record Obligation(String type, Map<String, Object> params)
```

obligation.v1입니다. 결정에서 꺼낼 때 `params`가 없으면 `Map.of()`입니다.

#### record Model.Decision

```java
public record Decision(boolean decision, Map<String, Object> context, String source) {
    public long ttl()
    public List<String> reasonCodes()
    public boolean has(String reason)
    public List<Obligation> obligations()
    public String policyRevision()
    public String decisionToken()
}
```

AuthZEN 결정입니다. `context`는 받은 decision_context.v1 그대로(모르는 키 포함)이고, `source`는 `online`·`cache`·`offline`입니다.

| 메서드 | 반환 | 뜻 |
|---|---|---|
| `decision()` | `boolean` | 허용/거부 |
| `context()` | `Map<String, Object>` | 결정 컨텍스트 원본 (`decision_id`, `result`, `context_revisions` 등은 여기서 꺼냄) |
| `source()` | `String` | 출처 |
| `ttl()` | `long` | `context.ttl`이 숫자면 그 값, 아니면 0 |
| `reasonCodes()` | `List<String>` | `context.reason_codes` (각 값을 `String.valueOf`) |
| `has(String reason)` | `boolean` | 사유 코드가 있는지 |
| `obligations()` | `List<Obligation>` | `context.obligations` 중 `type`이 문자열인 것 |
| `policyRevision()` | `String` | `context.policy_revision` (없으면 `""`) |
| `decisionToken()` | `String` | `context.decision_token` (없으면 `""`) |

주의: `decision_id`, `result` 전용 접근자는 없습니다. `d.context().get("decision_id")`처럼 꺼냅니다. 직접 만든 `Decision`의 `context`가 null이면 접근자들이 `NullPointerException`을 냅니다.

#### class Model.ClientError

```java
public static final class ClientError extends Exception {
    public ClientError(int status, String body)
    public int status()
}
```

PDP의 4xx 답입니다(검사 예외). 메시지는 `PDP refused the request (<status>): <body>`입니다. 본문만 따로 꺼내는 접근자는 없고 `getMessage()`에 들어 있습니다.

### 4.2 Client

```java
public final class Client
```

PEP와 PDP의 연결입니다. 스레드 안전합니다.

#### record Client.Config

```java
public record Config(String pdp, HttpClient http, Failsafe failsafe, Duration timeout, boolean noCache, int maxEntries) {
    public static Config of(String pdp, HttpClient http)
    public Config withFailsafe(Failsafe f)
    public Config withTimeout(Duration t)
    public Config withNoCache(boolean n)
}
```

| 구성 요소 | 타입 | 필수 | `of`의 기본값 | 생성자에서 null·0일 때 | 뜻 |
|---|---|---|---|---|---|
| `pdp` | `String` | 예 | - | 예외 | PDP base URL (끝 `/` 지움) |
| `http` | `HttpClient` | 아니요 | 넘긴 값 | `HttpClient.newHttpClient()` | mTLS `SSLContext`가 든 클라이언트 |
| `failsafe` | `Failsafe` | 아니요 | `Failsafe.DENY` | `DENY` | failsafe 방식 |
| `timeout` | `Duration` | 아니요 | `Duration.ofSeconds(1)` | 1초 | 호출당 시간 초과 (`HttpRequest.timeout`) |
| `noCache` | `boolean` | 아니요 | `false` | - | 캐시 끄기 |
| `maxEntries` | `int` | 아니요 | `10000` | 0 이하면 10000 | 캐시 최대 항목 |

| 메서드 | 뜻 |
|---|---|
| `of(pdp, http)` | 기본값(deny, 1초, 캐시 켬, 10000)으로 만듦 |
| `withFailsafe(f)` | failsafe만 바꾼 새 `Config` |
| `withTimeout(t)` | 시간 초과만 바꾼 새 `Config` |
| `withNoCache(n)` | 캐시 끄기만 바꾼 새 `Config` |

`maxEntries`를 바꾸는 `with` 메서드는 없습니다. 레코드 생성자 `new Client.Config(pdp, http, failsafe, timeout, noCache, maxEntries)`를 씁니다.

#### 생성자

```java
public Client(Config cfg)
public Client(Config cfg, Events events)
```

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `cfg` | `Config` | 예 | 설정 |
| `events` | `Events` | 아니요 (null 가능) | 판단마다 집행 이벤트(F3)를 보냄 |

| 예외 | 언제 |
|---|---|
| `IllegalArgumentException` (`PDP URL is required`) | `pdp`가 null 또는 빈 값 |

주의: Go와 달리 `Events`의 HTTP 클라이언트는 `Client`의 것을 물려받지 않습니다(4.4).

#### evaluate

```java
public Decision evaluate(Request req) throws ClientError
```

단건 판단입니다. 캐시 → PDP → failsafe 순입니다.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `req` | `Request` | 예 | 판단 요청 |

반환: `Decision`. PDP 사용 불가(`IOException`, `RuntimeException`, 5xx, 시간 초과, 결정 아님)면 failsafe 결정(`offline`)입니다. 스레드가 인터럽트되면 인터럽트 플래그를 다시 세우고 failsafe 결정을 돌려줍니다.

| 예외 | 언제 |
|---|---|
| `Model.ClientError` | PDP가 4xx |

#### evaluations

```java
public List<Decision> evaluations(List<Request> reqs) throws ClientError
```

다건 판단입니다(동작은 Go `Evaluations`와 같음, 3.3).

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `reqs` | `List<Request>` | 예 | 판단 요청들 |

반환: 같은 길이·순서의 바꿀 수 없는 `List<Decision>`.

| 예외 | 언제 |
|---|---|
| `Model.ClientError` | PDP가 404·405가 아닌 4xx. 또는 404·405로 한 건씩 물을 때, 또는 늦은 허용을 단건으로 다시 물을 때 그 요청이 4xx (Go와 다름, 7.2) |

#### noteContextRevision

```java
public void noteContextRevision(String entityType, String id, long rev)
```

Go `NoteContextRevision`과 같습니다(3.3). 반환·예외 없음.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `entityType` | `String` | 예 | 대상 종류 |
| `id` | `String` | 예 | 대상 id |
| `rev` | `long` | 예 | 리비전 |

주의: 결정의 `context_revisions` 항목에 숫자 `revision`이 없으면 Java는 그 결정을 "최신이라 믿을 수 없음"(늦은 결정)으로 봅니다.

#### invalidate

```java
public int invalidate(String entityType, String id)
```

대상의 캐시 결정을 지우고 지운 수를 돌려줍니다(2.4).

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `entityType` | `String` | 예 | `"session"`, 주체 종류, `"device"` |
| `id` | `String` | 예 | 대상 id |

#### flush

```java
public void flush()
```

캐시를 모두 지웁니다.

#### setFailsafe

```java
public void setFailsafe(Failsafe f)
```

failsafe 방식을 바꿉니다. 값 검사는 없습니다(null이면 `ALLOW`가 아니므로 거부처럼 동작).

#### 상수 MAX_CACHE_TTL_SECONDS

```java
public static final long MAX_CACHE_TTL_SECONDS = 300;
```

캐시 보관 최대 초입니다.

### 4.3 Enforcer

```java
public final class Enforcer {
    @FunctionalInterface
    public interface Handler {
        void handle(Obligation o) throws Exception;
    }
    public record Result(boolean ok, String reason) { }
    public Enforcer(Map<String, Handler> handlers, Set<String> ignore)
    public List<String> handled()
    public Result enforce(Decision d)
    public static Optional<Obligation> stepUp(Decision d)
}
```

#### Enforcer.Handler

의무 하나를 수행합니다. 예외를 던지면 수행하지 못한 것이고 요청은 거부됩니다.

#### Enforcer.Result

| 구성 요소 | 타입 | 뜻 |
|---|---|---|
| `ok` | `boolean` | 통과 여부 |
| `reason` | `String` | 허용을 쓰지 않은 이유. 통과·거부 결정이면 `""` |

#### 생성자

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `handlers` | `Map<String, Handler>` | 예 (빈 맵 가능) | 의무 종류 → 처리기 (`Map.copyOf`로 복사) |
| `ignore` | `Set<String>` | 예 (빈 집합 가능) | 건너뛸 의무 종류 (`Set.copyOf`로 복사) |

| 예외 | 언제 |
|---|---|
| `NullPointerException` | 인자나 그 안의 키·값이 null |

#### handled

```java
public List<String> handled()
```

처리기 종류와 `ignore`를 합친 목록(`DecisionToken.Expect.handled`에 넣을 때는 `Set.copyOf(...)`로 바꿈).

#### enforce

```java
public Result enforce(Decision d)
```

2.7대로 처리합니다. 처리기 예외는 잡아서 `Result(false, "DENY_OBLIGATION_UNSUPPORTED: obligation \"<종류>\": <예외 메시지>")`로 돌려줍니다. 처리기가 없으면 `Result(false, "DENY_OBLIGATION_UNSUPPORTED: obligation \"<종류>\" cannot be carried out here")`입니다. 메서드 자체는 예외를 던지지 않습니다.

#### stepUp

```java
public static Optional<Obligation> stepUp(Decision d)
```

첫 `step_up` 의무입니다(2.8). 없으면 `Optional.empty()`입니다.

### 4.4 Events (F3)

```java
public final class Events {
    public record Config(String url, String tenant, String pepId, String pepType, HttpClient http, boolean skipOnline) {
        public static Config of(String url, String tenant, String pepId, HttpClient http)
        public Config withSkipOnline(boolean s)
    }
    public Events(Config cfg)
    public long dropped()
    public void flush(Duration max)
}
```

#### record Events.Config

| 구성 요소 | 타입 | 필수 | `of`의 기본값 | 생성자에서 비었을 때 | 뜻 |
|---|---|---|---|---|---|
| `url` | `String` | 예 | - | 예외 | ztop-events base URL |
| `tenant` | `String` | 예 | - | 예외 | 테넌트 id |
| `pepId` | `String` | 예 | - | 예외 | 등록된 PEP id |
| `pepType` | `String` | 아니요 | `"app"` | `"app"` | PepType |
| `http` | `HttpClient` | 아니요 | 넘긴 값 | `HttpClient.newHttpClient()` (mTLS 없음) | PEP 인증서가 든 클라이언트 |
| `skipOnline` | `boolean` | 아니요 | `false` | - | `online` 결정 빼기 |

`withSkipOnline(s)`는 `skipOnline`만 바꾼 새 `Config`입니다.

#### 생성자

```java
public Events(Config cfg)
```

데몬 스레드 `ztop-pepsdk-events`를 시작합니다. 멈추는 메서드는 없습니다(데몬이라 JVM 종료를 막지 않음). 큐에 다 넣은 이벤트를 보내려면 끝내기 전에 `flush`를 부릅니다.

| 예외 | 언제 |
|---|---|
| `IllegalArgumentException` (`events: URL, tenant and PEP id are required`) | `cfg`가 null이거나 `url`·`tenant`·`pepId` 중 하나가 null·공백 |

#### dropped

```java
public long dropped()
```

보내지 못하고 버린 이벤트 수입니다.

#### flush

```java
public void flush(Duration max)
```

지금 큐에 있는 것을 보내고 기다립니다. 큐에 표지를 넣는 데 최대 `max`, 보내기가 끝나기를 기다리는 데 다시 최대 `max`를 씁니다(합쳐 최대 약 2×`max`). 인터럽트되면 플래그를 다시 세우고 돌아옵니다. `max`가 null이면 `NullPointerException`입니다.

### 4.5 LocalCommands (F5)

```java
public final class LocalCommands implements AutoCloseable
```

#### record LocalCommands.Command

```java
public record Command(String id, String type, String targetType, String targetId, String controlId, Map<String, Object> params) {
    public long contextRevision()
}
```

| 구성 요소 | 타입 | 뜻 |
|---|---|---|
| `id` | `String` | `command_id` (없으면 `""`) |
| `type` | `String` | 명령 종류 |
| `targetType` | `String` | 대상 종류 |
| `targetId` | `String` | 대상 id |
| `controlId` | `String` | 통제 id |
| `params` | `Map<String, Object>` | params (없으면 `Map.of()`) |

`contextRevision()`은 `params.context_revision`이 숫자면 그 값, 아니면 0입니다. Go의 `ControlRevision`, `EffectExpiresAt`, `ExpiresAt`에 해당하는 필드는 없습니다.

#### record LocalCommands.Result

```java
public record Result(boolean ok, String errorCode, String detail, int ended) {
    public static Result ok(String detail, int ended)
    public static Result failed(String errorCode, String detail)
}
```

| 메서드 | 뜻 |
|---|---|
| `ok(detail, ended)` | 성공 답 (`errorCode` null) |
| `failed(errorCode, detail)` | 실패 답 (`ended` 0) |

답 본문에서 `errorCode`·`detail`이 null이면 빼고, `ended`는 0보다 클 때만 넣습니다.

#### record LocalCommands.Config

```java
public record Config(String agent, String app, HttpClient http, Consumer<Command> onReevaluate, Set<String> ends,
        Function<Command, Result> onCommand, Duration pollWait, String localToken) {
    public static Config of(String agent, String app)
    public Config withOnReevaluate(Consumer<Command> f)
    public Config withSessionCommands(Set<String> types, Function<Command, Result> f)
    public Config withHttp(HttpClient h)
    public Config withLocalToken(String token)
    public Config withPollWait(Duration w)
}
```

| 구성 요소 | 타입 | 필수 | `of`의 기본값 | 뜻 |
|---|---|---|---|---|
| `agent` | `String` | 예 | - | PEP Agent 루프백 base URL |
| `app` | `String` | 예 | - | 앱 이름 (1~64자) |
| `http` | `HttpClient` | 아니요 | null → 연결 시간 초과 2초인 새 `HttpClient` | Agent 호출용 |
| `onReevaluate` | `Consumer<Command>` | 아니요 | null | 캐시를 지운 뒤 부름 |
| `ends` | `Set<String>` | 아니요 | `Set.of()` | 받을 세션 종료 명령 |
| `onCommand` | `Function<Command, Result>` | 아니요 | null | 세션 종료 명령 처리 |
| `pollWait` | `Duration` | 아니요 | 5초 | 긴 폴링 (초 단위, 최소 1초, null이면 5초) |
| `localToken` | `String` | 아니요 | null | Agent 로컬 앱 비밀 값 |

| 메서드 | 바꾸는 것 |
|---|---|
| `withOnReevaluate(f)` | `onReevaluate` |
| `withSessionCommands(types, f)` | `ends`(`Set.copyOf(types)`)와 `onCommand` |
| `withHttp(h)` | `http` |
| `withLocalToken(token)` | `localToken` |
| `withPollWait(w)` | `pollWait` |

#### start

```java
public static LocalCommands start(Client client, Config cfg)
```

데몬 스레드 `ztop-local-commands`에서 명령을 받기 시작합니다.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `client` | `Client` | 예 | 캐시를 지울 클라이언트 |
| `cfg` | `Config` | 예 | 설정 |

| 예외 | 언제 |
|---|---|
| `IllegalArgumentException` (`agent URL and app name (1-64 characters) are required`) | `agent`·`app`이 null·빈 값이거나 `app`이 64자 초과 |

콜백이 `RuntimeException`을 던지면 Agent에 `ok` false, `error_code` `app_failed`로 답합니다.

#### handle

```java
public static Result handle(Client client, Config cfg, Command c)
```

명령 하나를 폴러와 같은 방식으로 처리합니다(2.12). `release_control`은 처리하지 않고 `unsupported_capability`로 답합니다(Go와 다름). 콜백의 `RuntimeException`은 여기서 잡지 않고 그대로 나갑니다.

#### close

```java
public void close()
```

폴링을 멈추고(스레드 인터럽트) Agent에 떠남을 알립니다(`DELETE`, 2초). 알림이 실패해도 예외를 던지지 않습니다.

### 4.6 DecisionToken

```java
public final class DecisionToken
```

#### 상수 TYPE

```java
public static final String TYPE = "ztop-dt+jwt";
```

#### class DecisionToken.Rejected

```java
public static final class Rejected extends Exception {
    public Rejected(String reason)
}
```

토큰을 쓸 수 없음(검사 예외). 메시지는 `decision token not usable: <reason>`입니다. 이유만 꺼내는 접근자는 없습니다.

#### record DecisionToken.Expect

```java
public record Expect(String issuer, String audience, String subject, String subjectIdp, String session,
    String resType, String resId, String action, String certThumb, String policyRev, long revGen,
    Predicate<String> revoked, Set<String> handled, Duration maxAuthAge, Instant now, Duration skew)
```

구성 요소 16개를 모두 넘겨야 합니다(편의 생성자 없음).

| 구성 요소 | 타입 | 필수 | null·빈 값의 뜻 |
|---|---|---|---|
| `issuer` | `String` | 예 | null이면 항상 불일치 |
| `audience` | `String` | 예 | 같음 |
| `subject` | `String` | 예 | 같음 |
| `subjectIdp` | `String` | 아니요 | null = 검사 안 함 (`""`는 "IdP가 빈 값"으로 검사함, Go와 다름) |
| `session` | `String` | 아니요 | null·`""` = 세션 없음 |
| `resType` | `String` | 예 | - |
| `resId` | `String` | 예 | - |
| `action` | `String` | 예 | - |
| `certThumb` | `String` | 예 | null이면 항상 불일치 |
| `policyRev` | `String` | 아니요 | null·`""` = 검사 안 함 |
| `revGen` | `long` | 아니요 | 0 |
| `revoked` | `Predicate<String>` | 아니요 | null = 검사 안 함 |
| `handled` | `Set<String>` | 아니요 | null = 의무 있는 토큰은 모두 거부 |
| `maxAuthAge` | `Duration` | 아니요 | null·0 = 검사 안 함 |
| `now` | `Instant` | 아니요 | null = 지금 |
| `skew` | `Duration` | 아니요 | null = 30초 |

#### interface DecisionToken.KeySource

```java
@FunctionalInterface
public interface KeySource {
    List<Map<String, Object>> keys(String kid, boolean refresh) throws Exception;
}
```

JWKS의 키 목록(JWK 맵의 목록)을 줍니다.

#### class DecisionToken.JwksSource

```java
public static final class JwksSource implements KeySource {
    public JwksSource(URI url, HttpClient http, Duration minRefresh)
    public synchronized List<Map<String, Object>> keys(String kid, boolean refresh) throws Exception
}
```

| 매개변수 | 타입 | 필수 | 기본값 | 뜻 |
|---|---|---|---|---|
| `url` | `URI` | 예 | - | JWKS 전체 URL |
| `http` | `HttpClient` | 아니요 | `HttpClient.newHttpClient()` | 호출용 |
| `minRefresh` | `Duration` | 아니요 | 10초 | 다시 받기 최소 간격 |

GET 시간 초과는 10초입니다.

| 예외 (`keys`) | 언제 |
|---|---|
| `IOException` (전송) | 보관본이 없을 때만 (있으면 보관본) |
| `IOException` (`JWKS status <n>`) | 200이 아님 |
| `IOException` (`not a JWKS`) | `keys` 배열이 없음 |
| `IOException` (`JWKS holds a symmetric key`) | 대칭 키 |
| `IllegalArgumentException` | JSON 문법 오류 |
| `InterruptedException` | 인터럽트 |

#### certThumbprint

```java
public static String certThumbprint(byte[] der)
```

인증서 DER 바이트의 `x5t#S256`(SHA-256, 패딩 없는 base64url)입니다. `Expect.certThumb`에 넣습니다. 예외 없음.

#### verify

```java
public static Map<String, Object> verify(String token, KeySource keys, Expect want) throws Rejected, Exception
```

검증 프로파일 전체(2.9)를 적용하고, 써도 되면 클레임 맵을 돌려줍니다(`ztop_obl`도 이 맵에서 꺼냄).

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `token` | `String` | 예 | 결정 토큰 |
| `keys` | `KeySource` | 예 | 키 출처 |
| `want` | `Expect` | 예 | 기대 값 |

| 예외 | 언제 |
|---|---|
| `DecisionToken.Rejected` | 검사 실패 (서명이 `Rejected`로 실패하면 키를 다시 받아 한 번 더) |
| `Exception` (키 출처 예외 그대로) | `keys.keys`가 던짐 |

---

## 5. 언어별 레퍼런스: TypeScript

```ts
import {
  Client, ClientError, Enforcer, stepUp, cacheKey, dtoken, Events, uuid7,
  listen, handleCommand, contextRevision,
  DENY_PDP_UNAVAILABLE, ALLOW_FAILSAFE, POLICY_CONTEXT_INCOMPLETE, DENY_OBLIGATION_UNSUPPORTED, MAX_CACHE_TTL,
  type Failsafe, type Entity, type Action, type Request, type Obligation, type DecisionContext,
  type ContextRevision, type Decision, type Config, type ObligationHandler,
  type EventsConfig, type Command, type CommandResult, type ListenConfig, type Listener, type CommandCache,
} from "@k-ztop/pepsdk";
```

패키지 `exports`는 `./dist/index.js` 하나뿐이라 하위 경로(`@k-ztop/pepsdk/dtoken` 등)로는 가져올 수 없습니다. 결정 토큰 기능은 이름 공간 `dtoken`으로 씁니다.

### 5.1 상수·타입

```ts
export type Failsafe = "deny" | "allow" | "cache";
export const DENY_PDP_UNAVAILABLE = "DENY_PDP_UNAVAILABLE";
export const POLICY_CONTEXT_INCOMPLETE = "POLICY_CONTEXT_INCOMPLETE";
export const MAX_CACHE_TTL = 300;
export const ALLOW_FAILSAFE = "ALLOW_FAILSAFE";
export const DENY_OBLIGATION_UNSUPPORTED = "DENY_OBLIGATION_UNSUPPORTED";
```

| 이름 | 값 | 뜻 |
|---|---|---|
| `Failsafe` | `"deny" \| "allow" \| "cache"` | failsafe 방식 |
| `DENY_PDP_UNAVAILABLE` | `"DENY_PDP_UNAVAILABLE"` | failsafe 거부 사유 |
| `ALLOW_FAILSAFE` | `"ALLOW_FAILSAFE"` | failsafe 허용 사유 |
| `POLICY_CONTEXT_INCOMPLETE` | `"POLICY_CONTEXT_INCOMPLETE"` | 두 번 늦은 허용을 바꾼 거부 사유 |
| `DENY_OBLIGATION_UNSUPPORTED` | `"DENY_OBLIGATION_UNSUPPORTED"` | 의무 수행 불가(사유 앞머리) |
| `MAX_CACHE_TTL` | `300` (초) | 캐시 보관 최대 |

```ts
export interface Entity { type: string; id: string; properties?: Record<string, unknown>; }
export interface Action { name: string; properties?: Record<string, unknown>; }
export interface Request { subject: Entity; resource: Entity; action: Action; context?: Record<string, unknown>; }
export interface Obligation { type: string; params?: Record<string, unknown>; }
export interface ContextRevision { entity_type: string; entity_id: string; revision: number; }
export interface DecisionContext {
  decision_id?: string;
  reason_codes?: string[];
  obligations?: Obligation[];
  policy_revision?: string;
  ttl: number;
  decision_token?: string;
  result?: string;
  context_snapshot_id?: string;
  context_revisions?: ContextRevision[];
  [key: string]: unknown;
}
export interface Decision {
  decision: boolean;
  context: DecisionContext;
  source: "online" | "cache" | "offline";
}
```

| 타입 | 필드 | 뜻 |
|---|---|---|
| `Entity` | `type`, `id`, `properties?` | 주체·자원 (주체 `properties.device_id`, 자원 `properties.n2sf_grade`는 Go와 같은 용도) |
| `Action` | `name`, `properties?` | 동작 |
| `Request` | `subject`, `resource`, `action`, `context?` | 판단 요청 |
| `Obligation` | `type`, `params?` | obligation.v1 |
| `ContextRevision` | `entity_type`, `entity_id`, `revision` | 판단이 읽은 대상 리비전 |
| `DecisionContext` | 위 목록 + 모르는 키 | decision_context.v1. `ttl`이 숫자가 아니면 0으로 채움 |
| `Decision` | `decision`, `context`, `source` | 결정 |

주의: TS에는 Go `Has`·Java `has`에 해당하는 함수가 없습니다. `d.context.reason_codes?.includes("...")`로 확인합니다.

#### class ClientError

```ts
export class ClientError extends Error {
  readonly status: number;
  readonly body: string;
  constructor(status: number, body: string);
}
```

PDP의 4xx 답입니다. 메시지 `PDP refused the request (<status>): <body>`, `status`·`body`로 꺼냅니다.

### 5.2 Config·Client

```ts
export interface Config {
  pdp: string;
  fetch?: typeof fetch;
  failsafe?: Failsafe;
  timeoutMs?: number;
  noCache?: boolean;
  maxEntries?: number;
  events?: Events;
}
```

| 필드 | 타입 | 필수 | 기본값 | 뜻 |
|---|---|---|---|---|
| `pdp` | `string` | 예 | - | PDP base URL (끝 `/` 지움) |
| `fetch` | `typeof fetch` | 아니요 | `globalThis.fetch` | PEP 인증서(mTLS)를 쓰는 fetch |
| `failsafe` | `Failsafe` | 아니요 | `"deny"` | failsafe 방식 |
| `timeoutMs` | `number` | 아니요 | `1000` | 호출당 시간 초과(ms, `AbortSignal.timeout`) |
| `noCache` | `boolean` | 아니요 | `false` | 캐시 끄기 |
| `maxEntries` | `number` | 아니요 | `10000` | 캐시 최대 항목 |
| `events` | `Events` | 아니요 | 없음 | 판단마다 집행 이벤트(F3) |

```ts
export class Client {
  constructor(cfg: Config);
  evaluate(req: Request): Promise<Decision>;
  evaluations(reqs: Request[]): Promise<Decision[]>;
  noteContextRevision(entityType: string, id: string, rev: number): void;
  invalidate(entityType: string, id: string): number;
  flush(): void;
  setFailsafe(mode: Failsafe): void;
}
```

#### constructor

| 예외 (`Error`) | 언제 |
|---|---|
| `PDP URL is required` | `pdp`가 빈 값 |
| `failsafe <값>: want deny, allow or cache` | 세 값이 아님 |
| `TypeError` | `fetch`를 주지 않았는데 `globalThis.fetch`가 없음 |

#### evaluate

```ts
evaluate(req: Request): Promise<Decision>
```

단건 판단입니다. 캐시 → PDP → failsafe 순입니다. fetch 오류·시간 초과·5xx·JSON 오류·결정 아님은 모두 failsafe 결정입니다.

| 매개변수 | 타입 | 필수 | 뜻 |
|---|---|---|---|
| `req` | `Request` | 예 | 판단 요청 |

| 거부(reject) | 언제 |
|---|---|
| `ClientError` | PDP가 4xx |

#### evaluations

```ts
evaluations(reqs: Request[]): Promise<Decision[]>
```

다건 판단입니다(동작은 Go와 같음, 3.3). 같은 길이·순서의 배열을 돌려줍니다. 늦은 허용은 배열을 다 채운 뒤 하나씩 단건으로 다시 묻습니다.

| 거부(reject) | 언제 |
|---|---|
| `ClientError` | PDP가 404·405가 아닌 4xx, 또는 한 건씩 물을 때·늦은 허용을 다시 물을 때 그 요청이 4xx |

#### noteContextRevision, invalidate, flush

Go와 같습니다(3.3). `invalidate`는 지운 수(`number`)를 돌려줍니다. `context_revisions` 항목의 `revision`이 숫자가 아니면 그 결정은 늦은 결정으로 봅니다(Java와 같음).

#### setFailsafe

```ts
setFailsafe(mode: Failsafe): void
```

| 예외 | 언제 |
|---|---|
| `Error` (`failsafe <값>`) | 세 값이 아님 |

#### cacheKey

```ts
export function cacheKey(r: Request): string
```

캐시 키(요청에서 `context.time`을 뺀, 키를 정렬한 JSON 문자열)입니다. 해시하지 않은 문자열입니다. 공개돼 있지만 진단·시험용입니다.

### 5.3 Enforcer·stepUp

```ts
export type ObligationHandler = (o: Obligation) => Promise<void> | void;

export class Enforcer {
  readonly handlers: Record<string, ObligationHandler>;
  readonly ignore: string[];
  constructor(handlers: Record<string, ObligationHandler>, ignore?: string[]);
  handled(): string[];
  enforce(d: Decision): Promise<{ ok: boolean; reason?: string }>;
}

export function stepUp(d: Decision): Obligation | undefined;
```

| 매개변수 (constructor) | 타입 | 필수 | 기본값 | 뜻 |
|---|---|---|---|---|
| `handlers` | `Record<string, ObligationHandler>` | 예 | - | 의무 종류 → 처리기 (자기 키만 봄, `Object.prototype` 키 제외) |
| `ignore` | `string[]` | 아니요 | `[]` | 건너뛸 종류 |

| 메서드 | 반환 | 뜻 |
|---|---|---|
| `handled()` | `string[]` | 처리기 종류 + `ignore` (`dtoken` `Expect.handled`에 넣음) |
| `enforce(d)` | `Promise<{ok, reason?}>` | 2.7. 거부 결정은 `{ok: false}`(reason 없음), 실패는 `{ok: false, reason: "DENY_OBLIGATION_UNSUPPORTED: ..."}`, 통과는 `{ok: true}`. 처리기의 예외·거부는 잡아서 `reason`에 `String(e)`로 넣음 |
| `stepUp(d)` | `Obligation \| undefined` | 첫 `step_up` 의무(2.8) |

### 5.4 Events (F3)

```ts
export interface EventsConfig {
  url: string;
  tenant: string;
  pepId: string;
  pepType?: string;
  fetch?: typeof fetch;
  skipOnline?: boolean;
}

export class Events {
  dropped: number;
  constructor(cfg: EventsConfig);
  enforced(req: Request, d: Decision): void;
  flush(): Promise<void>;
  close(): void;
}

export function uuid7(): string;
```

| 필드 (`EventsConfig`) | 타입 | 필수 | 기본값 | 뜻 |
|---|---|---|---|---|
| `url` | `string` | 예 | - | ztop-events base URL |
| `tenant` | `string` | 예 | - | 테넌트 id |
| `pepId` | `string` | 예 | - | 등록된 PEP id |
| `pepType` | `string` | 아니요 | `"app"` | PepType |
| `fetch` | `typeof fetch` | 아니요 | `globalThis.fetch` (mTLS 없음, `Client`의 fetch를 물려받지 않음) | mTLS fetch |
| `skipOnline` | `boolean` | 아니요 | `false` | `online` 결정 빼기 |

| 멤버 | 뜻 |
|---|---|
| `constructor` | 1초 타이머를 시작(Node에서는 `unref`라 프로세스를 붙잡지 않음). `url`·`tenant`·`pepId`가 비면 `Error("events: url, tenant and pepId are required")` |
| `dropped` | 버린 이벤트 수 (공개 필드) |
| `enforced(req, d)` | 결정 하나의 이벤트를 큐에 넣음. `Client`가 부르므로 보통 직접 부르지 않음. 큐가 100건이 되면 바로 보냄 |
| `flush()` | 지금 큐를 보내고, 앞서 보내던 것까지 끝나면 끝나는 `Promise` |
| `close()` | 타이머만 멈춤(큐는 남음). 보내려면 먼저 `flush()` |
| `uuid7()` | UUIDv7 문자열 |

### 5.5 로컬 명령 (F5)

```ts
export interface CommandCache {
  noteContextRevision(entityType: string, id: string, rev: number): void;
  invalidate(entityType: string, id: string): number;
}
export interface Command {
  command_id: string;
  type: string;
  target_type: string;
  target_id: string;
  control_id?: string;
  expires_at?: string;
  params?: Record<string, unknown>;
}
export interface CommandResult { ok: boolean; error_code?: string; detail?: string; ended?: number; }
export interface ListenConfig {
  agent: string;
  app: string;
  fetch?: typeof fetch;
  onReevaluate?: (cmd: Command) => void | Promise<void>;
  ends?: string[];
  onCommand?: (cmd: Command) => CommandResult | Promise<CommandResult>;
  waitSeconds?: number;
  localToken?: string;
}
export interface Listener { stop(): Promise<void>; done: Promise<void>; }

export function contextRevision(cmd: Command): number;
export function handleCommand(cache: CommandCache, cfg: ListenConfig, cmd: Command): Promise<CommandResult>;
export function listen(cache: CommandCache, cfg: ListenConfig): Listener;
```

| 타입 | 뜻 |
|---|---|
| `CommandCache` | 명령 경로가 쓰는 `Client`의 일부. `Client`가 그대로 맞음 |
| `Command` | Agent가 넘긴 F5 명령 (JSON 키 그대로). Go의 `control_revision`, `effect_expires_at`에 해당하는 필드는 없음 |
| `CommandResult` | 앱의 답. 답 본문은 `{app, ...결과}` |

| `ListenConfig` 필드 | 타입 | 필수 | 기본값 | 뜻 |
|---|---|---|---|---|
| `agent` | `string` | 예 | - | PEP Agent 루프백 base URL |
| `app` | `string` | 예 | - | 앱 이름 (1~64자) |
| `fetch` | `typeof fetch` | 아니요 | `globalThis.fetch` | Agent 호출용 |
| `onReevaluate` | `(cmd) => void \| Promise<void>` | 아니요 | 없음 | 캐시를 지운 뒤 부름(기다림) |
| `ends` | `string[]` | 아니요 | `[]` | 받을 세션 종료 명령 |
| `onCommand` | `(cmd) => CommandResult \| Promise<CommandResult>` | 아니요 | 없음 | 세션 종료 명령 처리 |
| `waitSeconds` | `number` | 아니요 | `5` (소수는 내림, 최소 1) | 긴 폴링 |
| `localToken` | `string` | 아니요 | 없음 | Agent 로컬 앱 비밀 값 |

| 함수 | 반환 | 오류 | 뜻 |
|---|---|---|---|
| `contextRevision(cmd)` | `number` | 없음 | `params.context_revision`이 숫자면 그 값, 아니면 0 |
| `handleCommand(cache, cfg, cmd)` | `Promise<CommandResult>` | 콜백의 예외가 그대로 reject | 명령 하나 처리(2.12). `release_control`은 `unsupported_capability` |
| `listen(cache, cfg)` | `Listener` | `Error("agent URL and app name (1-64 characters) are required")`를 동기로 던짐 | 폴링 시작. 콜백 예외는 `app_failed`로 답함 |
| `Listener.stop()` | `Promise<void>` | 없음 | 폴링을 멈추고 끝나기를 기다린 뒤 Agent에 떠남을 알림(`DELETE`, 2초) |
| `Listener.done` | `Promise<void>` | 없음 | 폴링 루프가 끝나면 끝남 |

### 5.6 dtoken 이름 공간

```ts
export const TYPE = "ztop-dt+jwt";
export interface JWK { kty: string; kid?: string; alg?: string; use?: string; crv?: string; x?: string; y?: string; n?: string; e?: string; k?: string; }
export interface JWKS { keys: JWK[]; }
export interface Expect { /* 아래 표 */ }
export interface Obligation { type: string; params?: Record<string, unknown>; }
export interface Claims { /* 아래 표 */ }
export class Rejected extends Error { readonly reason: string; constructor(reason: string); }
export interface KeySource { keys(kid: string, refresh: boolean): Promise<JWKS>; }
export class JWKSSource implements KeySource {
  constructor(url: string, fetchFn?: typeof fetch, minRefreshMs?: number);
  keys(_kid: string, refresh: boolean): Promise<JWKS>;
}
export function b64u(s: string): Uint8Array<ArrayBuffer>;
export function certThumbprint(cert: Uint8Array<ArrayBuffer> | string): Promise<string>;
export function verify(token: string, keys: KeySource, want: Expect): Promise<Claims>;
```

#### dtoken.Expect

| 필드 | 타입 | 필수 | 없을 때의 뜻 |
|---|---|---|---|
| `issuer` | `string` | 예 | - |
| `audience` | `string` | 예 | - |
| `subject` | `string` | 예 | - |
| `subjectIdp` | `string` | 아니요 | `undefined` = 검사 안 함 (`""`는 검사함) |
| `session` | `string` | 아니요 | `undefined`·`""` = 세션 없음 |
| `resType` | `string` | 예 | - |
| `resId` | `string` | 예 | - |
| `action` | `string` | 예 | - |
| `certThumb` | `string` | 예 | - |
| `policyRev` | `string` | 아니요 | `undefined`·`""` = 검사 안 함 |
| `revGen` | `number` | 아니요 | 0 |
| `revoked` | `(jti: string) => boolean` | 아니요 | 검사 안 함 |
| `handled` | `string[]` | 아니요 | `[]` (의무 있는 토큰은 거부) |
| `maxAuthAgeSec` | `number` | 아니요 | 0·없음 = 검사 안 함 (초 단위) |
| `now` | `Date` | 아니요 | 지금 |
| `skewSec` | `number` | 아니요 | 30 |

#### dtoken.Claims

`iss`, `sub`, `ztop_idp?`, `sid?`, `aud`, `ztop_res: {type, id}`, `ztop_act`, `acr?`, `amr?`, `auth_time?`, `decision_id?`, `policy_rev?`, `rev_gen?`, `obl?`, `ztop_obl?: Obligation[]`, `iat?`, `nbf?`, `exp`, `jti?`, `cnf?: {"x5t#S256"?}`, 그리고 모르는 키(`[key: string]: unknown`)입니다. 의무 params는 `ztop_obl`에서 씁니다.

#### 함수·클래스

| 이름 | 반환 | 오류 | 뜻 |
|---|---|---|---|
| `new JWKSSource(url, fetchFn?, minRefreshMs = 10000)` | - | - | JWKS 출처. GET 시간 초과 10초 |
| `JWKSSource.keys(kid, refresh)` | `Promise<JWKS>` | `Error("JWKS status <n>")`, `Error("not a JWKS")`, `Error("JWKS holds a symmetric key")`, fetch·JSON 오류(보관본이 없을 때) | 2.9 |
| `b64u(s)` | `Uint8Array<ArrayBuffer>` | `Rejected("bad base64url")` | 패딩 없는 base64url 디코딩 |
| `certThumbprint(cert)` | `Promise<string>` | PEM 문자열이 잘못되면 `Rejected` | DER 바이트 또는 PEM 문자열의 `x5t#S256` |
| `verify(token, keys, want)` | `Promise<Claims>` | `Rejected`(검사 실패), 키 출처의 일반 `Error`(그대로) | 검증 프로파일 전체. 서명이 `Rejected`로 실패하면 키를 다시 받아 한 번 더 |

Web Crypto(`globalThis.crypto.subtle`)를 씁니다.

---

## 6. 언어별 사용 예 (공개 데모 연결)

공개 데모의 판단 API는 `https://<기관>.kztop.kr`이고 인증은 PEP 클라이언트 인증서(mTLS)입니다. 인증서·개인 키 PEM 파일 경로는 환경 변수 `ZTOP_PEP_CERT`, `ZTOP_PEP_KEY`, 기관 코드는 `ZTOP_TENANT`로 둡니다. 기관 주소는 공인 인증서이므로 CA를 따로 줄 필요가 없습니다.

**PDP에는 `https://<기관>.kztop.kr`(base URL)만 줍니다.** SDK가 `/access/v1/evaluation`·`/access/v1/evaluations`를 붙입니다.

- 주체 속성에 `acr`(인증 강도)을 꼭 넣으세요. 없으면 공개 데모는 추가 인증(`pending`, `STEP_UP_REQUIRED`)으로 답합니다.
- 결정 토큰은 `subject.properties.issuer`(주체를 인증한 IdP 주소)를 보낼 때만 허용 결정에 붙습니다.
- Go·Java 예는 이 SDK 판으로 컴파일을 확인했습니다. TypeScript 예는 `undici`와 `@types/node`가 필요합니다.

### 6.1 Go

```go
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/k-ztop/platform/runtime/pepsdk"
)

func main() {
	// 1) mTLS 클라이언트: PEP 인증서·개인 키(PEM)
	cert, err := tls.LoadX509KeyPair(os.Getenv("ZTOP_PEP_CERT"), os.Getenv("ZTOP_PEP_KEY"))
	if err != nil {
		log.Fatal(err)
	}
	hc := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}}

	// 2) 클라이언트: PDP는 base URL
	c, err := pepsdk.New(pepsdk.Config{
		PDP:      "https://" + os.Getenv("ZTOP_TENANT") + ".kztop.kr",
		HTTP:     hc,
		Failsafe: pepsdk.FailDeny,
		Timeout:  2 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()

	// 3) 단건 판단
	req := pepsdk.Request{
		Subject:  pepsdk.Entity{Type: "user", ID: "alice", Properties: map[string]any{"acr": "loa1", "device_id": "dev-1"}},
		Resource: pepsdk.Entity{Type: "web_page", ID: "/doc", Properties: map[string]any{"n2sf_grade": "O"}},
		Action:   pepsdk.Action{Name: "read"},
		Context:  map[string]any{"session_id": "s-1"},
	}
	d, err := c.Evaluate(ctx, req)
	var ce *pepsdk.ClientError
	if errors.As(err, &ce) {
		log.Fatalf("요청 오류 %d: %s", ce.Status, ce.Body)
	} else if err != nil {
		log.Fatal(err)
	}
	fmt.Println("decision:", d.Decision, "source:", d.Source, "reasons:", d.Context.ReasonCodes, "id:", d.Context.DecisionID)
	if d.Has(pepsdk.DenyUnavailable) {
		fmt.Println("PDP에 닿지 못해 failsafe로 거부했습니다")
	}

	// 4) 다건 판단
	req2 := req
	req2.Action = pepsdk.Action{Name: "write"}
	ds, err := c.Evaluations(ctx, []pepsdk.Request{req, req2})
	if err != nil {
		log.Fatal(err)
	}
	for i, x := range ds {
		fmt.Println(i, x.Decision, x.Source, x.Context.ReasonCodes)
	}

	// 5) 의무 집행
	e := &pepsdk.Enforcer{
		Handlers: map[string]pepsdk.ObligationHandler{
			"watermark": func(ctx context.Context, o pepsdk.Obligation) error {
				fmt.Println("워터마크 적용:", o.Params)
				return nil
			},
		},
		Ignore: []string{"notify"},
	}
	ok, why := e.Enforce(ctx, d)
	switch {
	case ok:
		fmt.Println("통과")
	case why != nil:
		fmt.Println("허용이지만 쓰지 않음:", why)
	default:
		fmt.Println("거부")
	}

	// 6) 추가 인증
	if o, step := pepsdk.StepUp(d); step {
		fmt.Println("다시 로그인 필요: acr_values =", o.Params["acr_values"], "max_age =", o.Params["max_age"])
		// 로그인 뒤 같은 요청을 c.Evaluate로 다시 묻습니다.
	}

	// 7) 캐시 무효화
	n := c.Invalidate("session", "s-1") // 세션 종료·CAEP 신호
	fmt.Println("지운 결정:", n)
	c.NoteContextRevision("user", "alice", 42) // reevaluate의 params.context_revision
	c.Invalidate("user", "alice")
	c.Flush() // 새 정책 리비전
}
```

### 6.2 Java

PEM 개인 키는 PKCS#8 형식(첫 줄이 `BEGIN PRIVATE KEY`)이어야 합니다. `BEGIN EC PRIVATE KEY`·`BEGIN RSA PRIVATE KEY`라면 `openssl pkcs8 -topk8 -nocrypt -in pep.key -out pep.pk8.key`로 바꿉니다.

```java
import java.io.InputStream;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import kr.ztop.pepsdk.Client;
import kr.ztop.pepsdk.Enforcer;
import kr.ztop.pepsdk.Model;
import kr.ztop.pepsdk.Model.Action;
import kr.ztop.pepsdk.Model.ClientError;
import kr.ztop.pepsdk.Model.Decision;
import kr.ztop.pepsdk.Model.Entity;
import kr.ztop.pepsdk.Model.Failsafe;
import kr.ztop.pepsdk.Model.Obligation;
import kr.ztop.pepsdk.Model.Request;

public final class DemoPep {
    /** PEM 인증서와 PKCS#8 PEM 개인 키로 mTLS SSLContext를 만듭니다. */
    static SSLContext mtls(String certPem, String keyPem) throws Exception {
        Collection<? extends Certificate> chain;
        try (InputStream in = Files.newInputStream(Path.of(certPem))) {
            chain = CertificateFactory.getInstance("X.509").generateCertificates(in);
        }
        String pem = Files.readString(Path.of(keyPem));
        if (!pem.contains("BEGIN PRIVATE KEY")) {
            throw new IllegalArgumentException("개인 키는 PKCS#8(BEGIN PRIVATE KEY) 형식이어야 합니다");
        }
        byte[] der = Base64.getMimeDecoder().decode(pem.replaceAll("-----[A-Z ]+-----", ""));
        PrivateKey key = null;
        for (String alg : List.of("EC", "RSA", "Ed25519")) {
            try {
                key = KeyFactory.getInstance(alg).generatePrivate(new PKCS8EncodedKeySpec(der));
                break;
            } catch (GeneralSecurityException e) {
                // 다음 알고리즘
            }
        }
        if (key == null) {
            throw new IllegalArgumentException("개인 키를 읽을 수 없습니다");
        }
        char[] pw = "in-memory".toCharArray();
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("pep", key, pw, chain.toArray(new Certificate[0]));
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, pw);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, null);
        return ctx;
    }

    public static void main(String[] args) throws Exception {
        // 1) mTLS HttpClient
        HttpClient http = HttpClient.newBuilder()
            .sslContext(mtls(System.getenv("ZTOP_PEP_CERT"), System.getenv("ZTOP_PEP_KEY")))
            .build();

        // 2) 클라이언트: PDP는 base URL
        String pdp = "https://" + System.getenv("ZTOP_TENANT") + ".kztop.kr";
        Client c = new Client(Client.Config.of(pdp, http)
            .withFailsafe(Failsafe.DENY)
            .withTimeout(Duration.ofSeconds(2)));

        // 3) 단건 판단
        Request req = new Request(
            new Entity("user", "alice", Map.of("acr", "loa1", "device_id", "dev-1")),
            new Entity("web_page", "/doc", Map.of("n2sf_grade", "O")),
            new Action("read"),
            Map.of("session_id", "s-1"));
        Decision d;
        try {
            d = c.evaluate(req);
        } catch (ClientError e) {
            System.err.println("요청 오류 " + e.status() + ": " + e.getMessage());
            return;
        }
        System.out.println("decision=" + d.decision() + " source=" + d.source()
            + " reasons=" + d.reasonCodes() + " id=" + d.context().get("decision_id"));
        if (d.has(Model.DENY_PDP_UNAVAILABLE)) {
            System.out.println("PDP에 닿지 못해 failsafe로 거부했습니다");
        }

        // 4) 다건 판단
        Request req2 = new Request(req.subject(), req.resource(), new Action("write"), req.context());
        List<Decision> ds = c.evaluations(List.of(req, req2));
        for (int i = 0; i < ds.size(); i++) {
            System.out.println(i + " " + ds.get(i).decision() + " " + ds.get(i).source() + " " + ds.get(i).reasonCodes());
        }

        // 5) 의무 집행
        Map<String, Enforcer.Handler> handlers = Map.of(
            "watermark", o -> System.out.println("워터마크 적용: " + o.params()));
        Enforcer e = new Enforcer(handlers, Set.of("notify"));
        Enforcer.Result r = e.enforce(d);
        if (r.ok()) {
            System.out.println("통과");
        } else if (!r.reason().isEmpty()) {
            System.out.println("허용이지만 쓰지 않음: " + r.reason());
        } else {
            System.out.println("거부");
        }

        // 6) 추가 인증
        Optional<Obligation> step = Enforcer.stepUp(d);
        step.ifPresent(o -> System.out.println("다시 로그인 필요: acr_values=" + o.params().get("acr_values")
            + " max_age=" + o.params().get("max_age")));

        // 7) 캐시 무효화
        int n = c.invalidate("session", "s-1");
        System.out.println("지운 결정: " + n);
        c.noteContextRevision("user", "alice", 42L);
        c.invalidate("user", "alice");
        c.flush();
    }
}
```

### 6.3 TypeScript (Node.js)

SDK는 의존성이 없으므로 mTLS fetch는 앱이 만듭니다. Node.js 내장 `fetch`에 undici `Agent`를 `dispatcher`로 주는 방법이 있습니다(앱에 `undici`, 타입 검사에 `@types/node`가 필요). `dispatcher`는 DOM `RequestInit` 타입에 없어 형 변환이 필요합니다.

```ts
import { readFileSync } from "node:fs";
import { Agent } from "undici";
import { Client, ClientError, Enforcer, stepUp, DENY_PDP_UNAVAILABLE, type Decision, type Request } from "@k-ztop/pepsdk";

// 1) mTLS fetch
const dispatcher = new Agent({
  connect: { cert: readFileSync(process.env.ZTOP_PEP_CERT!), key: readFileSync(process.env.ZTOP_PEP_KEY!) },
});
const mtlsFetch: typeof fetch = (input, init) => fetch(input, { ...init, dispatcher } as RequestInit);

// 2) 클라이언트: PDP는 base URL
const c = new Client({
  pdp: `https://${process.env.ZTOP_TENANT}.kztop.kr`,
  fetch: mtlsFetch,
  failsafe: "deny",
  timeoutMs: 2000,
});

// 3) 단건 판단
const req: Request = {
  subject: { type: "user", id: "alice", properties: { acr: "loa1", device_id: "dev-1" } },
  resource: { type: "web_page", id: "/doc", properties: { n2sf_grade: "O" } },
  action: { name: "read" },
  context: { session_id: "s-1" },
};
let d: Decision;
try {
  d = await c.evaluate(req);
} catch (e) {
  if (e instanceof ClientError) {
    console.error(`요청 오류 ${e.status}: ${e.body}`);
    process.exit(1);
  }
  throw e;
}
console.log("decision:", d.decision, "source:", d.source, "reasons:", d.context.reason_codes, "id:", d.context.decision_id);
if (d.context.reason_codes?.includes(DENY_PDP_UNAVAILABLE)) console.log("PDP에 닿지 못해 failsafe로 거부했습니다");

// 4) 다건 판단
const ds = await c.evaluations([req, { ...req, action: { name: "write" } }]);
ds.forEach((x, i) => console.log(i, x.decision, x.source, x.context.reason_codes));

// 5) 의무 집행
const e = new Enforcer({ watermark: (o) => console.log("워터마크 적용:", o.params) }, ["notify"]);
const r = await e.enforce(d);
if (r.ok) console.log("통과");
else if (r.reason) console.log("허용이지만 쓰지 않음:", r.reason);
else console.log("거부");

// 6) 추가 인증
const step = stepUp(d);
if (step) console.log("다시 로그인 필요:", step.params?.acr_values, step.params?.max_age);

// 7) 캐시 무효화
console.log("지운 결정:", c.invalidate("session", "s-1"));
c.noteContextRevision("user", "alice", 42);
c.invalidate("user", "alice");
c.flush();
```

### 6.4 (참고) 로컬 PEP Agent 명령 받기·이벤트 보내기

같은 호스트의 PEP Agent에 붙는 앱의 예입니다. 주소는 Agent의 루프백 주소입니다.

```go
ctx, cancel := context.WithCancel(context.Background())
defer cancel()
go func() {
	_ = c.Listen(ctx, pepsdk.ListenConfig{
		Agent: "http://127.0.0.1:8280",
		App:   "my-app",
		OnReevaluate: func(ctx context.Context, cmd pepsdk.Command) {
			log.Printf("reevaluate %s/%s revision %d", cmd.TargetType, cmd.TargetID, cmd.ContextRevision())
		},
		Ends: []string{"revoke_session"},
		OnCommand: func(ctx context.Context, cmd pepsdk.Command) pepsdk.CommandResult {
			return pepsdk.CommandResult{OK: true, Ended: 1}
		},
	})
}()
```

```java
LocalCommands l = LocalCommands.start(client, LocalCommands.Config.of("http://127.0.0.1:8280", "my-app")
    .withOnReevaluate(cmd -> System.out.println("reevaluate " + cmd.targetType() + "/" + cmd.targetId() + " " + cmd.contextRevision())));
// 끝낼 때 l.close();
```

```ts
import { listen, contextRevision } from "@k-ztop/pepsdk";
const l = listen(c, { agent: "http://127.0.0.1:8280", app: "my-app", onReevaluate: (cmd) => console.log(cmd.target_type, cmd.target_id, contextRevision(cmd)) });
// 끝낼 때 await l.stop();
```

이벤트(F3)를 보낼 때는 Java·TypeScript에서 `Events`에 mTLS 클라이언트를 **따로** 넘겨야 합니다(Go만 `Client`의 HTTP를 물려받음).

```go
ev := &pepsdk.Events{URL: eventsURL, Tenant: tenant, PepID: "my-app-pep"} // HTTP nil = Config.HTTP
c, err := pepsdk.New(pepsdk.Config{PDP: pdpURL, HTTP: hc, Events: ev})
// 끝낼 때 ev.Flush(ctx)
```

```java
Events ev = new Events(Events.Config.of(eventsUrl, tenant, "my-app-pep", http));
Client c = new Client(Client.Config.of(pdpUrl, http), ev); // 끝낼 때 ev.flush(Duration.ofSeconds(5))
```

```ts
const events = new Events({ url: eventsUrl, tenant, pepId: "my-app-pep", fetch: mtlsFetch });
const c = new Client({ pdp: pdpUrl, fetch: mtlsFetch, events }); // 끝낼 때 await events.flush(); events.close();
```

---

## 7. 언어별 차이 표

### 7.1 이름 대응

| 기능 | Go | Java | TypeScript |
|---|---|---|---|
| 클라이언트 만들기 | `pepsdk.New(pepsdk.Config{...})` | `new Client(Client.Config.of(pdp, http))` | `new Client({ pdp, fetch })` |
| 단건 판단 | `(*Client).Evaluate(ctx, req)` | `Client.evaluate(req)` | `client.evaluate(req)` |
| 다건 판단 | `(*Client).Evaluations(ctx, reqs)` | `Client.evaluations(reqs)` | `client.evaluations(reqs)` |
| 대상 무효화 | `Invalidate` | `invalidate` | `invalidate` |
| 전체 비우기 | `Flush` | `flush` | `flush` |
| 리비전 기록 | `NoteContextRevision` | `noteContextRevision` | `noteContextRevision` |
| failsafe 바꾸기 | `SetFailsafe(string) error` | `setFailsafe(Failsafe)` | `setFailsafe(Failsafe)` |
| failsafe 값 | `FailDeny`·`FailAllow`·`FailCache` | `Failsafe.DENY`·`ALLOW`·`CACHE` (`Failsafe.of`) | `"deny"`·`"allow"`·`"cache"` |
| 시간 초과 | `Timeout time.Duration` | `timeout Duration` (`withTimeout`) | `timeoutMs number` |
| 캐시 최대 TTL | `MaxCacheTTL` (`time.Duration`) | `Client.MAX_CACHE_TTL_SECONDS` | `MAX_CACHE_TTL` |
| 4xx 오류 | `*ClientError{Status, Body}` | `Model.ClientError` (`status()`) | `ClientError` (`status`, `body`) |
| 사유 코드 확인 | `Decision.Has` | `Decision.has` | 없음 |
| 결정 출처 | `Decision.Source` | `Decision.source()` | `Decision.source` |
| 결정 컨텍스트 | `DecisionContext` 구조체(+`Extra`) | `Map<String,Object>` + 접근자 | `DecisionContext` 인터페이스 |
| 늦은 허용 거부 사유 | `DenyContextChanged` | `Model.POLICY_CONTEXT_INCOMPLETE` | `POLICY_CONTEXT_INCOMPLETE` |
| 의무 집행기 | `&Enforcer{Handlers, Ignore}` | `new Enforcer(handlers, ignore)` | `new Enforcer(handlers, ignore?)` |
| 의무 처리기 | `ObligationHandler` (`error` 반환) | `Enforcer.Handler` (예외) | `ObligationHandler` (예외·reject) |
| 집행 결과 | `(bool, error)` | `Enforcer.Result(ok, reason)` | `{ ok, reason? }` (Promise) |
| 추가 인증 | `pepsdk.StepUp(d)` → `(Obligation, bool)` | `Enforcer.stepUp(d)` → `Optional<Obligation>` | `stepUp(d)` → `Obligation \| undefined` |
| 이벤트 설정 | `Config.Events` (`*Events`) | `new Client(cfg, events)` | `Config.events` |
| 이벤트 비우기 | `Events.Flush(ctx)` | `Events.flush(Duration)` | `await events.flush()` |
| 이벤트 멈추기 | 없음 | 없음 (데몬 스레드) | `events.close()` (타이머) |
| 버린 이벤트 수 | `Dropped() uint64` | `dropped() long` | `dropped` (필드) |
| 명령 받기 시작 | `go c.Listen(ctx, ListenConfig{...})` | `LocalCommands.start(client, cfg)` | `listen(client, cfg)` |
| 명령 받기 끝 | `ctx` 취소 | `close()` | `await l.stop()` |
| 명령 하나 처리 | `(*Client).HandleCommand` | `LocalCommands.handle` | `handleCommand` |
| 리비전 꺼내기 | `Command.ContextRevision()` | `Command.contextRevision()` | `contextRevision(cmd)` |
| 폴링 시간 | `Wait time.Duration` | `pollWait` (`withPollWait`) | `waitSeconds` |
| 세션 종료 명령 | `Ends` + `OnCommand` | `withSessionCommands(types, f)` | `ends` + `onCommand` |
| 로컬 토큰 | `LocalToken` | `withLocalToken` | `localToken` |
| 토큰 검증 | `dtoken.Verify(ctx, token, keys, want)` → `*Claims` | `DecisionToken.verify(token, keys, want)` → `Map` | `dtoken.verify(token, keys, want)` → `Claims` |
| JWKS 출처 | `&dtoken.JWKSSource{URL, HTTP, MinRefresh}` | `new DecisionToken.JwksSource(uri, http, minRefresh)` | `new dtoken.JWKSSource(url, fetch, minRefreshMs)` |
| 토큰 거절 | `*dtoken.Rejected{Reason}` | `DecisionToken.Rejected` | `dtoken.Rejected` (`reason`) |
| 인증서 지문 | 없음 (앱이 계산) | `DecisionToken.certThumbprint(der)` | `dtoken.certThumbprint(derOrPem)` |
| max_age | `MaxAuthAge time.Duration` | `maxAuthAge Duration` | `maxAuthAgeSec number` |
| 시계 오차 | `Skew time.Duration` | `skew Duration` | `skewSec number` |
| JWS 직접 다루기 | 패키지 `jws` (`ParseJWS`, `Verify`, `Public`, `AllowedAlgs`) | 없음 (내부) | 없음 (내부, `b64u`만 공개) |

### 7.2 동작 차이

| 항목 | Go | Java | TypeScript |
|---|---|---|---|
| 이벤트의 HTTP 기본값 | `Config.HTTP`를 물려받음 | `HttpClient.newHttpClient()` (mTLS 없음) | `globalThis.fetch` (mTLS 없음) |
| `release_control` 명령 | 처리 (`OnCommand` 또는 ok) | `unsupported_capability` | `unsupported_capability` |
| 명령 필드 | `ControlRevision`, `EffectExpiresAt`, `ExpiresAt` 있음 | 셋 다 없음 | `expires_at`만 있음 |
| 명령 콜백 예외 | 잡지 않음(panic 그대로) | 폴러는 `app_failed`로 답함, `handle`은 그대로 던짐 | `listen`은 `app_failed`로 답함, `handleCommand`는 reject |
| 다건에서 늦은 허용 재질문이 4xx | `POLICY_CONTEXT_INCOMPLETE` 거부로 바꿈 | `ClientError` 던짐 | `ClientError` reject |
| `context_revisions` 항목이 잘못됨 | 결정 전체 해석 실패 → failsafe | 늦은 결정으로 봄(캐시 안 함, 허용이면 재질문) | 늦은 결정으로 봄 |
| `ttl`이 숫자(정수)가 아님 | 결정 해석 실패 → failsafe | 0으로 봄 | 0으로 봄 |
| 응답 본문 읽기 제한 | 1 MiB | 없음 | 없음 |
| 캐시 키 | SHA-256 16진 | SHA-256 16진 | 정렬 JSON 문자열(공개 `cacheKey`) |
| 토큰 `subjectIdp` 검사 안 함 | `""` | `null` (`""`는 검사) | `undefined` (`""`는 검사) |
| JWKS GET 시간 초과 | 없음(`ctx` 따름) | 10초 | 10초 |
| Agent 호출 기본 클라이언트 | `http.DefaultClient` | 연결 시간 초과 2초 `HttpClient` | `globalThis.fetch` |
| `SetFailsafe` 값 검사 | 오류 반환 | 없음 | `Error` 던짐 |
| failsafe·늦은 거부 결정의 `ttl` | 필드 기본값 0 | `ttl: 0`을 컨텍스트에 넣음 | `ttl: 0` |

### 7.3 주의점

| 항목 | 내용 |
|---|---|
| failsafe `cache` | 캐시는 모든 방식에서 PDP보다 먼저 봅니다. 그래서 `cache`는 "유효한 캐시가 있으면 그것, 없으면 거부"이고, 만료된 캐시를 늘려 쓰지 않습니다. 결과적으로 캐시를 켠 `deny`와 같습니다. |
| 늦은 허용 거부 사유 | Go 상수 이름은 `DenyContextChanged`이지만 값은 `POLICY_CONTEXT_INCOMPLETE`입니다. |
| `StepUp` | 결정 값(허용·거부)을 보지 않고 첫 `step_up` 의무를 돌려줍니다. 허용 결정에는 보통 `step_up`이 없습니다. |
| 이벤트의 `obligations_applied` | `Enforcer` 결과가 아니라 허용 결정에 실린 의무 목록입니다(이벤트가 `Enforce` 전에 만들어짐). |
| TypeScript 시험 실행 | `npm test`는 `.ts` 파일을 `node --test`로 바로 돌리므로 타입 제거를 지원하는 Node.js(22.18 이상)와 따로 설치한 `typescript`가 필요합니다. 빌드된 `dist`를 쓰는 앱에는 해당하지 않습니다. |
| Java 직렬화 | 요청 속성 값이 `Map`·`List`·문자열·숫자·불·null이 아니면 `toString()` 문자열로 나갑니다(예: `Set`은 `List`로 바꿔 넣으세요). |
| Java·TypeScript 이벤트 | `Events`의 HTTP 클라이언트를 따로 넘기지 않으면 mTLS 없이 보냅니다. PEP 인증서를 넣은 클라이언트를 꼭 넘기세요. |
