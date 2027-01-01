# ztop-pepsdk

PEP SDK (Go·Java·TypeScript) 0.9 일부  
PEP SDK for Go, Java and TypeScript

- 성숙도: `development` (`metadata.yaml`)
- `runtime/internal`과 달리 **저장소 밖 앱·게이트웨이도 가져다 쓸 수 있는** 공개 라이브러리입니다. 표준 라이브러리만 씁니다. `k-ztop/sdk` 저장소가 열리면 그리로 옮깁니다. Java·TypeScript SDK는 같은 계약을 따릅니다.
- PEP Agent를 따로 띄우지 않고 앱이 직접 PEP가 될 때 씁니다. PEP Agent를 쓰는 앱도 `PDP`에 에이전트 주소를 주면 같은 코드로 됩니다(다건은 하나씩 나눠 물음).

## 쓰는 법

```go
c, _ := pepsdk.New(pepsdk.Config{
    PDP:      "https://default.ztop.example/pdp",   // 또는 로컬 PEP Agent
    HTTP:     mtlsClient,                           // PEP 인증서(mTLS)
    Failsafe: pepsdk.FailCache,                     // Pep.spec.failsafe: deny(기본)·allow·cache
})
d, err := c.Evaluate(ctx, pepsdk.Request{
    Subject:  pepsdk.Entity{Type: "user", ID: sub, Properties: map[string]any{"device_id": dev}},
    Resource: pepsdk.Entity{Type: "web_page", ID: "/doc", Properties: map[string]any{"n2sf_grade": "O"}},
    Action:   pepsdk.Action{Name: "read"},
    Context:  map[string]any{"session_id": sid},
})
e := &pepsdk.Enforcer{Handlers: map[string]pepsdk.ObligationHandler{"watermark": addWatermark}}
ok, why := e.Enforce(ctx, d)      // 의무를 모두 수행했을 때만 true
if o, step := pepsdk.StepUp(d); step { /* acr_values·max_age로 다시 로그인 */ }
```

| 기능 | 내용 |
|---|---|
| F1 | `Evaluate`(단건), `Evaluations`(다건, AuthZEN 1.0 7절 execute_all). 4xx는 `*ClientError`로 돌려줌(failsafe 아님) |
| 캐시 | 결정의 `ttl` 동안. 거부·추가 인증(ttl 0)은 안 둠. 키 = 요청 전체(`context.time` 제외). `Invalidate("session"·"user"·"device", id)`(F5 reevaluate·revoke_session·block_subject·restrict, CAEP), `Flush`(새 정책 세대). **늦게 온 허용 거절**: PDP가 판단하는 동안 그 요청의 사용자·기기·세션에 `Invalidate`(또는 `Flush`)가 오면 그 답은 캐시하지 않고, 허용이면 한 번 더 묻는다(Go·Java·TypeScript 같음). F5 `reevaluate`의 `params.context_revision`을 `NoteContextRevision`(Java·TS `noteContextRevision`)으로 주고 `Invalidate`하면, 결정 context의 `context_revisions`가 그보다 오래된 결정도 같은 방법으로 거른다 |
| failsafe | PDP가 답하지 못할 때(5xx·연결 실패·시간 초과, 기본 1초) PEP Agent와 같음: deny → `DENY_PDP_UNAVAILABLE`, allow → `ALLOW_FAILSAFE`(C·S 자원은 거부), cache → 유효한 캐시 아니면 거부. `Decision.Source`가 online·cache·offline |
| 의무 | `Enforcer`: 처리기가 없거나 실패한 의무가 하나라도 있으면 허가를 쓰지 않음(`DENY_OBLIGATION_UNSUPPORTED`). `Ignore`로 건너뛸 종류 지정 |
| 결정 토큰 | `dtoken.Verify`(검증 프로파일 그대로, `ztop_obl` 포함). PEP Agent의 `dtoken`은 이 패키지의 별칭 |
| 서명 검증 | `jws`: ES256·ES384·EdDSA·RS256·PS256만, none·HMAC 거부 |

## PDP 가 끊겼을 때 로컬 PDP 로 (Go·Java·TypeScript, 2026-12-25)

구간 안 PDP(서명 번들로 판단, `ztop-pdp -no-central-link`) 주소를 주면, `PDP` 가 응답하지 못할 때 N2SF C·S 요청은 로컬 PDP 에 묻지 않고 거부(`DENY_PDP_UNAVAILABLE`)하고 나머지(O, 등급 없음)는 로컬 PDP 에 묻는다. 그 답은 `Source` `offline` 이고 캐시하지 않아서, PDP 가 돌아오면 바로 PDP 가 다시 판단한다. 로컬 PDP 도 응답하지 못하거나 요청을 거절하면 failsafe. 단건·다건 모두 같다. PEP Agent 뒤의 앱은 비워 둔다(Agent 가 `-local-pdp-url`·`-segment` 로 한다).

```go
c, _ := pepsdk.New(pepsdk.Config{PDP: pdpURL, LocalPDP: "https://pdp.plant.example", HTTP: mtlsClient})
```

```java
Client c = new Client(Client.Config.of(pdpUrl, mtlsHttpClient).withLocalPdp("https://pdp.plant.example"));
```

```ts
const c = new Client({ pdp: pdpUrl, localPdp: "https://pdp.plant.example", fetch: mtlsFetch });
```

PDP 가 응답하지 못하거나 `DENY_GRADE_DISCONNECTED` 로 답하면(PDP 가 중앙과 단절), 캐시에 남은 허용 중 O 등급으로 확인되지 않은 것(요청의 `n2sf_grade` 가 C·S 이거나 없는 것)을 ttl 을 기다리지 않고 바로 버린다. O 허용은 남는다. 로컬 PDP 설정과 상관없이 세 언어 모두 같다. PDP 의 `Ztop-Central-Link` 헤더와 주기적 확인은 PEP Agent 에만 있다.

## 집행 이벤트 보내기 (F3, 2026-10-22, Go·Java·TypeScript)

**어느 길을 쓰나**: PEP Agent 없이 테넌트 PDP에 직접 묻는 SDK 앱은 아래 `Events`(자기 PEP 인증서로 ztop-events에 직접). 같은 서버의 PEP Agent 뒤에서 묻는 앱은 Agent가 판단(online)을 이미 내므로, 앱이 따로 보낼 것은 Agent의 로컬 이벤트 창구(`POST /pep/v1/local/events`, 로컬 명령 경로와 같은 인증 - 들어오는 대로 SDK가 그 창구를 쓰게 바꿈)로 보낸다.

`Config.Events`를 주면 `Evaluate`·`Evaluations`가 돌려준 판단마다 PEP Agent와 같은 `kr.ztop.enforcement.v1`(mode online·cache·offline, outcome, reason_codes, 허용이면 obligations_applied, n2sf_grade, decisionid·pepid·sessionid)을 배경에서 묶어 ztop-events(`POST <URL>/events/v1`, `application/cloudevents-batch+json`)로 보냅니다. PEP 인증서(mTLS)가 있어야 합니다. 큐가 차거나 세 번 실패하면 버리고 `Dropped()`로 셉니다(앱을 늦추지 않음, 스풀 없음). 끝낼 때 `Events.Flush(ctx)`.

```go
ev := &pepsdk.Events{URL: "https://127.0.0.1:8183", Tenant: "default", PepID: "my-app-pep", HTTP: mtlsClient,
    SkipOnline: true} // PDP가 같은 서버의 PEP Agent면 online 판단은 Agent가 이미 냄 - SDK 캐시·failsafe 판단만
c, _ := pepsdk.New(pepsdk.Config{PDP: "http://127.0.0.1:8280", Events: ev})
```

Java·TypeScript도 같은 계약이다:

```java
Events ev = new Events(Events.Config.of("https://127.0.0.1:8183", "default", "my-app-pep", mtlsHttpClient));
Client c = new Client(Client.Config.of(pdpUrl, mtlsHttpClient), ev);   // 끝낼 때 ev.flush(Duration.ofSeconds(5))
```

```ts
const events = new Events({ url: "https://127.0.0.1:8183", tenant: "default", pepId: "my-app-pep", fetch: mtlsFetch });
const c = new Client({ pdp: pdpUrl, fetch: mtlsFetch, events });      // 끝낼 때 await events.flush(); events.close()
```

## PEP Agent의 재평가 받기 (로컬 명령 경로)

같은 호스트의 PEP Agent에 붙은 앱은 Agent가 받은 F5 `reevaluate`(대상 사용자·서비스·기기·세션의 컨텍스트가 바뀜, 예: 위험 점수 상승)를 받아 자기 캐시에서도 그 대상의 결정을 버려야 합니다. `Listen`이 Agent의 로컬 명령 경로(`GET /pep/v1/local/commands?caps=reevaluate`)를 긴 폴링해 다음을 합니다.

1. `params.context_revision`이 있으면 `NoteContextRevision` → 그보다 오래된 컨텍스트로 내린 허용은 캐시하지 않고 한 번 더 물음(늦은 허용 거절)
2. `Invalidate(대상 종류, id)` → 다음 요청은 PDP에 새로 물음
3. 앱 콜백 `OnReevaluate` 호출(긴 연결을 다시 판단하는 곳), Agent에 ok로 답함. Agent의 F5 ACK는 이 답을 기다려 `applied`가 됨(답이 없으면 `failed` `app_unreachable`)

```go
go c.Listen(ctx, pepsdk.ListenConfig{
    Agent: "http://127.0.0.1:8280", // PEP Agent 루프백 주소(PDP로 Agent를 쓰면 같은 값)
    App:   "my-app",
    OnReevaluate: func(ctx context.Context, cmd pepsdk.Command) {
        log.Printf("reevaluate %s/%s revision %d", cmd.TargetType, cmd.TargetID, cmd.ContextRevision())
    },
    // 세션을 끝내는 명령도 받으려면(선택): Ends에 이름, OnCommand가 세션을 끝내고 답함.
    // 자기 차단을 따로 두는 앱은 "release_control"도 적어 해제를 받는다(Command.ControlID·ControlRevision·EffectExpiresAt)
    Ends:      []string{"revoke_session"},
    OnCommand: func(ctx context.Context, cmd pepsdk.Command) pepsdk.CommandResult { return pepsdk.CommandResult{OK: true, Ended: endSessions(cmd.TargetID)} },
})
```

```java
LocalCommands l = LocalCommands.start(client, LocalCommands.Config.of("http://127.0.0.1:8280", "my-app")
    .withOnReevaluate(cmd -> log.info("reevaluate {}/{} revision {}", cmd.targetType(), cmd.targetId(), cmd.contextRevision())));
// 앱을 멈출 때 l.close() (Agent가 이 앱을 더 기다리지 않음)
```

```ts
import { listen, contextRevision } from "@k-ztop/pepsdk";
const l = listen(client, { agent: "http://127.0.0.1:8280", app: "my-app", onReevaluate: (cmd) => console.log(cmd.target_type, cmd.target_id, contextRevision(cmd)) });
// 앱을 멈출 때 await l.stop()
```

하위 호환: `caps`에 `reevaluate`를 적은 앱에만 넘기므로 예전 앱(PAM 확장 등)은 그대로입니다. 예전 Agent는 `reevaluate`를 넘기지 않으므로 새 SDK가 붙어도 아무 일이 없고, 캐시는 예전처럼 `ttl`까지 삽니다. 받는 앱이 없으면 Agent는 예전처럼 바로 `applied`로 답합니다.

## Java·TypeScript

같은 계약(F1 단건·다건, ttl 캐시·`invalidate`·`flush`, failsafe 3종, 의무 `Enforcer`, `stepUp`, 결정 토큰 검증)을 Java와 TypeScript로도 냅니다. 둘 다 의존성이 없습니다.

결정 토큰 검증은 Go `dtoken`과 같은 검증 프로파일입니다: 서명(ES256·ES384·EdDSA·RS256·PS256만, none·HMAC 거부, 모르는 kid면 JWKS 한 번 다시 읽음)과 iss·aud·sub(ztop_idp)·sid·자원·동작·exp/nbf/iat(허용 오차 30초)·cnf(제시한 인증서의 x5t#S256)·정책 리비전·폐기 세대·jti 폐기·max_age·처리할 수 있는 의무(`obl`)를 모두 맞춰야 쓰고, 하나라도 어긋나면 "PDP에 다시 물음"입니다(거부가 아님). 의무 params는 서명된 `ztop_obl`에서 씁니다.

| | 결정 토큰 |
|---|---|
| Java | `DecisionToken.verify(token, new DecisionToken.JwksSource(jwksUri, http, null), expect)` → 클레임 `Map`, 못 쓰면 `DecisionToken.Rejected`. `certThumbprint(der)` |
| TypeScript | `dtoken.verify(token, new dtoken.JWKSSource(jwksUrl, mtlsFetch), expect)` → `Claims`, 못 쓰면 `dtoken.Rejected`. Web Crypto라 Node 20+·브라우저. `await dtoken.certThumbprint(derOrPem)` |

| | 위치 | 빌드·시험 | mTLS |
|---|---|---|---|
| Java (17 이상) | `java/` (`kr.ztop.pepsdk`) | `gradle build`(`selfTest`가 가짜 PDP로 시험) | 앱이 넘기는 `HttpClient`의 `SSLContext` |
| TypeScript (Node 20 이상) | `ts/` (`@k-ztop/pepsdk`) | `npm run build`(tsc), `npm test`(node --test) | 앱이 넘기는 `fetch`(예: undici `Agent`에 PEP 인증서) |

```java
var c = new Client(Client.Config.of("https://default.ztop.example/pdp", mtlsHttpClient).withFailsafe(Failsafe.CACHE));
Decision d = c.evaluate(new Request(new Entity("user", sub, Map.of("device_id", dev)),
    new Entity("web_page", "/doc", Map.of("n2sf_grade", "O")), new Action("read"), Map.of("session_id", sid)));
if (new Enforcer(Map.of("watermark", o -> addWatermark(o)), Set.of()).enforce(d).ok()) { /* 통과 */ }
```

```ts
const c = new Client({ pdp: "https://default.ztop.example/pdp", fetch: mtlsFetch, failsafe: "cache" });
const d = await c.evaluate({ subject: { type: "user", id: sub }, resource: { type: "web_page", id: "/doc" }, action: { name: "read" } });
if ((await new Enforcer({ watermark: addWatermark }).enforce(d)).ok) { /* 통과 */ }
```

## 아직 없는 것 (다음)

- F5 등록·제어 연결을 SDK가 직접 하기(지금은 PEP Agent의 `connect`, 앱은 Agent의 로컬 명령 경로로 받음). Agent 뒤 앱의 F3를 Agent 로컬 이벤트 창구로(ztop-rbi가 만드는 창구가 들어온 뒤)
- Envoy·게이트웨이용 헬퍼(PEP Agent `extauthz` 사용)
- 결정 토큰을 받아 F1을 건너뛰는 흐름의 묶음 헬퍼
