# ztop-pdp

정책 결정 지점 (OPA 내장, F1 AuthZEN)  
Policy Decision Point

- 성숙도: `development` (`metadata.yaml`)
- 이미지: `ztop-pdp` - 보류(최종 연차)

## 빌드 / Build

저장소 맨 위 폴더에서 실행합니다.

```bash
make build      # 전체 빌드. PDP는 .build/bin/ztop-pdp
make run-pdp    # 시험용 정책으로 127.0.0.1:8181에 띄움 (개발용)
```

PDP만 시험하고 빌드하거나 `make`가 없을 때(예: Windows)는 Go 명령을 씁니다. 결과는 저장소 맨 위의 `.build/`에 생깁니다.

```bash
cd runtime/pdp
go vet ./...
go test ./...
go build -o ../../.build/ ./cmd/ztop-pdp
```

## 동작 (2026-10-18)

| 경로 | 내용 |
|---|---|
| `POST /access/v1/evaluation` · `/access/v1/evaluations` | F1 AuthZEN 1.0 (거부 = 200 + `decision:false`, 오류는 문자열 400·401·403·500). 다건 `execute_all`·`deny_on_first_deny`·`permit_on_first_permit` |
| `GET /.well-known/authzen-configuration` | 메타데이터 (`policy_decision_point` = `<public-base>/pdp`) |
| `GET /.well-known/jwks.json` | 결정 토큰 공개키 |
| `POST /access/v1/token-revocations` | 결정 토큰 폐기(spec [draft]): 세션·주체·jti - 구성요소 인증서(PEP 인증서는 403) 또는 `-insecure` |

- 판단: `runtime/toolchain/policy` - 번들(관리 서버 정책 세트 내용 + `profiles`) → Trust Algorithm ①정책 규칙(OPA, 판단 계약) ②N2SF 등급 ③위험 임계치 ④의무. C·S 자원은 **PEP 속성 계약 밖 속성을 지우고** 판단. 테넌트 번들에 정책 모델이 있으면 모델 판정 공식으로 판단하고, 응답 `context.result`(permit·permit_conditional·pending·deny·error)와 결정 이벤트 `model`·`site`·`matrix_cell`·`stages`를 냅니다. 허가의 의무를 호출한 PEP가 수행할 수 없으면(Pep.spec.capabilities) `DENY_OBLIGATION_UNSUPPORTED`.
- F2·F3 호출 인증서: `-mtls-cert`·`-mtls-key`·`-mtls-ca`로 PIP와 events를 부름(PIP·events가 `-client-ca`를 켠 경우 필요).
- 신뢰도 예외: 번들 `trust_exceptions`(관리 서버가 Published만 넣음)에서 요청 주체·자원 ID가 정확히 같고 `valid_from` ≤ 지금 < `valid_until`인 예외의 `skip_steps`를 적용. `risk_threshold`는 ③위험(거부·위험 정보 없음·추가 인증 구간)을 건너뛰고, `device_posture`는 정책에 `input.trust_exception.skip_steps`로 넘김. ②등급·인증 강도 최소·정책 규칙은 건너뛰지 않음. 허용되면 근거 코드 `TRUST_EXCEPTION`, 결정 이벤트 `trust_exceptions`에 이름. 와일드카드·빈 ID·알 수 없는 단계가 있으면 번들 적재 실패.
- 결정 ttl 상한(⑤ 일부): 허용 ttl = min(정책 ttl, `decision_ttl_max`, 적용한 신뢰도 예외의 `valid_until`까지 남은 시간, 판단에 쓴 F2 값 중 가장 이른 `expires_at`까지 남은 시간). 세션 남은 시간·재인증 만료는 v0.2 결정 뒤.
- 평가 오류는 거부: 속성을 알 수 없으면 `EVAL_ATTRIBUTE_MISSING`(값 없음·PIP 연결 안 됨), 유효 기간이 지났으면 `EVAL_ATTRIBUTE_EXPIRED`(F2 `missing` 근거 EXPIRED) - 위험점수가 없는 C·S 자원(`risk_unavailable`)과 등급 규칙이 있는데 인가 등급을 모를 때. 정책 실행 오류·판단 계약 위반은 `EVAL_POLICY_ERROR` 거부(200 + `decision:false`, 경고 로그) - 예전처럼 500을 돌려 PEP failsafe로 빠지지 않음.
- PEP 신원 = mTLS 클라이언트 인증서(URI SAN `urn:ztop:pep:<id>` 또는 CN). `context.pep_id`가 다르면 403. PEP 인증서(URI SAN `urn:ztop:pep:`)는 테넌트에 등록을 마친 PEP(관리 API Pep, `enrollment: enrolled`)이고 보낸 인증서가 등록 때 고정된 인증서(`cert_fingerprint`, 고정이 없으면 아무 인증서)일 때만 판단을 받고, 아니면 403이다. 관리 서버의 F5 규칙과 같아서, 등록 토큰을 다시 발급한 PEP(`issued`)·등록 전(`pending`)·폐기(`revoked`)·삭제된 PEP의 인증서는 거절된다. `enrollment`가 없는 항목(개발용 `-peps-file`)은 받는다. 받지 못하는 PEP가 오면 목록을 바로 한 번 다시 읽는다(5초에 한 번까지): 막 등록했거나 인증서를 갱신한 PEP가 기다리지 않게. 목록은 30초마다 다시 읽으므로 다시 발급·삭제는 30초 안에 반영된다. 첫 목록을 읽기 전에는 모두 받는다(관리 서버가 아직 안 떠도 판단은 계속). PEP URI가 없는 구성요소 인증서(내부 CA)는 그대로 받는다. `-insecure`(개발용)만 인증서 없이 받습니다. TLS를 끝내는 프록시(Traefik) 뒤에서는 `-trusted-proxies`(`ZTOP_PDP_TRUSTED_PROXIES`, 쉼표 목록)에 있는 주소에서 온 요청만 `X-Forwarded-Tls-Client-Cert`(passTLSClientCert, URL 인코딩 PEM, 목록이면 첫 번째)를 읽고 `-client-ca`로 검증(유효 기간 포함)한 뒤 같은 규칙을 적용합니다(IN-01). 직접 mTLS가 우선이고, 목록 밖 주소의 헤더는 무시합니다. 결정 토큰 폐기 API도 같습니다.
- 결정 토큰: 허용 + 클라이언트 인증서가 있을 때만, 의무는 종류(`obl`)와 params(`ztop_obl`)를 함께 담음, ES256 인스턴스 키(결정 전 임시), `cnf.x5t#S256` = PEP 인증서.
- 토큰 폐기: PDP는 발급한 토큰(jti·sub·sid·만료)을 만료까지 기억하고, 폐기 요청에 맞는 미만료 토큰을 `token_revocations`에 기록(`-revocation-dsn-file`, 없으면 메모리). 새 폐기 세대(`rev_gen`)를 이후 토큰에 넣고 5초마다 표의 최신 세대(관리 서버가 쓴 것 포함)를 읽음. 토큰에 `auth_time`(F1 `subject.properties.auth_time`이 있을 때). 인스턴스가 여럿이면 기억은 인스턴스별이라 폐기 요청을 모든 인스턴스에 보내야 함(다음: 공유 표에서 jti 찾기).
- F2: `-pip-url`(위험점수 `risk.score`, 인가 등급 `n2sf.clearance`), F3: `-events-url`로 `kr.ztop.decision.v1`(상관키 requestid·decisionid·policyrev·pepid).
- 판단 이벤트 요약: `-decision-events`(`ZTOP_PDP_DECISION_EVENTS`) 기본 `aggregate`면 같은 주체·자원·동작·결과·정책 판·PEP·세션의 O 등급 단순 허용은 창(`-decision-window`, 기본 1분)마다 첫 판단만 전부 남기고 나머지는 세어, 창이 끝날 때 `aggregate {count, first_time, last_time, window_s}`를 단 이벤트 하나로 남김. 거부·step_up·조건부 허용·신뢰 예외·C·S 등급은 언제나 하나씩. `all`이면 모든 판단을 하나씩(판단 하나에 events 표 약 2KB). 설치 답변 `decisionEvents`로 정함(PEP Agent 집행 이벤트도 같은 값).
- 결정 토큰: 요청에 `subject.properties.issuer`가 없으면 허용에 결정 토큰을 붙이지 않음(정상 응답). PEP마다 처음 한 번만 정보 로그를 남김.
- 설정: 플래그 또는 `ZTOP_PDP_<이름>` 환경 변수. `-listen`이 없으면 예전 껍데기처럼 포트 없이 대기(설치기 호환).
- 시험: `server/conformance_test.go`가 testkit T-AZN·T-TOK·T-PERF를 mTLS로 돌림.
- 번들 받기: `-bundle-url`·`-policy-set`이면 관리 서버 `GET /bundles/v1/{set}/latest`를 `If-None-Match`로 주기 조회(10초)하고, `X-Ztop-Bundle-Signatures`를 `-bundle-keys`(PEM 공개키) 키로 검증·본문 digest = ETag 확인 뒤 바꿔 끼움. 실패하면 이전 번들 유지. `stub-hs256`은 `-bundle-allow-stub`(개발용)에서만. 토큰은 `-bundle-token-file`(runtime 역할).
- 파일 번들(분리망, `-bundle-file`): 서명된 형식 `{"format":"ztop-bundle-file/v1","manifest":{"type":"ztop-bundle-manifest/v1","revision","engine","digest","created_at","not_after"},"signatures":[{alg,kid,sig}],"content":{…}}`만 받음. `signatures`는 `manifest`의 정규 JSON(`policy.Canonical`)에 대한 ES256 서명(번들 서명 키, `-bundle-keys`로 검증), `manifest.digest`는 정규화한 `content`의 `sha256:<hex>`. 그래서 리비전·유효기간·내용이 한 서명에 묶임. `type`·`revision`·`digest`는 필수, 모르는 manifest 항목이 있으면 거부. 만드는 기준 구현은 `server.SignFileBundle`. 서명 없음·변조·신뢰하지 않는 키·형식 오류는 거부하고 이전 번들 유지(5초마다 파일 변경 확인). 시작할 때 거부되면 번들 없이 떠서 모두 `DENY_NO_POLICY`로 거부(파일을 읽을 수 없으면 종료). 서명 없는 예전 형식 `{revision, engine, content}`(testkit `fixture bundle`)과 `stub-hs256`은 `-bundle-allow-stub`(개발용)에서만.
- 리비전 역행 거부(파일·가져오기 공통): 정책 세트(`<tenant>:<set>`)마다 적재한 가장 높은 `@n`보다 낮은 번들, 같은 리비전인데 내용(digest)이 다른 번들은 거부. `-bundle-state-file`(`ZTOP_PDP_BUNDLE_STATE_FILE`)을 주면 그 값을 파일에 남겨 재시작 뒤에도 거부하고, 기록에 실패하면 번들을 적재하지 않음. 없으면 프로세스가 사는 동안만(시작 때 경고). 상태 파일이 깨져 있으면 시작하지 않음. 관리 서버 DB가 되돌아가 리비전이 낮아지면 상태 파일을 지우고 PDP를 다시 시작해야 함. 가져오기 경로의 리비전은 서명 밖 헤더(`X-Ztop-Bundle-Revision`)라 TLS 구간 보호에 기댐.
- 번들 유효기간: `manifest.not_after`(서명 대상, 없으면 만료 없음)가 지나도 `-bundle-expiry-grace`(`ZTOP_PDP_BUNDLE_EXPIRY_GRACE`, 기본 24h) 동안은 경고 로그를 남기며 계속 쓰고, 그 뒤에는 번들이 없는 것처럼 모든 판단을 `DENY_NO_POLICY`로 거부(오류 로그, 분당 1회). 더 새 번들이 적재되면 풀림. 이미 `not_after`+유예가 지난 번들은 적재하지 않음. 가져오기 경로의 번들은 유효기간이 없음(10초마다 관리 서버에서 받음).
- PEP 속성 계약: `-bundle-url`이 있고 `-peps-file`이 없으면 관리 API `GET /mgmt/v1/peps`(runtime 역할 `Pep:list`, 번들과 같은 토큰)를 30초마다 모든 쪽을 읽어 바꿔 끼움. 읽기에 실패하면 마지막 목록으로 계속 판단(B8).
- 주체 토큰: `-idp-file`(`[{name, issuer, jwks_uri, audiences, claim_mappings:[{from, to}]}]`)의 발급자가 낸 토큰을 PEP가 `subject.properties.id_token`으로 보내면 서명(JWKS, 모르는 kid면 다시 받음)·`iss`·`aud`·`exp`/`nbf`/`iat`(허용 오차 60초)·`sub`(=`subject.id`)를 확인하고 issuer·acr·amr·auth_time·sid·매핑 클레임(점 경로)을 주체 속성으로 씀 - PEP 속성 계약 필터 뒤에 넣으므로 계약 없는 PEP에서도 C·S 판단에 쓰임. 토큰 자체는 요청에서 지움. 확인 실패는 `DENY_TOKEN_INVALID`이고, 발급자 목록이 없는데 토큰이 오면 그것도 `DENY_TOKEN_INVALID`(검증 안 된 주체로 판단하지 않음). `-idp-file`이 없고 `-bundle-url`이 있으면 발급자 목록은 관리 API의 IdentityProvider(oidc, `issuer`·`trust.jwks_uri`가 있는 것)와 그것을 가리키는 ClaimMapping 규칙이고, `-mgmt-interval`(기본 30초)마다 다시 읽습니다(jwks_uri가 같은 발급자는 받은 키 유지). 리소스에 aud가 없어 `-idp-audiences`로 정합니다(비우면 확인 안 함).
- 남은 것: 결정 캐시·F4 무효화, PEP 계약을 관리 API에서 읽기, 마스킹.
- 정책 엔진 SPI: 허용 정책은 엔진 뒤에서 평가합니다. OPA(rego)는 내장이고, `engine: external` 정책은 `-engines`(`ZTOP_PDP_ENGINES`)로 켠 어댑터가 평가합니다. 어댑터는 `authzen`(외부 AuthZEN 1.0 PDP, `source.inline` = `{"type":"authzen","url":"https://…"}`)과 `provider`(엔진 Provider, `ztop.spi.engine.v1.PolicyEngineService`, mTLS는 `-mtls-*`, `{"type":"provider","provider":…,"endpoint":"host:port","server_name":…}`)입니다. 외부 엔진에는 AuthZEN 요청(subject·resource·action·context)만 갑니다. 답하지 못하면 평가 오류로 거부합니다(EVAL_POLICY_ERROR). 엔진이 켜지지 않은 PDP는 그 번들을 받지 않습니다. cedar·xacml은 0.9에 엔진이 없어 게시 검증(정책 도구 validate `engine_unavailable`)에서 거부합니다.

## 중앙과 단절됐을 때

중앙(관리 서버)과 끊긴 PDP 는 N2SF **C·S 등급 자원을 판단하지 않고 거부**하고(`DENY_GRADE_DISCONNECTED`, 의무·판단 토큰 없음, ttl 0), **O 등급은 갖고 있는 번들로 판단**한다. 등급은 번들이 정한 값(사이트 자원 카탈로그가 요청 값보다 우선)이라, PEP 가 등급을 빼고 물어도 C·S 는 로컬에서 허용되지 않는다. 번들 자체의 유효기간과 유예(`-bundle-expiry-grace`)가 끝나면 O 도 거부된다(`DENY_NO_POLICY`).

| 옵션 | 뜻 |
|---|---|
| `-central-disconnect-after <기간>`(`ZTOP_PDP_CENTRAL_DISCONNECT_AFTER`) | `-bundle-url` 과 함께. 번들 폴링이 이 기간 동안 한 번도 성공하지 못하면 단절로 본다. 성공 = 200 또는 304 이고 받은 번들이 서명·다이제스트·리비전 검사를 통과. 오류 응답, 검사에 걸린 번들은 접촉으로 치지 않는다. 시작 직후 첫 성공 전에도 단절이다. 기본 60초(폴링은 10초마다), 0 = 이 규칙을 쓰지 않음. `-bundle-url` 이 없는 PDP(번들 파일, `-no-central-link`)에는 기본값이 적용되지 않고, 그런 PDP 에 이 옵션을 직접 주면 시작하지 않는다 |
| `-no-central-link`(`ZTOP_PDP_NO_CENTRAL_LINK=true`) | 중앙 연결이 아예 없는 PDP(분리 구간 안에서 서명 번들 파일만 받는 로컬 PDP). 항상 O 만 판단하고 C·S 는 거부. `-bundle-url` 과 같이 줄 수 없다 |

단절된 PDP 는 판단 결과와 상관없이 모든 F1 응답(단건·다건)에 `Ztop-Central-Link: down` 헤더를 붙인다. 이 헤더를 본 PEP 는 캐시에 남은 C·S 허용을 바로 버려야 한다.

`-metrics` 가 켜져 있으면 `ztop_pdp_central_link_up`(1 연결, 0 단절). 상태가 바뀔 때 로그 한 줄(`central link down`/`central link up`). `/metrics` 는 같은 서버의 수집기에만 답한다(loopback 연결, 전달 헤더 없음, TLS면 `-client-ca` 가 확인한 구성요소 인증서). 나머지는 403.

## PCH 정책 컨텍스트 반영 (M3, 2026-10-20)

- 주체(사용자)의 위험 점수가 없으면 그 기기의 위험 점수로 메우지 않는다. 기기 점수는 지금처럼 더 위험한 쪽으로 함께 보되(`DENY_RISK`), 주체 자신의 점수가 없다는 사실은 정책 입력 `RiskIncomplete`로 따로 넘어가 `risk_unavailable: deny` 칸(N2SF S·C 등)은 `EVAL_ATTRIBUTE_MISSING`으로 닫힌다. 고치기 전에는 기기의 기준 규칙 0점 때문에 사용자 위험이 없어도 S가 허용됐다(시험 서버 실측 2026-10-20). **현행 동작 변경**: 위험 점수가 없는 사용자는 이제 S·C에서 막힌다.
- 기기 쪽 "없음" 이유가 주체의 값을 가리지 않는다(대상별로 모은 뒤 합침).
- MAC으로만 아는 기기: `subject.properties.device_id_kind: mac`이면 `device_id`(MAC)를 정규화해 PCH에 `authority: mac`으로 묻는다(관리 기기 목록 = `device.posture` `mac_addresses`). 찾으면 정책 입력 `DeviceAssurance = low` - 기기 조건은 S까지만, C는 `DENY_DEVICE` + `DEVICE_ID_WEAK`. 못 찾거나 모호하면 `unmanaged` - `DENY_DEVICE` + `DEVICE_NOT_MANAGED`(정책 모델의 제한 접근이 기기 조건을 대신하는 칸은 PEP가 의무를 할 수 있을 때 그대로 적용, 근거 코드에 함께 남김). PCH 오류는 전처럼 `EVAL_*`. F2(`/pip/v1/attributes`)만 쓰는 PDP는 MAC을 풀지 못해 `DEVICE_NOT_MANAGED`가 된다. `device_id`처럼 PEP 속성 계약 안에서만 쓴다.
- 대상별 값: 정책 입력 `input.entity_attributes.subject`·`.device`에 대상마다 읽은 값이 그대로 들어간다. `input.attributes`에는 기기 값 가운데 posture·위험·대응 속성만 정해진 규칙(더 엄격한 쪽)으로 합치고, 그 밖의 기기 값은 넣지 않는다(같은 이름의 사용자 값으로 쓰이지 않음). 정책이 `input.entity_attributes.device["x"]`를 읽으면 PDP가 그 이름을 기기에게만 묻는다(required_context, 대상마다 필요한 이름만: 주체에는 `input.attributes`·`entity_attributes.subject` 이름, 기기에는 `entity_attributes.device` 이름과 합치는 posture·위험·대응 속성). 메타데이터로 `required: true`인 값이 없으면 정책을 돌리기 전에 `EVAL_ATTRIBUTE_MISSING`(만료면 `_EXPIRED`) + PCH 이유 코드. 번들을 적재하면 `"msg":"bundle required_context"`에 대상별 목록을 남긴다(작성법은 `runtime/toolchain/README.md`).
- F2 응답의 `source`·`observed_at`·`stale`을 버리지 않는다. `stale: true` 값은 기본으로 없음(`STALE`)으로 본다(`-stale-as-missing`, 기본 켜짐, `false`로 예전 동작).
- `-pip-context-api`(실행 파일 기본 꺼짐, **설치판은 켬** 2026-10-21): F2 대신 PCH의 `POST /context/v1/query`로 읽는다. 값의 유효 기한은 `usable_until`(만료와 최대 나이). 결정 context에 `context_snapshot_id`·`context_revisions`를 남기고, 판단 중 revision이 바뀐 permit은 버리고 한 번 더 판단한다(두 번째도 바뀌면 `POLICY_CONTEXT_INCOMPLETE`).
- `-pip-context-unknown-quality missing|use`(기본 `missing`, 설치판 `use`): 품질 근거가 없는 값(`unknown`: 예전 `/pip/v1`·피드·대응 엔진이 쓴 값)을 `missing`이면 `QUALITY_INSUFFICIENT`로 없음, `use`면 F2처럼 쓴다. 설치판은 F2로 읽던 때와 같은 결정을 내도록 `use`다. 엄격하게 가려면 정책을 검토한 뒤 `missing`.
- revision은 `/context/v1`로 커밋된 관측만 올린다. 예전 경로 값의 변화는 기존 무효화 신호로 처리된다.
