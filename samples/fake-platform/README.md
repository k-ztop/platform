# 시험용 가짜 플랫폼 (ztop-sample-fake-platform)

Fake K-ZTOP platform for testing the caller and feed samples

> **시험 도구다. 배포하지 않는다.** 토큰 서명을 확인하지 않고(ID 토큰에서 `sub`·`acr`만 읽음) 모든 상태를 메모리에 둔다. 루프백 주소에서만 듣는다.

[호출 샘플](../pep-callers/)과 송신 샘플을 실제 설치 없이 개발·시험하려고, PEP Agent 창구와 PIP 수집 창구를 **같은 요청·응답 모양**으로 흉내 내고 데모 정책으로 판단한다.

| 창구 | 경로 |
|---|---|
| AuthZEN REST (P1·P2) | `POST /access/v1/evaluation`, `/tenants/{t}/access/v1/evaluation` |
| OPA Data API 호환 (P3) | `POST /v1/data/<경로>` - AuthZEN 입력 또는 HTTP 입력(Envoy OPA 플러그인·`request.http`), `/allow`로 끝나면 불리언 |
| NGINX auth_request (P6) | `GET /auth_request` + `X-Original-URI` → 204·401(`WWW-Authenticate`, RFC 9470)·403 |
| gRPC AccessService (P7) | `-grpc-listen` |
| PIP 내부 수집 | `POST /pip/v1/ingest` (CloudEvents 배열) |
| PIP REST (I2) | `POST /context/v1/sources/{source}/records` 또는 옛 `POST /pip/v1/sources/{source}/events` (SIEM 레코드 또는 CloudEvents 배열) → 202 받은 수·버린 수·이유 |
| PIP 묶음 (I3) | `POST /context/v1/sources/{source}/records:bulk` 또는 옛 `POST /pip/v1/sources/{source}/bulk` (NDJSON, gzip, 10 MB·1만 줄) → 줄마다 결과, `Idempotency-Key` 같으면 같은 답 |
| syslog (I1) | `-syslog-listen` (RFC 5425 길이 앞머리, 줄바꿈 구분도 받음, CEF·JSON) |
| Kafka (I4) | `-kafka-brokers`·`-kafka-topic` 구독, 처리 뒤 위치 기록 |
| F5 Connect (실제 PEP Agent용) | `POST /pep/v1/registrations`, `POST …/peps/{id}/status`, `GET …/config`, `GET …/commands?wait=&after_seq=`(긴 폴링), `POST …/commands/{cid}/ack` - PEP Agent `-pdp-url`·`-f5-url`을 이 주소로 두면 등록·명령·응답이 된다. 모르는 `pep_id`(Agent가 상태 폴더에 기억한 것)도 받아 주고, 명령 순번은 시각을 따라 늘어 가짜 플랫폼을 다시 켜도 이어진다 |
| 시험 도움 | `GET /fake/token?sub=&acr=` (서명 없는 시험 토큰), `POST /fake/reset`, `GET /fake/events`, `GET /fake/peps`(등록된 PEP·보낸 명령·응답), `POST /fake/commands` `{type, target{type,id}, params, control_id, control_revision, effect_kind, effect_expires_at}`(F5 명령을 손으로, 예 `block_subject`·`revoke_session`·`release_control` - 제어 id·해제는 spec `pep_command.v1`), ACK의 `error_code`·`applied_revision`도 `/fake/peps`에 남김 |

**데모 정책**: 공개(O) 허용 · 민감(S) 허용 + `mask` · 기밀(C) 인증 수준 3 필요(추가 인증) 뒤 허용 + `watermark`·`session_ttl` · 사건 `login_failure` 1분에 5번이면 민감도 추가 인증 · `av_off`이면 민감·기밀 `DENY_DEVICE` · `risky_ip`이면 `DENY_BLOCKED`. 같은 출처·ID의 사건은 한 번만.

- **사건 뒤 F5 재평가**: PCH(예전 PIP) 수집이 사건을 받을 때마다 등록된 PEP Agent 모두에 `reevaluate user/<사용자>`를 보낸다(실제 플랫폼의 대응 엔진이 신호 뒤 하는 일). 그래서 Agent의 허용 캐시(5초)를 기다리지 않고 다음 요청이 새 판단을 받는다.
- **자원 등록부** `-resources-file`(JSON `[{id 또는 name, n2sf_grade, obligations}]`): 관리 서버에 등록한 자원처럼 `resource.id` 또는 `properties.name`으로 등급을 주고, 허용 때의 의무를 등급 기본값 대신 정한다(예: PAM 서버는 `record`·`clipboard_block`). 아래 내용을 `resources.json`으로 저장하고 `-resources-file resources.json`으로 넘긴다.

  ```json
  [
    {"id": "srv-01", "n2sf_grade": "S", "obligations": [{"type": "record"}, {"type": "clipboard_block"}]},
    {"name": "notice", "n2sf_grade": "O"}
  ]
  ```

  `id`는 요청의 `resource.id`, `name`은 `resource.properties.name`과 견준다. `n2sf_grade`는 `O`(공개)·`S`(민감)·`C`(기밀)이고, `obligations`를 빼면 등급 기본 의무를 쓴다.

```bash
cd samples/fake-platform && go run ./cmd/ztop-sample-fake-platform -listen 127.0.0.1:8280 -grpc-listen 127.0.0.1:8281 -syslog-listen 127.0.0.1:6514
go test ./...    # 정책·창구·수집 형식·gRPC·Kafka(kfake)·F5(긴 폴링·응답·모르는 PEP)·자원 등록부
```
