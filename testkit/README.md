# testkit - K-ZTOP 적합성 시험

K-ZTOP 표준 API(F1~F5, M1~M9)와 B과제(KISA 통합연동) 시험 항목을 자동 시험으로 만든 것입니다(아키텍처 v0.3 6절 `testkit/`). 구성요소는 **공개 API로만** 시험하므로, 같은 시험이 ① 구성요소 자기 `go test` 안(시험 서버를 띄워서)과 ② 설치된 환경(`ztop-testkit run`)에서 똑같이 돕니다.

- 시험 ID: `T-<분류>-<번호>`. 전체 목록은 [CASES.md](CASES.md) (`ztop-testkit list -md`로 생성).
- 결과: `PASS` · `FAIL` · `NOTIMPL`(대상·경로가 아직 없음) · `SKIP`(이번 실행에 설정 안 됨). NOTIMPL을 FAIL과 나눠, 뼈대(stub) 런타임에 돌린 결과가 그대로 **구현 순서**가 되게 했습니다(`-format md`의 "구현 순서").
- 근거 열: B과제 시험(UT-xx·IT-xx), 함수 목록 행(ZT-xxx), 결정(Dnn), 명세 절.

## 분류

| 분류 | 대상 | 내용 | 건수 |
|---|---|---|---|
| T-SCH | spec | 명세 스키마 컴파일, 고정 정책 자료가 스키마·카탈로그에 맞는지 | 3 |
| T-AZN | pdp | F1 AuthZEN 1.0: 메타데이터·단건·다건·오류(문자열 400)·X-Request-ID·Trust Algorithm 판단 표·step_up·속성 계약·위험 임계치 | 14 |
| T-PERF | pdp · pip · events | **기본 성능 측정**(RT-30·EX-02 참고값, 클라이언트 측·네트워크 포함): F1 단건 순차 평균, 단건 8개 동시·다건 10건 묶음, F2 조회 4개 동시, F3 50건 묶음 처리량 - p50·p95·p99·최대·초당 처리량을 기록하고 넉넉한 상한(p95 F1 200ms·다건 300ms·F2 100ms·F3 묶음 1초)만 판정 | 5 |
| T-TOK | pdp | 결정 토큰: JWKS, 서명·클레임·만료, **검증 프로파일 음성 시험**(테넌트·자원·행위·주체·세션·인증서·만료·의무·폐기 세대 바꿔치기, 위조·alg none) | 5 |
| T-PIP | pip | F2 속성 조회: 형식, NO_SOURCE, risk.score, max_age→stale, 400 Problem | 6 |
| T-SSF | pip | F4 SSF 수신: 설정 메타데이터, 미등록 송신자·서명 위조·jti 재전송·오래된 iat·aud 불일치 거부, 정상 202, 신호로 risk.score·device.posture 갱신(KF-PIP-13) | 9 |
| T-EVT | events | F3 발행: 묶음 접수, 중복 제거, 부분 접수, 유형별 필수 확장·data 스키마, 빈 묶음 400 | 6 |
| T-DIS | pepagent | **통신 단절 시나리오**: failsafe deny·cache·allow(C·S 금지), 500·지연·복구, ttl 0 캐시 금지 | 8 |
| T-CNX | pepagent | **F5 Connect 클라이언트**(REST) - 가짜 F5 제공자 상대: 등록(토큰은 헤더만)·상태 주기·설정 ETag 적용·명령 revoke_session(세션·사용자 대상)·block_subject(DENY_BLOCKED)·만료·중복·순번 보고, 보낸 본문의 명세 형식 | 9 |
| T-CON | tool | **Java↔Go 계약**(MS-6): 정규 JSON 바이트 일치(벡터 파일 공유), 검증·시뮬레이션·번들 생성 | 4 |
| T-KISA | adapter | **B과제 호환 어댑터**: 별칭표, 판단·STEP_UP·신뢰도=100-위험점수·속성·JWKS·이벤트, 미지원·범위 밖·비공개 501, 비밀값 버리기 | 14 |
| T-PEP · T-MGT | mgmt | F5 REST·관리 API 인증 음성 시험 (관리 서버 세션 몫의 계약 확인) | 6 |
| T-PRV | spec | Provider 매니페스트 형식·슬롯 이름 | 1 |
| T-CRY | crypto | ztop-crypto(KR-12): 암호 프로파일 허용 목록, 알고리즘마다 서명·검증 왕복(ML-DSA 포함), 프로파일 밖 알고리즘 거부, 키 감싸기, JWKS·키 목록에 비밀 없음, PEP 인증서 발급(URI SAN·CSR 위조 거부) | 8 |
| T-NST | pdp · pepagent · tool | **NIST SP 1800-35 시나리오 판단 표**(정책모델 설계 8.5): B-1·D-1 허가, B-8·D-8 민감 자원 추가 인증, F-1~F-4 위험 상승 신호 → 거부, F-5 회복 → 허가(PDP+PIP), F-14~F-17 기기 격리(PB-6) → 거부, B-7·D-7 짧은 ttl 만료 후 재판단, 정책 모델 고정본(`fixtures/model.go`)으로 C-6 개인 기기·H-6 원격 제한 접근(조건부 허용, KR-35)과 C-4 기기 미준수 거부. PB-4 세션 종료는 대응 엔진 시험(`runtime/pip`) | 9 |
| T-LDP | ldap | ztop-ldap: RootDSE, bind 성공·실패·빈 비밀번호 거부, 익명 검색 거부, 사용자·그룹·복합 필터 검색, 쓰기 거부(53), 테넌트 분리 | 7 |

## 고정 정책 (fixtures/)

값까지 확인하는 시험(`Fixture: true`)은 대상이 **시험용 고정 정책**을 읽은 상태를 전제로 합니다.

| 파일 | 내용 | 읽는 쪽 |
|---|---|---|
| `conformance.rego` | 정책 규칙(Trust Algorithm ①). 판단 계약 KR-1 | 번들 안 |
| `ztop-testkit fixture bundle` | 번들 `{revision, engine, content}` - 관리 서버 정책 세트 내용 형식 + `profiles`(KR-2) | `ztop-pdp -bundle-file` |
| `ztop-testkit fixture attributes` | PIP 씨앗 값(risk.score·n2sf.clearance·hr.department) | `ztop-pip -seed-file` |
| `ztop-testkit fixture peps` | PEP 속성 계약(Pep.spec.attribute_contract) | `ztop-pdp -peps-file` |
| `contract/canonical.json` | 정규 JSON 벡터 - 관리 서버 `Canonical`과 Go 정책 도구가 같은 파일로 시험 | Java·Go 양쪽 |

판단 표(fixtures.Expected): 공개 페이지 허용, loa3 필요한 S 페이지 → step_up, C 파일 인가 등급 부족 → DENY_GRADE, **계약 밖 PEP가 보낸 clearance 무시**, 위험점수 90 → DENY_RISK, 정책 없음 → DENY_NO_POLICY 등 13건(위험점수가 없으면 C·S 자원은 평가 오류 `EVAL_ATTRIBUTE_MISSING`으로 닫힘, P-4 (안)·정책모델 v0.2 4.2 포함).

## 실행

```bash
cd testkit && go test ./...                                    # testkit 자체 시험 (명세 체크아웃이 옆에 있으면 T-SCH 포함)
cd runtime/pdp && go test ./...                                # 구성요소 안에서 그 대상 시험 (각 모듈의 conformance_test.go)
go run ./cmd/ztop-testkit run -pdp https://default.<서버> -pip … -events … -adapter … -fixture \
   -cert pep.pem -key pep.key -ca ca.pem -format md -out report.md   # 설치된 환경
go run ./cmd/ztop-testkit run -only T-CON -policytool ./ztop-policytool   # Java↔Go 계약 (ZTOP_BUNDLE_SIGNING_KEY 필요)
go run ./cmd/ztop-testkit run -only T-DIS -pepagent ./ztop-pep-agent      # 통신 단절
```

- 명세: `-spec` 또는 `ZTOP_SPEC_DIR`, 없으면 저장소 옆 `…/K-ZTOP/spec`(관리 서버 빌드와 같은 기본값). 없으면 스키마 검사는 기록만 합니다.
- 관리 API 토큰은 값을 넘기지 않고 **환경 변수 이름**만 넘깁니다(`-mgmt-token-env`). 출력에 쓰지 않습니다.
- `-strict`: NOTIMPL도 실패로 셈(릴리스 시험용).

### 가짜 외부 인증 제품 (KC-04)

Keycloak 인증 단계 `ztop-external-auth`(rest 어댑터, 참조 규약 (안) v0)를 시험할 때 기관 MFA·푸시 제품 대신 띄웁니다. rest 어댑터는 http를 루프백에서만 받으므로 **Keycloak과 같은 호스트**에서 돌리고, 단계 설정 `endpoint`를 이 주소로 둡니다.

```bash
ztop-testkit fake-mfa -listen 127.0.0.1:18480 -answer approved -amr hwk \
   -user bob=denied,carol=expired -after 1 -for 30m [-secret-file F]
```

- `-answer`·`-amr`: 기본 답(approved·denied·expired·pending)과 승인 때 보고하는 amr. `-user`로 사용자별 답(`이름=상태[:amr1+amr2]`).
- `-after`: 답하기 전 pending 응답 횟수(사용자가 늦게 누르는 경우). `-for`: 이 시간이 지나면 스스로 멈춤(시험 뒤 남지 않게).
- 거래마다 사용자·방식·acr·클라이언트만 찍고 비밀값은 찍지 않습니다. 멈출 때 규약 위반(빠진 필드, 틀린 Bearer)을 보여 줍니다.
- 단계의 amr·인증 수준은 이 제품이 보고한 amr이 아니라 실행 설정 `default.reference.value`와 LoaMapping으로 정해집니다. 제품의 amr은 `required_amr` 검사에만 씁니다.

### PCH 성능 기준선 (ztop-pch-bench)

PCH(`ztop-pip` `/context/v1`)의 ContextQuery·단건 durable ingest 지연을 **정해진 초당 요청 수**로 잰다(PCH 설계 인수 시험 5절의 조건). 요청 i는 앞선 응답과 상관없이 `시작 + i/초당 수`에 보내므로, 서버가 느려지면 처리량이 줄어드는 대신 지연으로 드러난다. 지연은 예정 시각부터 세고, 보낸 때부터 잰 응답 시간도 함께 낸다. **측정값과 조건만 내고 목표 달성 여부는 판정하지 않는다.**

```bash
go build -o ztop-pch-bench ./cmd/ztop-pch-bench
# 저장소 데우기: 대상 10개에 관측 1건씩 (송신자 인증서, Source에 allowed_attributes risk.* 필요)
./ztop-pch-bench seed  -url https://127.0.0.1:8182 -source siem-virtual -cert sender.crt -key sender.key -ca ca.crt
# ContextQuery: 요청마다 10대상 x 속성 목록, 초당 1,000건 30초 (구성요소 인증서)
./ztop-pch-bench query -url https://127.0.0.1:8182 -cert pdp.crt -key pdp.key -ca ca.crt -rate 1000 -duration 30s    -attributes risk.score,device.posture,authn.last_acr,n2sf.clearance
# 단건 durable ingest: 1KiB 관측, 초당 1,000건 30초 (DB 커밋 뒤 202)
./ztop-pch-bench ingest -url https://127.0.0.1:8182 -source siem-virtual -cert sender.crt -key sender.key -ca ca.crt -rate 1000 -size 1024
```

- 대상 이름은 `-entity-prefix`(기본 `u-bench-`)로 실제 사용자와 겹치지 않게 한다. 넣는 위험 점수는 0~29이고 5분 뒤 만료된다.
- `-json`은 조건과 결과를 JSON으로 낸다. 결과 문서에는 "측정값(조건)"으로 적는다.

PDP 판단(F1) 지연도 같은 열린 부하로 잰다. PDP가 F2를 읽든 PCH 조회를 하든 같은 요청으로 비교할 수 있다. 요청마다 `context.session_id`만 `bench-s-<i % 50>`로 바뀐다.

```bash
# 판단: PEP 인증서로 PDP에, request.json의 F1 요청을 초당 1,000건 30초
./ztop-pch-bench decide -url https://127.0.0.1:8181 -cert pep.crt -key pep.key -ca ca.crt -request request.json -rate 1000 -duration 30s
```

이벤트(F3) 접수량은 `events` 모드로 잰다. PEP Agent가 보내는 `kr.ztop.enforcement.v1`과 같은 모양을 요청 하나에 `-batch`개 묶어 보낸다(PEP 인증서, source `/ztop/<테넌트>/pep-agent/bench-<실행>`).

```bash
# 이벤트: 요청 초당 50건 x 묶음 200개 = 초당 이벤트 10,000건, 진입점 이름은 그대로 두고 연결만 대상 주소로
./ztop-pch-bench events -url https://default.ztop.example -dial 192.0.2.10:443 -cert pep.crt -key pep.key -ca ca.crt -batch 200 -rate 50 -duration 30s
```

여러 단계·시나리오를 묶은 성능 벤치마크 스위트(성과지표 측정 절차)는 [bench/README.md](bench/README.md)에 있다.

- 결과의 "판단"은 permit 수와 거부 수(`deny:<첫 이유 코드>`)다. 부하가 판단을 바꾸지 않았는지(예: `POLICY_CONTEXT_INCOMPLETE`) 함께 본다.
- 요청에 `subject.properties.issuer`가 없으면 permit마다 PDP가 "decision token not issued" 경고를 남긴다. 실제 PEP 요청에 가깝게 재려면 issuer를 넣는다.

## 구현 순서 (2026-10-18)

뼈대 런타임(포트 없음)에 처음 돌린 결과: **PASS 3 · NOTIMPL 66 · SKIP 5**. 그 목록 순서(pdp → pip → events → tool → adapter → pepagent → mgmt)대로 구현했고, 지금은 각 구성요소 `go test`에서:

| 대상 | 시험 | 결과 | 구현 |
|---|---|---|---|
| spec | T-SCH 3 | PASS | - |
| pdp | T-AZN 14 · T-TOK 5 · T-PERF 3 · T-NST 4 | PASS (T-AZN-14 검색은 선택이라 SKIP, T-NST-03·04는 PIP가 필요해 `adapters/kisa`의 실제 PDP+PIP 시험에서 PASS) | `runtime/pdp` |
| pip | T-PIP 6 · T-SSF 9 · T-PERF 1 | PASS | `runtime/pip` |
| events | T-EVT 6 · T-PERF 1 | PASS | `runtime/events` |
| tool | T-CON 4 · T-NST 3 | PASS | `runtime/toolchain` (`ztop-policytool`) |
| adapter | T-KISA 14 | PASS (실제 PDP·PIP·events와 함께) | `adapters/kisa` |
| pepagent | T-DIS 8 · T-CNX 9 · T-NST 2 | PASS (실행 파일로도 PASS) | `runtime/pep-agent` |
| crypto | T-CRY 8 | PASS (pqc·kcmvp 프로파일, kcmvp 키 감싸기는 1.0이라 SKIP) | `runtime/crypto` |
| ldap | T-LDP 7 | PASS | `runtime/ldap` |
| mgmt | T-PEP 3 · T-MGT 3 | 관리 서버(mgmt-dev)에서 실행 예정 | 관리 서버 세션 |

남은 순서: 설치 환경(VM)에서 전 구간 `ztop-testkit run`, PDP 토큰 서명을 ztop-crypto로(RP-02 결정 후), LDAP bind 확인 Keycloak 확장(KR-14, 관리 서버 세션), T-PRV-02(Provider SPI `Describe`·`Health`).
