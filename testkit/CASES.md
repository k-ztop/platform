# testkit 시험 목록

`ztop-testkit list -md`로 생성합니다 (손으로 고치지 않음). 시험 ID는 `T-<분류>-<번호>`.

| ID | 대상 | 시험 | 근거 | 고정 정책 필요 |
|---|---|---|---|---|
| T-AZN-01 | pdp | AuthZEN 메타데이터 조회 | UT-06, ZT-PEP-04, AuthZEN 9 |  |
| T-AZN-02 | pdp | 단건 판단 응답 형식 (decision·decision_id·policy_revision·reason_codes) | UT-02, ZT-PEP-01, AuthZEN 6, D35 |  |
| T-AZN-03 | pdp | X-Request-ID를 받은 그대로 돌려줌 | UT-08, 기초설계 3.0, AuthZEN 10.1 |  |
| T-AZN-04 | pdp | 필수 필드 없음 → 400 (AuthZEN 오류: 문자열 본문) | UT-09, AuthZEN 10.1.2 |  |
| T-AZN-05 | pdp | JSON이 아닌 본문 → 400 | UT-09, AuthZEN 10.1.2 |  |
| T-AZN-06 | pdp | 모르는 멤버는 무시하고 판단 | AuthZEN 10.1.1 |  |
| T-AZN-07 | pdp | 다건 판단: 기본값 상속·요청 순서대로 결과 | UT-02, ZT-PEP-02, AuthZEN 7 |  |
| T-AZN-08 | pdp | 다건 판단 deny_on_first_deny: 첫 거부에서 멈춤 | ZT-PEP-02, AuthZEN 7.1.2 | 예 |
| T-AZN-09 | pdp | 거부도 200 + decision:false, 캐시 ttl 0, 결정 토큰 없음 | UT-02, AuthZEN 6.2, 기초설계 3.1 ttl | 예 |
| T-AZN-10 | pdp | 고정 정책 판단 표 (Trust Algorithm ①~④) | UT-02, UT-03, IT-05, 아키 v0.3 3절 Trust Algorithm | 예 |
| T-AZN-11 | pdp | 추가 인증 의무 step_up 형식 (acr_values·max_age) | UT-04, IT-02, ZT-PEP-06, D64 | 예 |
| T-AZN-12 | pdp | 속성 제공 계약 밖 clearance는 C·S 판단에 쓰지 않음 | UT-07, TTA-2 5.3.2, 기초설계 3.1 발신자별 속성 제공 계약 | 예 |
| T-AZN-13 | pdp | 위험점수 임계치 초과 → DENY_RISK (F2 risk.score 사용) | UT-01, ZT-PIP-02, D57 | 예 |
| T-AZN-14 | pdp | 검색 API(선택): 메타데이터에 있으면 응답 형식 | ZT-ER-05, ZT-ER-06, ZT-ER-07, AuthZEN 8 |  |
| T-CNX-01 | pepagent | 등록: 1회용 토큰은 헤더로만, Hello 형식·능력 보고 | UT-02, D67, ZT-PEP-08, IT-01 |  |
| T-CNX-02 | pepagent | 상태 보고: 설정 주기(1초)대로 Status, 명세 형식 | UT-02, D67, ZT-PEP-09 |  |
| T-CNX-03 | pepagent | 설정 변경(failsafe deny→allow)을 ETag로 받아 적용 | UT-02, D67, ZT-PEP-11, 기초설계 4.7 failsafe |  |
| T-CNX-04 | pepagent | 명령 revoke_session: 그 세션을 끝냄 - 캐시 삭제, 그 세션 요청은 DENY_BLOCKED, 다른 세션은 그대로 | UT-02, D67, ZT-PEP-12, ZT-PEP-16, UT-05, 정책모델 v0.2 RR-6 |  |
| T-CNX-05 | pepagent | 명령 block_subject: 그 주체는 PDP를 묻지 않고 거부(DENY_BLOCKED) | UT-02, D67, ZT-PEP-13, KR-11 |  |
| T-CNX-06 | pepagent | 만료된 명령은 실행하지 않고 expired 응답 | UT-02, D67, TTA-2 5.7.3 |  |
| T-CNX-07 | pepagent | 같은 command_id 재전달은 duplicate 응답(다시 실행 안 함) | UT-02, D67, TTA-2 5.7.3 |  |
| T-CNX-08 | pepagent | 상태 보고에 마지막 명령 순번(last_command_seq)이 올라감 | UT-02, D67, TTA-2 5.7.3 재동기화 |  |
| T-CNX-09 | pepagent | 명령 reevaluate(대상 user): 그 사용자의 모든 세션 캐시를 지워 다음 요청에서 재평가, 세션은 유지 | UT-02, D67, KF-PIP-13, KR-17, 정책모델 v0.2 RR-6a |  |
| T-CON-01 | tool | 정규 JSON·다이제스트가 관리 서버(Java)와 바이트 단위로 같음 | MS-6, B2, 아키 v0.3 13.4 |  |
| T-CON-02 | tool | 정책 검증(M5): 고정 정책 통과, package 없음·문법 오류·decision 규칙 없음은 오류 | UT-06, ZT-MGT-05, MS-6 |  |
| T-CON-03 | tool | 시뮬레이션(M6): 고정 정책 판단 표와 같은 결과 | UT-06, ZT-MGT-06, ZT-EVT-04, MS-6 |  |
| T-CON-04 | tool | 번들 생성(M7): digest = sha256(정규 JSON), 대역 서명(stub-hs256) 아님 | UT-06, ZT-MGT-07, ZT-PEP-10, MS-6, MS-30 |  |
| T-CON-05 | tool | 정책 모델·등급 규칙 없는 번들: C·S 자원은 인증 수준·기기와 상관없이 거부(DENY_NO_MODEL), 공개는 정책대로 | 정책모델 v0.2 6.2, fail-closed, 가동 시험 4차 E5-b·E5-c |  |
| T-CRY-01 | crypto | 암호 프로파일 조회: pqc·fips·kcmvp 중 하나, 허용 목록에 none·HMAC 없음 | D92, M-CRY-01, UT-07 |  |
| T-CRY-02 | crypto | 허용 알고리즘마다 서명·검증 왕복, 바뀐 데이터는 검증 실패 | ZT-COM-13, UT-05, 기초설계 3.4 암호 SPI |  |
| T-CRY-03 | crypto | 프로파일 밖 알고리즘(HS256·none·RS1)은 거부 (Problem) | M-CRY-01, D92, UT-09 |  |
| T-CRY-04 | crypto | 키 감싸기·풀기 왕복 (프로파일에 감싸기 알고리즘이 있을 때) | M-CRY-02, 기초설계 3.4 암호 SPI |  |
| T-CRY-05 | crypto | JWKS·키 목록에 비밀 값이 없음 (공개 정보만) | 기초설계 4.7 Key(공개 정보만), UT-07 |  |
| T-CRY-06 | crypto | 없는 키 → 404 not_found | UT-09 |  |
| T-CRY-07 | crypto | PEP 인증서 발급: CSR → 테넌트 PEP CA 체인, URI SAN urn:ztop:pep:<id>, 클라이언트 인증 용도 | MS-27, ZT-PEP-08, E5 |  |
| T-CRY-08 | crypto | 서명이 맞지 않는 CSR·잘못된 pep_id 거부 | MS-27, UT-09 |  |
| T-CRY-09 | crypto | 마스킹 키(HS256): 파생 서브키는 부를 때마다 같고 32바이트, 마스킹 키가 아니면 거부 | D80, UT-07, RT-15 |  |
| T-DIS-01 | pepagent | PDP 정상: 에이전트가 PDP 결정을 그대로 전달 | UT-09, ZT-PEP-11, 기초설계 4.7 failsafe, UT-02 |  |
| T-DIS-02 | pepagent | PDP 단절 + failsafe deny → DENY_PDP_UNAVAILABLE | UT-09, ZT-PEP-11, 기초설계 4.7 failsafe |  |
| T-DIS-03 | pepagent | PDP 단절 + failsafe cache → ttl 안의 캐시 허용만 재사용 | UT-09, ZT-PEP-11, 기초설계 4.7 failsafe, ZT-PEP-03 |  |
| T-DIS-04 | pepagent | failsafe allow라도 C·S 등급 자원은 거부 | UT-09, ZT-PEP-11, 기초설계 4.7 failsafe, N2SF |  |
| T-DIS-05 | pepagent | PDP 500 오류도 단절과 같이 처리 | UT-09, ZT-PEP-11, 기초설계 4.7 failsafe |  |
| T-DIS-06 | pepagent | PDP 응답 지연 → 제한 시간 안에 failsafe 적용 | UT-09, ZT-PEP-11, 기초설계 4.7 failsafe, D40 |  |
| T-DIS-07 | pepagent | PDP 복구 뒤 다시 PDP 결정 사용 | UT-09, ZT-PEP-11, 기초설계 4.7 failsafe |  |
| T-DIS-08 | pepagent | ttl 0 결정(거부·step_up)은 캐시하지 않음 | UT-09, ZT-PEP-11, 기초설계 4.7 failsafe, 기초설계 3.1 ttl |  |
| T-EVT-01 | events | F3 묶음 접수: 정상 이벤트 accepted | UT-08, ZT-EVT-01, 기초설계 5.1 |  |
| T-EVT-02 | events | 같은 id 재전송은 중복 제거하고 accepted로 셈 | UT-08, 기초설계 3.0 멱등 |  |
| T-EVT-03 | events | 형식이 틀린 이벤트만 거부, 나머지는 접수 (부분 접수 200) | UT-08, UT-09, D62 |  |
| T-EVT-04 | events | 결정 이벤트 필수 확장(decisionid·policyrev) 없으면 거부 | UT-08, TTA-4 5.3, events/rules |  |
| T-EVT-05 | events | data가 dataschema에 맞지 않으면 거부 | UT-08, TTA-4 5.5 |  |
| T-EVT-06 | events | 빈 묶음 → 400 Problem Details | UT-09, D35 |  |
| T-KISA-01 | adapter | 함수 목록: KISA 별칭 73개가 모두 ZT 행에 연결 | UT-06, 함수목록 v1 3.2, D59 |  |
| T-KISA-02 | adapter | PolicyDecision.Request → F1 판단 (허용) | UT-02, ZT-PEP-01, IT-05 | 예 |
| T-KISA-03 | adapter | 추가 인증이 필요하면 result_code STEP_UP + acr_values | UT-04, IT-02, ZT-PEP-06, 함수목록 4절 규칙 9 | 예 |
| T-KISA-04 | adapter | 신뢰도 = 100 - 위험점수 환산 (UserRiskScore.Calculate) | UT-01, ZT-PIP-02, D57, 함수목록 4절 규칙 8 | 예 |
| T-KISA-05 | adapter | AttributeCache.Read → F2 속성 조회 | UT-01, ZT-PIP-01 | 예 |
| T-KISA-06 | adapter | 목록에 없는 함수 → 501 unsupported_function | UT-09, C-U14, 함수목록 4절 규칙 2 |  |
| T-KISA-07 | adapter | 범위 밖 함수(권한 신청 IGA) → 501 + out_of_scope | D8, ZT-APR-07, 함수목록 4절 규칙 3 |  |
| T-KISA-08 | adapter | 공개 API 아닌 함수(Certificate.Issue) → 501 + not_public | ZT-COM-13, 함수목록 4절 규칙 4 |  |
| T-KISA-09 | adapter | X-Request-ID: 있으면 그대로, 없으면 만들어 붙임 | UT-08, 함수목록 4절 규칙 11 | 예 |
| T-KISA-10 | adapter | F1 400(문자열)을 RFC 9457 Problem Details로 바꿈 | UT-09, 함수목록 4절 규칙 11 |  |
| T-KISA-11 | adapter | JWTAlgorithmKey.Read → 테넌트 JWKS | UT-05, ZT-COM-06, ZT-ER-04, D66 |  |
| T-KISA-12 | adapter | SecurityEvent.Push → F3 이벤트 발행 | UT-08, ZT-EVT-01 |  |
| T-KISA-13 | adapter | 다건 판단 별칭 없음 → 표준 /access/v1/evaluations 안내 (ZT-PEP-02 별칭 -) | 함수목록 원칙 (e) |  |
| T-KISA-14 | adapter | 본문 비밀값(password·client_secret 등)은 버리고 판단 | UT-07, 함수목록 4절 규칙 5 | 예 |
| T-LDP-01 | ldap | RootDSE: LDAP v3, 테넌트 이름 공간(namingContexts) | D13, D53, ZT-COM-11, RFC 4512 |  |
| T-LDP-02 | ldap | bind: 맞는 비밀번호 성공, 틀린 비밀번호 49, 빈 비밀번호(비인증 bind) 거부 | D13, D53, ZT-COM-11, D22, UT-04, RFC 4513 5.1.2 |  |
| T-LDP-03 | ldap | 익명 검색 거부(디렉터리 내용 노출 없음) | D13, D53, ZT-COM-11, UT-07 |  |
| T-LDP-04 | ldap | bind 뒤 사용자 검색: uid·cn·mail·memberOf | D13, D53, ZT-COM-11, UT-04, IT-03 |  |
| T-LDP-05 | ldap | 복합 필터·그룹 검색 (and·or·not·부분 문자열·member) | D13, D53, ZT-COM-11, RFC 4515 |  |
| T-LDP-06 | ldap | 쓰기(add·modify·delete) → unwillingToPerform(53) 읽기 전용 | D13, D53, ZT-COM-11, LdapDirectory.read_only |  |
| T-LDP-07 | ldap | 다른 테넌트 이름 공간은 보이지 않음 (DN으로 테넌트 분리) | D13, D53, ZT-COM-11, D1, UT-07 |  |
| T-MGT-01 | mgmt | 관리 API: 인증 없으면 401 Problem (unauthenticated) | UT-09, UT-07, ZT-MGT-01 |  |
| T-MGT-02 | mgmt | 관리 API: 없는 리소스 → 404 not_found | UT-09, ZT-MGT-01 |  |
| T-MGT-03 | mgmt | AuthZEN 메타데이터·관리 API 경로 버전이 /v1/ | UT-06, 기초설계 3.0 버전 |  |
| T-NST-01 | pdp | B-1·D-1 인증 성공 + 허용 정책 → 허가 (C·S 자원, 기기 조건은 P-6 뒤) | NIST SP 1800-35, 정책모델 설계 8.5, B-1, D-1 | 예 |
| T-NST-02 | pdp | B-8·D-8 세션 중 민감 자원 요청 → 추가 인증 요청 | NIST SP 1800-35, 정책모델 설계 8.5, B-8, D-8, N2SF SN-8 | 예 |
| T-NST-03 | pdp | F-1~F-4 진행 중 위험 상승(CAEP risk-level-change HIGH) → 다음 판단 거부 | NIST SP 1800-35, 정책모델 설계 8.5, F-1, F-4, KF-PIP-13 | 예 |
| T-NST-04 | pdp | F-5 위험 회복(risk-level-change LOW) 후 재요청 → 허가 | NIST SP 1800-35, 정책모델 설계 8.5, F-5, KF-PIP-13 | 예 |
| T-NST-05 | pepagent | F-14~F-17 의심 기기 격리(quarantine_device) → 캐시된 허가도 이후 거부 | NIST SP 1800-35, 정책모델 설계 8.5, F-14, F-17, PB-6, KR-11 |  |
| T-NST-06 | pepagent | B-7·D-7 업무 단계 동안만: 짧은 ttl 허가는 만료 뒤 PDP가 다시 판단 | NIST SP 1800-35, 정책모델 설계 8.5, B-7, D-7, ZT-PEP-03 |  |
| T-NST-07 | tool | C-6 개인 기기(BYOD): 제한 강제 가능한 PEP면 조건부 허용(제한), 아니면·다른 작업이면 거부 | NIST SP 1800-35, 정책모델 설계 8.5, C-6, KR-35, D127 |  |
| T-NST-08 | tool | H-6 높은 등급 + 원격: 조회는 조건부 허용(내려받기 차단), 내려받기는 거부 | NIST SP 1800-35, 정책모델 설계 8.5, H-6, KR-35, D127 |  |
| T-NST-09 | tool | C-4 기기 미준수(C 등급): 거부(DENY_DEVICE), 제한 접근·추가 인증으로 풀리지 않음 | NIST SP 1800-35, 정책모델 설계 8.5, C-4, M-4, KR-35 |  |
| T-PEP-01 | mgmt | F5 REST 등록: 등록 토큰 없으면 401 Problem | UT-02, UT-05, ZT-PEP-08, D67 |  |
| T-PEP-02 | mgmt | 번들 경로: 인증 없으면 401 | UT-02, ZT-PEP-10, D66 |  |
| T-PEP-03 | mgmt | 명령 롱폴링: 다른 PEP의 pep_id로는 못 받음 | UT-02, ZT-PEP-12, 기초설계 3.1 REST 바인딩 E5 |  |
| T-PERF-01 | pdp | 판단 처리시간 측정 (지표 5 참고값, 200회 순차) | D40, EX-02 |  |
| T-PERF-02 | pdp | 판단 동시 처리 (8개 동시, 400회: p50·p95·p99·초당 처리량) | D40, EX-02, RT-30 |  |
| T-PERF-03 | pdp | 다건 판단 처리시간 (10건 묶음 100회 순차) | D40, EX-02, AuthZEN 7, RT-30 |  |
| T-PERF-04 | pip | 속성 조회 처리시간 (F2, 4개 동시 400회) | D40, EX-02, ZT-PIP-01, RT-30 |  |
| T-PERF-05 | events | 이벤트 접수 처리량 (F3, 50건 묶음 40회, 2개 동시) | D40, EX-02, ZT-EVT-01, RT-30 |  |
| T-PIP-01 | pip | F2 속성 조회 응답 형식 (values·missing) | UT-01, ZT-PIP-01, TTA-2 5.4 |  |
| T-PIP-02 | pip | 값을 줄 소스가 없으면 missing + NO_SOURCE | UT-01, ZT-PIP-03, TTA-2 5.4 |  |
| T-PIP-03 | pip | 위험점수 risk.score 값 형식 (0~100, 높을수록 위험) | UT-01, ZT-PIP-02, D57, D41 | 예 |
| T-PIP-04 | pip | max_age보다 오래된 값은 stale:true로 돌려줌 (재수집 안 함) | ZT-PIP-01, 기초설계 3.1 max_age | 예 |
| T-PIP-05 | pip | 잘못된 요청 → 400 Problem Details (invalid_request) | UT-09, D35 |  |
| T-PIP-06 | pip | 속성 이름 형식 위반 → 400 | UT-09, 기초설계 4.1 |  |
| T-PIP-07 | pip | 내부 이벤트 받기: 로그인 → username 별칭으로 F2 조회 (중복 이벤트는 버림) | UT-01, IT-05, DS-3 2.4·2.8, RT-08 |  |
| T-PIP-08 | pip | 엔터티 연결 충돌: 한 email이 두 주체에 붙으면 합치지 않고 AMBIGUOUS_ALIAS | UT-01, DS-3 2.4, RT-08 |  |
| T-PRV-01 | spec | Provider 매니페스트 형식·슬롯 이름 (provider.yaml) | 아키 v0.3 3.2, 기초설계 3.4, TTA-1 A.2 |  |
| T-SCH-01 | spec | 명세 체크아웃의 주요 스키마가 컴파일됨 | B5, D113 |  |
| T-SCH-02 | spec | 고정 정책 요청·속성·PEP 계약이 명세 스키마에 맞음 | B5, TTA-3 5.3 |  |
| T-SCH-03 | spec | 고정 정책이 쓰는 사유 코드·의무 유형·행위가 카탈로그에 있음 | TTA-3 5.4, 기초설계 4.3 |  |
| T-SSF-01 | pip | SSF 설정 메타데이터 (/.well-known/ssf-configuration) | UT-01, ZT-PIP-08, D66, D116, SSF 1.0 7 |  |
| T-SSF-02 | pip | 미등록 송신자 SET 거부 (invalid_issuer) | UT-01, IT-05, 기초설계 3.1 F4 SET 검증 |  |
| T-SSF-03 | pip | 등록 송신자의 정상 SET 수신 (202) | UT-01, ZT-PIP-08, D63, RFC 8935 2.2 |  |
| T-SSF-04 | pip | 서명 위조 SET 거부 (등록 안 된 키) | UT-01, UT-05, 기초설계 3.1 F4 SET 검증 |  |
| T-SSF-05 | pip | 같은 jti 재전송 거부 | UT-01, 기초설계 3.1 F4 SET 검증 |  |
| T-SSF-06 | pip | 오래된 iat SET 거부 | UT-01, 기초설계 3.1 F4 SET 검증 |  |
| T-SSF-07 | pip | aud 불일치 SET 거부 (invalid_audience) | UT-01, 기초설계 3.1 F4 SET 검증 |  |
| T-SSF-08 | pip | risk-level-change 수신 → F2 risk.score 갱신 (HIGH = 90, ttl 포함) | KF-PIP-13, KR-17, CAEP 1.0 risk-level-change |  |
| T-SSF-09 | pip | device-compliance-change 수신 → F2 device.posture.compliance 갱신 | KF-PIP-13, CAEP 1.0 device-compliance-change |  |
| T-SSF-10 | pip | SET 형식 위반 거부: typ이 secevent+jwt가 아님 | UT-01, RFC 8417 2.3, 재검증 4-4, RT-12 |  |
| T-SSF-11 | pip | SET 형식 위반 거부: sub_id 없음, sub 클레임 있음 | UT-01, SSF 1.0, 재검증 4-4, RT-12 |  |
| T-SSF-12 | pip | SET 형식 위반 거부: 이벤트가 둘 | UT-01, CAEP 1.0, 재검증 4-4, RT-12 |  |
| T-SSF-13 | pip | RISC credential-compromise 수신 (202) | UT-01, RISC 1.0, 재검증 4-12, 정책모델 v0.2 RR-6b, RT-12 |  |
| T-TLS-01 | tls | HTTPS 대상마다 TLS 1.3 키 교환이 X25519MLKEM768 하이브리드 | NF-SEC-01, T-SEC-01, #74 |  |
| T-TOK-01 | pdp | 허용 결정에만 결정 토큰을 붙임 | UT-05, ZT-PEP-05, D21 | 예 |
| T-TOK-02 | pdp | 테넌트 JWKS: 비대칭 키만, 허용 알고리즘만 | UT-05, ZT-ER-04, D66 |  |
| T-TOK-03 | pdp | 결정 토큰 서명·클레임·만료(exp-iat=ttl)·decision_id 일치 | UT-05, ZT-ER-04, D21, TTA-2 5.3.4 | 예 |
| T-TOK-04 | pdp | 검증 프로파일 음성 시험 (테넌트·자원·행위·주체·세션·인증서·만료·의무·폐기 바꿔치기) | UT-05, UT-03, ZT-ER-04, 기초설계 3.1 검증 프로파일 | 예 |
| T-TOK-05 | pdp | 토큰 iss = 메타데이터 policy_decision_point (테넌트 호스트 /pdp) | D34, D66, TTA-2 5.3.4 | 예 |
