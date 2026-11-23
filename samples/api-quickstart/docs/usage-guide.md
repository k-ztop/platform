# K-ZTOP 공개 데모 이용 가이드

K-ZTOP 공개 데모(`kztop.kr`)는 공동연구기관이 표준 판단 API와 정책 관리 API를 직접 호출해 보는 시험 환경입니다. 1차년도에는 **기본 정책을 만들고, 판단을 요청해, 정책대로 결과를 받는 것**까지를 시험합니다.

API 사용법은 [API 가이드](api-guide.md)(빠른 시작)와 [API 레퍼런스](api-reference.md), 연동을 마친 뒤 확인·보고는 [검수 가이드](acceptance-guide.md)를 보세요. 문서 전체는 [문서 안내](README.md)에 있습니다.

## 1. 접속 정보 받기

기관마다 아래 묶음을 한 번 전달합니다.

| 항목 | 환경 변수 | 쓰는 곳 |
|---|---|---|
| 테넌트 이름 | `ZTOP_TENANT` | 리소스의 `metadata.tenant_id` |
| 토큰 발급 주소 | `ZTOP_TOKEN_URL` | 토큰 발급 |
| 정책 관리 API 주소 | `ZTOP_ADMIN_URL` | 정책 등록·검증·게시 |
| 판단 API 주소 | `ZTOP_EVAL_URL` | 판단 호출 |
| 관리 API 클라이언트 ID | `ZTOP_CLIENT_ID` | 토큰 발급 |
| 관리 API 클라이언트 비밀 값 | `ZTOP_CLIENT_SECRET` (따로 전달) | 토큰 발급 |
| 판단 API 클라이언트 인증서·개인 키 | `ZTOP_PEP_CERT`, `ZTOP_PEP_KEY` (따로 전달) | 판단 호출 (mTLS) |
| K-ZTOP 설치 CA 인증서 | `ZTOP_CA_FILE` | 토큰 발급 주소의 서버 인증서 확인 |

- 신청: 기관 담당자가 아래 문의처로 **기관명, 담당자 이름, 연락처**를 보내면 접속 정보 묶음을 회신합니다.
- 비밀 값과 개인 키는 메일 본문이 아닌 별도 경로(암호를 건 압축 파일과 다른 경로의 암호 등)로 전달합니다.
- 잃어버렸거나 새어 나갔다고 생각되면 바로 알려 주세요. 기존 값을 폐기하고 새로 발급합니다.

기관별 주소 (기관마다 테넌트 하나):

| 기관 | 테넌트 (`ZTOP_TENANT`) | 판단 API (`ZTOP_EVAL_URL`) | 정책 관리 API (`ZTOP_ADMIN_URL`) |
|---|---|---|---|
| 샌즈랩 | `sandslab` | `https://sandslab.kztop.kr/access/v1/evaluation` | `https://sandslab-admin.kztop.kr` |
| 휴네시온 | `hunesion` | `https://hunesion.kztop.kr/access/v1/evaluation` | `https://hunesion-admin.kztop.kr` |
| 소프트캠프 | `softcamp` | `https://softcamp.kztop.kr/access/v1/evaluation` | `https://softcamp-admin.kztop.kr` |
| KISA | `kisa` | `https://kisa.kztop.kr/access/v1/evaluation` | `https://kisa-admin.kztop.kr` |
| TTA | `tta` | `https://tta.kztop.kr/access/v1/evaluation` | `https://tta-admin.kztop.kr` |
| 대구대학교 | `daegu-univ` | `https://daegu-univ.kztop.kr/access/v1/evaluation` | `https://daegu-univ-admin.kztop.kr` |
| 강남대학교 | `kangnam-univ` | `https://kangnam-univ.kztop.kr/access/v1/evaluation` | `https://kangnam-univ-admin.kztop.kr` |
| 고려대학교 | `korea-univ` | `https://korea-univ.kztop.kr/access/v1/evaluation` | `https://korea-univ-admin.kztop.kr` |

토큰 발급 주소(`ZTOP_TOKEN_URL`)는 모든 기관이 같습니다: `https://auth.kztop.kr/realms/ztop/protocol/openid-connect/token`

기관 주소(`<기관>.kztop.kr`, `<기관>-admin.kztop.kr`)는 공인 인증서를 씁니다. 토큰 주소(`auth.kztop.kr`)는 K-ZTOP 설치 CA 인증서를 쓰므로, 함께 받은 CA 파일(`ZTOP_CA_FILE`)을 시스템 CA에 더해 씁니다. 샘플은 이 값을 주면 그렇게 합니다.

## 2. 테넌트 범위

- 기관마다 독립된 시험 공간(테넌트)을 씁니다. 정책, 판단 기록, 클라이언트가 테넌트별로 나뉩니다.
- 받은 토큰과 인증서는 **자기 테넌트에서만** 통합니다. 다른 기관의 정책을 보거나 바꿀 수 없고, 다른 테넌트로 보내면 `401` 또는 `403`입니다.
- 관리 API 클라이언트가 다룰 수 있는 종류는 정책(Policy), 정책 세트(PolicySet), 정책 모델(PolicyModel)입니다. 사용자·기기·연동 설정 같은 그 밖의 관리 기능은 공개 데모에서 열지 않습니다.
- 데모 테넌트는 처음에 기본 정책 모델(N2SF형)과 기본 허용 정책 세트(`ztop-base`)를 갖고 시작합니다.

## 3. 이용 시간과 제한

| 항목 | 내용 |
|---|---|
| 이용 시간 | 상시 (점검 시간 제외). 점검은 미리 알립니다 |
| 요청 한도 | 기관당 초당 약 10건 수준. 넘으면 `429`와 `Retry-After` |
| 데이터 보존 | 시험 데이터는 예고 뒤 초기화할 수 있습니다. 정책 원본은 기관이 따로 보관하세요 |
| 개인정보 | 실제 개인정보를 요청에 넣지 마세요. `kim`, `lee` 같은 시험용 ID를 쓰세요 |
| 가용성 | 연구용 시험 환경이라 서비스 수준(SLA)을 보장하지 않습니다 |
| 부하 시험 | 성능·부하 시험은 미리 협의해 주세요 |

## 4. 하지 말아야 할 것

- 자격 증명·개인 키를 공개 저장소, 메신저 단체방, 문서에 올리기
- 다른 기관 주소나 테넌트로 접근을 시도하기
- 취약점 점검 도구로 무단 스캔하기 (보안 점검은 미리 협의)

## 5. 문의

| 항목 | 연락처 |
|---|---|
| 접속 정보 신청·문의 | `sga-zt-platform@sgacorp.kr` |
| 장애 신고 | `sga-zt-platform@sgacorp.kr` (응답의 `X-Request-ID` 또는 `request_id`를 함께 보내 주세요) |

문의할 때 함께 보내 주면 빨리 확인할 수 있는 것: 기관 코드, 호출한 시각(초 단위), HTTP 상태, `X-Request-ID`·`request_id`, 판단이면 `decision_id`.
