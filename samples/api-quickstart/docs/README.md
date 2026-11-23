# K-ZTOP 공개 데모 개발자 문서

K-ZTOP public demo developer documents

공동연구기관이 K-ZTOP 공개 데모(`kztop.kr`)에서 표준 API로 정책을 만들고, 판단을 받고, 자기 연동을 검수하는 데 필요한 문서입니다. 자체 설치본에서도 주소만 바꾸면 같습니다.

## 어떤 문서를 언제 읽나

| 문서 | 이럴 때 | 내용 |
|---|---|---|
| [이용 가이드](usage-guide.md) | 처음, 접속 정보를 받을 때 | 접속 정보 묶음, 기관별 주소, 테넌트 범위, 이용 시간·제한, 문의 |
| [API 가이드 (빠른 시작)](api-guide.md) | 처음 한 번 끝까지 돌려 볼 때 | 토큰 → 정책 등록 → 검증·게시 → 판단 → 결과 확인, 단계별 curl |
| [API 레퍼런스](api-reference.md) | 개발할 때 함수 하나씩 찾을 때 | 판단 API·정책 관리 API·토큰 발급의 함수별 경로·인증·요청/응답 필드·상태 코드·오류 코드·실측 예 |
| [데이터 모델 레퍼런스](data-model.md) | 필드 뜻이나 코드 값을 찾을 때 | 리소스 봉투, Policy·PolicySet·PolicyModel, 판단 요청·결정, 결정 토큰, 이벤트, 카탈로그(사유 코드·의무·작업·속성) |
| [정책 작성 가이드](policy-guide.md) | 기관 정책을 쓸 때 | 판단 순서, Rego 판단 계약, input 구조, 결합 규칙, 의무·ttl, 예제 7개, 흔한 오류, 시험법, 게시·롤백 |
| [SDK 레퍼런스](sdk-reference.md) | 앱을 PEP로 만들 때 (Go·Java·TypeScript) | PEP SDK 공개 함수·타입·옵션·오류, failsafe·캐시·의무 집행·결정 토큰, 언어별 연결 예 |
| [검수 가이드](acceptance-guide.md) | 연동을 마치고 확인·보고할 때 | 검수 스크립트, 시나리오·기대 결과 표, 기관 연동 확인, testkit, 체크리스트, 보고 형식 |

## 같이 쓰는 파일

| 경로 | 내용 |
|---|---|
| `../quickstart.sh`, `../quickstart.py` | 빠른 시작 ①~⑤ 한 번에 (bash, Python) |
| `../java/`, `../c/` | 같은 흐름의 Java·C 샘플 |
| `../acceptance/` | 검수 스크립트 (`acceptance.sh`, `acceptance.py`)와 검수 정책 |
| `../env.example` | 환경 변수 예시 |

## 근거 명세

K-ZTOP spec 공개판 0.9 초안. 문서와 명세가 다르면 명세가 맞습니다. 문서의 응답 예는 공개 데모와 같은 판의 시험 서버에서 실제로 받은 것입니다.

| 명세 파일 | 내용 |
|---|---|
| `api/runtime/access.openapi.yaml` | 판단 API (AuthZEN 1.0 프로파일) |
| `api/runtime/proto/ztop/access/v1/access.proto` | 판단 API gRPC (초안) |
| `api/mgmt/mgmt.openapi.yaml` | 정책 관리 API (정책 부분) |
| `api/common/common.openapi.yaml` | 공통 헤더·오류·페이지 |
| `data-model/`, `data-model/catalog/` | 스키마와 카탈로그 |
| `events/` | 이벤트 스키마 |
| `problems/` | 오류 코드 설명 |
| `examples/` | 요청·응답·이벤트 예 |
