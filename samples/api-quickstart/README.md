# API 빠른 시작 - 공개 데모에서 정책 만들고 판단 받기

API quickstart - create a policy on the K-ZTOP public demo and get decisions for it

> **샘플은 플랫폼 구성요소가 아니다.** 공동연구기관이 공개 데모 또는 자기 설치본에서 표준 API를 처음 불러 볼 때 쓰는 최소 예다.

| 단계 | 하는 일 | API |
|---|---|---|
| ① | 토큰 발급 | OAuth 2.0 클라이언트 자격 증명 |
| ② | 기본 정책 등록 | `POST /mgmt/v1:apply` (Policy + PolicySet) |
| ③ | 검증·게시 | `POST /mgmt/v1:validate`, `POST /mgmt/v1:publish` |
| ④ | 판단 호출 | `POST /access/v1/evaluation` (AuthZEN 1.0) |
| ⑤ | 결과 확인 | `expected.tsv`와 비교 |

## 들어 있는 것

| 경로 | 내용 |
|---|---|
| `docs/README.md` | 문서 안내: 어떤 문서를 언제 읽나 |
| `docs/api-guide.md` | API 가이드(빠른 시작): 단계별 요청·응답(curl), 오류 코드, 자주 막히는 점 |
| `docs/usage-guide.md` | 이용 가이드: 접속 정보 받기, 테넌트 범위, 이용 시간·제한, 문의 |
| `docs/api-reference.md` | API 레퍼런스: 함수별 경로·인증·요청/응답 필드·상태 코드·오류 코드 |
| `docs/data-model.md` | 데이터 모델 레퍼런스: 리소스·판단 요청/결정·이벤트·카탈로그 |
| `docs/policy-guide.md` | 정책 작성 가이드: Rego 판단 계약, 결합 규칙, 의무, 예제, 시험법 |
| `docs/sdk-reference.md` | PEP SDK 레퍼런스 (Go·Java·TypeScript) |
| `docs/acceptance-guide.md` | 검수 가이드: 시나리오·기대 결과, 체크리스트, 보고 형식 |
| `acceptance/` | 검수 스크립트 `acceptance.sh`·`acceptance.py`, 검수 정책 `acceptance-rules.rego` |
| `quickstart.sh` | ①~⑤ 한 번에 (bash, `curl`·`jq`) |
| `quickstart.py` | 같은 흐름 (Python 3.9 이상, 표준 라이브러리만) |
| `java/` | 같은 흐름 (Java 17 이상, JDK만). 판단은 HttpClient 직접 또는 Java PEP SDK - `java/README.md` |
| `c/` | 같은 흐름 (C99, libcurl + OpenSSL, cJSON 포함) - `c/README.md` |
| `env.example` | 환경 변수 예시 (비밀 값은 환경 변수로만) |
| `policy/quickstart-rules.rego` | 샘플 정책: 결재는 approvers만, interns는 private 자원 거부 |
| `requests/*.json` | 판단 요청 6개 |
| `expected.tsv` | 요청별 기대 결과(허용 여부·근거 코드) |

## 실행

```bash
cp env.example .env     # 값 채우기 (저장소에 올리지 말 것)
set -a; . ./.env; set +a
./quickstart.sh         # 또는: python3 quickstart.py
./quickstart.sh --cleanup   # 샘플 정책 빼고 다시 게시
```

Java·C는 같은 환경 변수로 `java/`·`c/` 폴더에서 빌드해 실행한다(각 README).

기대 결과:

| 요청 | 기대 | 근거 코드 |
|---|---|---|
| `01-read-notice` | 허용 | `ALLOW_POLICY` |
| `02-approve-by-approver` | 허용 | `ALLOW_POLICY` |
| `03-approve-by-staff` | 거부 | `DENY_NO_POLICY` |
| `04-private-by-intern` | 거부 | `DENY_GROUP` |
| `05-private-by-staff` | 허용 | `ALLOW_POLICY` |
| `06-delete-by-approver` | 거부 | `DENY_NO_POLICY` |

같은 표를 `runtime/toolchain/policy` 시험(`TestAPIQuickstartSample`)이 기본 정책 모델로 확인한다. 정책이나 기대 결과를 바꾸면 그 시험도 같이 돈다.

## 자기 설치본에서

`ZTOP_TENANT`·`ZTOP_TOKEN_URL`·`ZTOP_ADMIN_URL`·`ZTOP_EVAL_URL`에 자기 설치본 값을 넣으면 된다. 서버 인증서가 설치 CA로 발급됐으면 그 CA 파일을 `ZTOP_CA_FILE`에 준다(시스템 CA에 더해 믿음). 관리 API 클라이언트(ApiClient)에는 `Policy`·`PolicySet`의 `get`·`apply`·`validate`, `PolicySet:publish`, 정리(`--cleanup`)에 `Policy:delete` 권한이 있어야 하고, 판단 API는 테넌트에 등록된 PEP의 클라이언트 인증서로 부른다.
