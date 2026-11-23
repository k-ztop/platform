# API 빠른 시작 - C

API quickstart in C - token, policy, publish and decisions on the K-ZTOP public demo

`quickstart.sh`·`quickstart.py`와 같은 흐름(①~⑤)을 C99로 옮긴 샘플이다. HTTP·TLS는 libcurl + OpenSSL, JSON은 함께 넣은 cJSON 소스를 쓴다.

> 샘플은 플랫폼 구성요소가 아니다. 함수 하나가 API 하나라서 `ztop_api.c`·`ztop_http.c`를 자기 제품에 그대로 넣거나 필요한 함수만 옮겨 쓰면 된다.

## 준비

| 필요한 것 | 비고 |
|---|---|
| C99 컴파일러, make | gcc·clang |
| libcurl 7.66 이상 (OpenSSL 백엔드) | `CURLINFO_RETRY_AFTER`를 쓴다. CA 파일 추가 신뢰는 OpenSSL 백엔드에서만 된다 |
| OpenSSL 1.1.1 이상 (3.x 권장) | |
| pkg-config | 없으면 `CURL_LIBS`·`SSL_LIBS`를 직접 준다 |
| 접속 정보 | 상위 폴더 `env.example`의 환경 변수 |

Rocky Linux 10 (RHEL 10 계열, 시험한 환경):

```bash
sudo dnf install -y gcc make pkgconf-pkg-config libcurl-devel openssl-devel
```

Debian·Ubuntu: `sudo apt install build-essential pkg-config libcurl4-openssl-dev libssl-dev`

Windows (MSYS2 UCRT64 셸, 안내만 - 이 판에서 시험하지 않았다):

```bash
pacman -S --needed make mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-pkgconf \
  mingw-w64-ucrt-x86_64-curl mingw-w64-ucrt-x86_64-openssl
```

MSYS2의 curl이 OpenSSL이 아닌 백엔드로 TLS를 하면 `ZTOP_CA_FILE` 추가가 `이 libcurl 은 OpenSSL 백엔드가 아니라 …` 오류로 멈춘다. 그때는 `CURL_SSL_BACKEND=openssl` 환경 변수로 OpenSSL 백엔드를 고르거나, 설치 CA를 Windows 인증서 저장소에 넣고 `ZTOP_CA_FILE`을 비운다. 경로는 `C:/work/pep.crt`처럼 `/`로 써도 된다.

## 빌드·실행

```bash
cd samples/api-quickstart
cp env.example .env              # 값 채우기 (저장소에 올리지 말 것)
set -a; . ./.env; set +a

cd c
make
./quickstart               # ①~⑤
./quickstart --cleanup     # 샘플 정책 빼고 다시 게시
```

정책·요청·기대 결과는 상위 폴더(`policy/`, `requests/`, `expected.tsv`)에서 읽는다. 다른 곳에서 실행하면 `--dir <samples/api-quickstart 경로>`를 준다. libcurl·OpenSSL이 표준 위치가 아니면 `make CURL_CFLAGS=-I/opt/curl/include CURL_LIBS="-L/opt/curl/lib -lcurl"`처럼 준다.

`ZTOP_CONNECT_TO`(선택, 운영자용)는 curl의 `--connect-to` 값과 같다. 보통 비워 둔다.

## 출력 예

공개 데모 기관 테넌트에서 실제로 돌린 결과(2026-11-23):

```text
== 1) 토큰 발급 (OAuth 2.0 client credentials)
  받음: 유효 300초

== 2) 기본 정책 등록 (POST /mgmt/v1:apply, Policy + PolicySet)
  Policy quickstart-rules 판 1 Draft
  PolicySet ztop-base 판 14 Draft

== 3) 검증 (POST /mgmt/v1:validate) 과 게시 (POST /mgmt/v1:publish)
  검증 통과
  게시됨: sandslab:ztop-base@14

== 4) 판단 호출 (POST /access/v1/evaluation) 과 5) 기대 결과 비교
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

| 파일 | 함수 | 하는 일 · API |
|---|---|---|
| `ztop_api.c` | `ztop_get_token` | ① 토큰 발급, OAuth 2.0 client credentials (ID·비밀 값은 Basic 인증 머리글로) |
| | `ztop_get_resource` | 리소스 조회 `GET /mgmt/v1/{kind}/{name}` (404면 `NULL`) |
| | `ztop_apply` | ② `POST /mgmt/v1:apply` |
| | `ztop_validate` | ③ `POST /mgmt/v1:validate` (문제를 stderr에) |
| | `ztop_publish` | ③ `POST /mgmt/v1:publish` (202 = 결재 대기) |
| | `ztop_delete` | `DELETE /mgmt/v1/{kind}/{name}` (정리) |
| | `ztop_policy_resource`, `ztop_policy_set_with` | apply 본문 만들기: Policy 리소스, 정책을 넣거나 뺀 PolicySet |
| | `ztop_evaluate` | ④ `POST /access/v1/evaluation`, mTLS. `decision`·`reason_codes`를 `ztop_outcome`에 |
| `ztop_http.c` | `ztop_http_send` | 요청 하나. 429면 `Retry-After`(초, 최대 30)만큼 기다렸다 최대 3번 다시 |
| | `ztop_http_send_basic` | Basic 인증 POST (토큰용). 비밀 값은 쓰고 바로 메모리에서 지운다 |
| | `add_ca_file` | `ZTOP_CA_FILE`을 시스템 CA에 더하기 (아래) |
| | `ztop_problem_text` | RFC 9457 problem+json(`title`·`detail`·`errors[]`)을 짧은 글로 |
| `quickstart.c` | `main`, `apply_and_publish`, `cleanup` | ①~⑤ 흐름, `--cleanup` |
| | `wait_for_policy` | 게시 뒤 PDP 반영까지 3초마다 다시 묻기 (최대 `ZTOP_WAIT_SECONDS`, 기본 60초) |
| | `compare` | ⑤ `expected.tsv`와 비교 |

모든 API 함수는 0(성공)·-1(실패)을 돌려주고, 실패 이유(HTTP 상태와 problem 글)를 stderr에 쓴다. 판단 API의 4xx·5xx는 `ztop_outcome.error`에 `HTTP403 …`처럼 담긴다. 메모리는 cJSON 객체를 돌려받은 쪽이 `cJSON_Delete`로 푼다.

### TLS

- **설치 CA를 «더해» 믿기**: `CURLOPT_CAINFO`는 시스템 CA를 «바꾸므로» 쓰지 않는다. 대신 `CURLOPT_SSL_CTX_FUNCTION` 콜백(`add_ca_file`)에서 curl이 시스템 CA를 읽어 둔 OpenSSL 저장소(`X509_STORE`)에 `ZTOP_CA_FILE`의 인증서를 더한다. 토큰 주소(auth)는 설치 CA 인증서를 쓰고 다른 주소는 공인 인증서를 쓸 수 있어서 둘 다 믿어야 한다.
- **mTLS(판단 API)**: 판단 API는 `Authorization` 머리글 없이 PEP 클라이언트 인증서로만 인증한다. `CURLOPT_SSLCERT`·`CURLOPT_SSLKEY`에 `ZTOP_PEP_CERT`·`ZTOP_PEP_KEY`(PEM)를 준다. 키에 암호가 걸려 있으면 `CURLOPT_KEYPASSWD`를 더한다.
- 서버 인증서 확인(`CURLOPT_SSL_VERIFYPEER`·`VERIFYHOST`)은 기본값(켜짐) 그대로 둔다.
- 샘플은 요청마다 curl 핸들을 새로 만든다. 판단을 많이 부르는 PEP에서는 핸들 하나를 다시 쓰면(연결 재사용) 빠르다.

## 자주 막히는 점

| 증상 | 원인 · 조치 |
|---|---|
| `SSL certificate problem: unable to get local issuer certificate` | 서버 인증서를 믿지 못함. `ZTOP_CA_FILE`에 함께 받은 설치 CA 파일을 준다 |
| 판단 호출이 `HTTP401`·`HTTP403` | PEP 인증서·키가 없거나 다른 테넌트 것. `ZTOP_PEP_CERT`·`ZTOP_PEP_KEY` 확인 |
| 토큰 발급 `HTTP 401` `unauthorized_client` | 클라이언트 ID·비밀 값 확인 |
| 적용 `HTTP 409` | 이미 있는 리소스에 `metadata.version`이 없거나 옛 판. 샘플은 조회해 넣는다 |
| `60초 안에 새 정책이 판단에 반영되지 않았습니다` | 게시는 됐으나 PDP가 아직 못 받음. 잠시 뒤 다시, 또는 `ZTOP_WAIT_SECONDS`를 늘린다 |
| `요청 한도 초과(429)` | 공개 데모의 요청 한도. 샘플이 `Retry-After`만큼 기다렸다 다시 보낸다 |
| 링크 오류 `undefined reference to curl_…` | libcurl 개발 패키지(`libcurl-devel`·`libcurl4-openssl-dev`) 설치, 또는 `CURL_LIBS` 지정 |

API의 요청·응답 형식과 오류 코드는 상위 폴더 `docs/api-guide.md`에 있다.

## 서드파티 소스

`third_party/cjson/`은 [cJSON](https://github.com/DaveGamble/cJSON) v1.7.19의 `cJSON.c`·`cJSON.h`를 고치지 않고 넣은 것이다. MIT 라이선스이며 전문은 `third_party/cjson/LICENSE`, 고지는 이 폴더의 `NOTICE`에 있다.
