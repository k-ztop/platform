<!--
SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
SPDX-License-Identifier: Apache-2.0

Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
Created: 2026-10-21
Purpose: How the NGINX auth_request caller sample asks the PEP Agent, with and without device certificates (mTLS).
-->

# 호출 샘플 P6 - NGINX auth_request

NGINX가 요청마다 PEP Agent(`/auth_request`)에 묻고 2xx면 통과, 401이면 추가 인증, 403이면 거부한다. 흐름과 환경 변수는 [호출 샘플 README](../README.md)를 본다.

| 파일 | 내용 |
|---|---|
| [nginx.conf](nginx.conf) | 기본 예. 신원은 `Authorization: Bearer <ID 토큰>`(PDP가 검증). 기기 인증서를 받지 않으므로 기기 id 없음 |
| [nginx-mtls.conf](nginx-mtls.conf) | 기기 인증서(mTLS) 예. 기기 CA로 클라이언트 인증서를 검증하고, 인증서의 기기 id를 머리 `x-ztop-device-id`로 PEP Agent에 넘김 |
| [device-cert.sh](device-cert.sh) | 시험용 기기 CA·기기 인증서·게이트웨이 서버 인증서 만들기(OpenSSL) |
| [flow.sh](flow.sh) | 세 기능 흐름(인증·권한 확인·차단). `ZTOP_GATEWAY_URL`이 있으면 NGINX를 거쳐 묻는다 |
| [validate.sh](validate.sh) | 두 설정 파일 문법 확인(`nginx -t`, 서버를 띄우지 않음) |

## 기기 인증서로 기기 id 넘기기

기본 모델의 민감(S)·기밀(C) 자원은 기기 상태를 본다. 게이트웨이 경로에서 기기 id가 없으면 `DENY_DEVICE`다. 기기 id는 사용자가 보낸 값이 아니라 **게이트웨이가 검증한 기기 인증서**에서 나와야 한다.

```
기기(클라이언트 인증서) --mTLS--> NGINX --auth_request + x-ztop-device-id--> PEP Agent --subject.properties.device_id--> PDP
```

1. **기기 인증서**: 주체 CN=`<기기 id>`, URI SAN `urn:ztop:device:<기기 id>`, 확장 키 용도 `clientAuth`. 기기 id는 기기 상태(`device.posture`)를 관측할 때 쓰는 id와 같아야 한다. 영문·숫자·`.`·`_`·`-`(첫 글자 영문·숫자), 128자까지.
2. **NGINX 검증**: `ssl_verify_client on`, `ssl_client_certificate`에 기기 CA. 인증서가 없거나(496) 검증에 실패하면(495) PEP에 묻지 않고 403으로 끝낸다. 폐기 목록은 `ssl_crl`.
3. **기기 id 꺼내기**: NGINX(오픈 소스)에는 SAN을 읽는 변수가 없어, 검증을 통과한 인증서(`$ssl_client_verify` = `SUCCESS`) 주체의 맨 앞 CN을 `map`으로 꺼낸다. 그래서 `ssl_client_certificate`에는 **기기 인증서만 발급하는 CA**만 둔다. 사용자·서버 인증서도 발급하는 CA를 두면 그 CN이 기기 id로 통과한다. Envoy는 같은 인증서의 URI SAN(`%DOWNSTREAM_PEER_URI_SAN%`)을 쓴다.
4. **위조 방지**: `/auth_request`와 앱으로 가는 요청 모두 `proxy_set_header x-ztop-device-id $ztop_device_id;`로 덮는다. 값이 비면 NGINX는 그 머리를 보내지 않으므로, 클라이언트가 직접 붙인 `x-ztop-device-id`는 PEP Agent와 앱에 닿지 않는다.
5. **PEP Agent 설정**: `-gateway-device-header x-ztop-device-id`(환경 `ZTOP_PEPAGENT_GATEWAY_DEVICE_HEADER`)로 켠다. Agent는 이 머리를 **믿는 게이트웨이 주소**에서 온 요청에서만 쓴다(`-gateway-device-from`, 기본 루프백 = 같은 서버의 NGINX). NGINX가 다른 서버에 있으면 그 주소를 `-gateway-device-from`에 적고, Agent가 그 주소에서 닿는 곳에서 듣게 한다. 자세한 것은 [PEP Agent README](../../../runtime/pep-agent/README.md)의 "기기 id".

설치판 PEP Agent의 설정 파일(`/etc/k-ztop/config/runtime/ztop-pep-agent.env`)은 설치기가 쓴다. 이 두 값은 설치 답변 `spec.pepAgent`에 적고 설치기를 다시 실행한다. 설치기가 `ZTOP_PEPAGENT_GATEWAY_DEVICE_HEADER`·`ZTOP_PEPAGENT_GATEWAY_DEVICE_FROM`으로 넣고 PEP Agent를 다시 띄운다.

```yaml
spec:
  pepAgent:
    gatewayDeviceHeader: x-ztop-device-id
    # NGINX가 다른 서버에 있을 때만(주소 또는 CIDR). 비우면 루프백만 믿는다.
    # gatewayDeviceFrom: [192.0.2.10]
```

`gatewayDeviceFrom`을 적으면 그 목록만 믿고 루프백은 믿지 않는다. 같은 서버의 NGINX도 함께 쓰면 `127.0.0.1`을 목록에 넣는다. `gatewayDeviceFrom`만 적고 `gatewayDeviceHeader`를 비우면 설치기가 답변 오류로 멈춘다. 두 칸을 모두 비우면 기기 머리를 쓰지 않는다(Envoy 샘플과 `demoSeed`를 함께 켠 데모 서버는 예전처럼 `x-ztop-device-id`).

게이트웨이 경로(P3·P5·P6)의 자원 등급은 PEP Agent 자원 규칙(`ZTOP_PEPAGENT_ENVOY_RULES_FILE`, `[{host, path_prefix, n2sf_grade, …}]`)이 정하고, 규칙에 없는 경로는 공개(O)다.

## 기기 인증서 발급

실제 배치는 기관의 기기 CA(단말 관리·사내 PKI)가 기기마다 발급하고, NGINX에는 그 CA 인증서만 둔다. 설치판에는 기기 전용 CA가 없다. 설치기 CA(`ztopctl cert`)는 플랫폼 구성요소와 PEP 인증서를 발급하는 CA라 NGINX 기기 CA로 쓰면 안 된다(그 CN이 기기 id로 통과한다).

시험에는 `device-cert.sh`로 시험 기기 CA를 따로 만든다. 키는 P-256, 비밀 키 파일은 600, 폴더는 700이다.

```bash
bash device-cert.sh ca     ~/device-pki                    # 시험 기기 CA: device-ca.crt·device-ca.key (365일)
bash device-cert.sh device ~/device-pki e2e-device-ok 1    # 기기 인증서: e2e-device-ok.crt·.key (1일, 기본 30일, 최대 365일)
bash device-cert.sh server ~/device-pki gateway.ztop.example   # NGINX 서버 인증서 gateway.crt·.key (시험 서버 CA gateway-ca.crt로 서명)
openssl x509 -in ~/device-pki/e2e-device-ok.crt -noout -subject -ext subjectAltName,extendedKeyUsage
```

NGINX에 둘 파일: `gateway.crt`·`gateway.key`(서버), `device-ca.crt`(기기 CA, 키는 두지 않음). `nginx-mtls.conf`는 `/etc/nginx/ztop/`를 본다. 시험이 끝나면 CA 키와 폴더를 지운다.

호출(기기 인증서 + ID 토큰):

```bash
ZTOP_GATEWAY_URL=https://gateway.ztop.example:8443 ZTOP_GATEWAY_CA=~/device-pki/gateway-ca.crt \
ZTOP_DEVICE_CERT=~/device-pki/e2e-device-ok.crt ZTOP_DEVICE_KEY=~/device-pki/e2e-device-ok.key \
ZTOP_ID_TOKEN=… bash flow.sh
```

## 실측 (2026-10-21, 설치판 0.9 main, `testSeed`, NGINX 1.26.3)

설치판 PEP Agent에 기기 머리를 켜고(`x-ztop-device-id`, 믿는 게이트웨이는 기본 루프백), 같은 서버의 NGINX(`nginx-mtls.conf`)를 거쳐 실제 로그인 ID 토큰(비밀번호 + OTP, 인가 등급 S)으로 물었다. 기기 인증서는 `device-cert.sh`로 만든 시험 기기 CA가 발급했다. 가동 시험 씨앗에서 `e2e-device-ok`는 관리되는 기기, `e2e-device-unmanaged`는 관리 안 되는 기기다.

| 경우 | 결과 |
|---|---|
| 인증서 `e2e-device-ok`, 공개(O)·민감(S) | 허용 200, 앱이 받은 `x-ztop-device-id: e2e-device-ok` |
| 인증서 `e2e-device-unmanaged`, 민감(S) | 거부 403 `DENY_DEVICE` |
| 인증서 없음 | 403 "등록된 기기 인증서가 필요합니다"(PEP에 묻지 않음) |
| 다른 CA가 발급한 같은 CN(`e2e-device-ok`) 인증서 | 403 (위와 같음) |
| 인증서 `e2e-device-unmanaged` + 클라이언트가 붙인 `x-ztop-device-id: e2e-device-ok` (`urn:ztop:device:` 형도) | 거부 403 `DENY_DEVICE` (위조 머리 무시) |
| 인증서 `e2e-device-ok` + 위조 머리 `e2e-device-unmanaged` | 허용 200, 앱이 받은 머리도 `e2e-device-ok` |
| 인증서 `e2e-device-ok`, 기밀(C) | 거부 403 `DENY_GRADE` (사용자 인가 등급 S) |

PEP Agent가 PDP에 보내는 판단 입력은 입력을 기록하는 시험용 PDP를 붙여 따로 확인했다.

| 경우 | PDP 입력의 `subject.properties.device_id` |
|---|---|
| NGINX 경유, 인증서 `e2e-device-ok` | `e2e-device-ok` |
| NGINX 경유, 인증서 `e2e-device-unmanaged` + 위조 머리 `e2e-device-ok` | `e2e-device-unmanaged` |
| 루프백이 아닌 서버 주소에서 Agent에 직접, 머리 `e2e-device-ok` (`-gateway-device-from` 없음) | 없음 |
| 같은 경우, `-gateway-device-from <그 주소>` | `e2e-device-ok` |

같은 서버 안의 프로그램은 NGINX를 거치지 않고 Agent(루프백)에 기기 머리를 직접 보낼 수 있다. 이것은 P1 REST로 `device_id`를 보내는 것과 같은 신뢰 범위(서버 안)다.
