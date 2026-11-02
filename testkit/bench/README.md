# 성능 벤치마크 스위트 (0.9 기본 측정)

1차년도 성과지표 가운데 성능 네 가지(표준 API 지연, 표준 API 요청 처리 성능, 정책 집행 성능, 이벤트 처리 성능)를 같은 방법으로 다시 재기 위한 도구·시나리오·절차다. **측정값과 조건만 내고 목표 달성 여부는 판정하지 않는다.** 판정은 결과를 읽는 사람이 목표값과 조건을 함께 보고 한다.

## 무엇을 재나

| 지표 | 이 스위트에서 재는 것 | 도구 |
|---|---|---|
| 표준 API 지연 | 부하 서버에서 진입점(443)을 거친 F1 판단 요청의 왕복 지연 p50·p95·p99. 예정 시각부터 응답까지(열린 부하) | `load.sh … decide` |
| 표준 API 요청 처리 성능 | 지연 p95가 정한 한도(예: 100ms) 안이고 오류·문맥 없는 판단이 0인 가장 높은 단계의 초당 판단 수 | `load.sh … decide`(단계) |
| 정책 집행 성능 | PDP가 판단 하나에 쓴 서버 처리 시간 `latency_us`(판단 이벤트에 들어 있음)의 평균. 측정 구간의 판단 이벤트에서 계산 | `store.sh` |
| 이벤트 처리 성능 | 진입점을 거친 F3 집행 이벤트 접수량(초당 이벤트), 저장 완료량(이벤트 저장소에 들어간 수), 손실(보낸 수 − 저장 수), 판단 이벤트의 저장 손실 | `load.sh … events`, `store.sh` |

## 시나리오

판단 요청은 시험 씨앗(`samples/e2e/pip-seed.json`, 설치 답 `testSeed: true`)의 사용자·기기를 쓴다. `requests/`의 `__ISSUER__`는 `ISSUER`로 바뀐다(판단 토큰이 실제로 서명된다).

| 경우 | 요청 | 판단 | 판단 하나의 일 |
|---|---|---|---|
| `O-ok` | O 등급, 사용자 + 기기 | permit | 문맥 조회 2번(값, permit 뒤 revision 확인), 정책 평가, 판단 토큰 서명, 판단 이벤트 |
| `O-none` | O 등급, 사용자만 | permit | 같음(기기 없음) |
| `S-none` | S 등급, 기기 없음 | deny `DENY_DEVICE` | 문맥 조회 1번, 정책 평가, 판단 이벤트 |

이벤트는 PEP Agent가 보내는 `kr.ztop.enforcement.v1`과 같은 모양을 요청 하나에 `-batch`개(예: 50, 200) 묶어 보낸다(source `/ztop/<테넌트>/pep-agent/bench-<실행>`).

## 준비

1. 대상 서버: 설치판(`testSeed: true`). 부하 도구가 대상의 CPU를 나눠 쓰지 않게 **부하 서버를 따로** 둔다.
2. 부하 서버의 작업 폴더(root 전용)에 둔다.
   - `ztop-pch-bench`(`cd testkit && go build ./cmd/ztop-pch-bench`)
   - 이 폴더의 스크립트와 `requests/`
   - 테넌트 PEP 인증서·키(`pep.crt`·`pep.key`, 예: 대상의 `/etc/k-ztop/pki/public/ztop-pep-agent.crt`와 `/etc/k-ztop/pki/private/ztop-pep-agent.key`)
   - 진입점 CA(`ca.crt`, 대상의 `/etc/k-ztop/pki/public/ca.crt`)
   측정 뒤 키 사본은 지운다.
3. 대상 서버에서 `sample.sh`를 띄운다(측정이 끝나면 멈춤): `sudo systemd-run --unit=bench-sample /bin/bash $PWD/sample.sh $PWD/sample.jsonl 5`

## 실행

```bash
export TARGET=<대상 주소> ADDR=default.<설치 주소> ISSUER=https://auth.<설치 주소>/realms/ztop PROCS=2
# 판단: 경우마다 단계를 올리고, p95가 1초를 넘으면 그 경우는 멈춘다(과부하가 다음 측정에 남지 않게)
./steps.sh dec decide "O-ok O-none S-none" "250 500 750 1000 1250 1500 2000 3000 4000"
# 이벤트: 요청 초당 단계(묶음 200이면 초당 이벤트는 200배)
STOP_P95=3000 ./steps.sh ev events "200 50" "5 10 25 50 100 150 250"
```

- 판단 요청은 `SESSIONS`(기본 50)개 세션 id를 돌려 쓴다. PDP는 같은 주체·자원·세션의 O 등급 단순 허용을 1분 창으로 묶어 판단 이벤트 하나로 남기므로(설치 답 `decisionEvents` 기본 `aggregate`), 세션이 적으면 판단 이벤트가 거의 요약된다. 세션마다 다른 판단(요약 안 됨)도 보려면 `SESSIONS`를 보내는 판단 수보다 크게 준다.
- PCH 조회 모드와 F2 모드를 비교하려면 대상의 `ZTOP_PDP_PIP_CONTEXT_API`만 바꿔 PDP를 다시 시작하고 같은 판단 단계를 다시 돌린다.
- 결과: `results/<라벨>.jsonl`(단계마다 한 줄, 부하 프로세스별 `ztop-pch-bench -json` 결과와 시작·끝 시각).

## 결과 표

단계마다 대상 서버에서 `store.sh <시작> <끝> /ztop/default/pep-agent/bench-`를 돌려 한 줄씩 모으고(`store.jsonl`), 표본(`sample.jsonl`)과 함께 표를 만든다.

```bash
python3 report.py sample.jsonl store.jsonl results/dec-*.jsonl
```

표의 칸: 보냄·성공·오류, 달성 초당, 클라이언트 지연 p50·p95·p99(ms), 판단 결과, 문맥 없이 내린 판단(응답에 `context_snapshot_id`가 없음: F2 모드면 전부, PCH 조회 모드면 PCH 조회 실패), 대상 프로세스별 CPU(100 = 코어 하나), 유휴, 저장된 판단 이벤트(괄호는 저장되지 않은 수), `latency_us` 평균·p95.

## 읽을 때 주의

- **문맥 없이 내린 판단**이 0이 아니면 그 단계는 PCH 판단 용량을 넘었다. PDP는 PCH 조회가 시한(300ms)을 넘으면 문맥 없이 판단한다.
- **판단 이벤트 저장 손실**: PDP는 판단 이벤트를 한 곳에서 묶어 보내고 대기열이 차면 버린다. 판단은 버텨도 판단 이벤트가 저장되지 않을 수 있으니 같이 본다.
- 판단 이벤트는 판단 하나에 약 2KB씩 이벤트 저장소에 쌓인다. 긴 측정 전에 디스크를 본다.
- 과부하 단계 뒤에는 회복할 시간을 둔다(`GAP`, `CASE_GAP`). 같은 실행에서 앞 경우의 과부하가 남으면 다음 경우의 첫 단계가 크게 나빠진다.
- 진입점을 거치므로 지연에는 네트워크·Traefik이 들어간다. 서버 안 loopback으로 잰 값과 섞지 않는다.
