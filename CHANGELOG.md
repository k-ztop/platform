# 변경 기록 / Changelog

공개판의 변경만 적습니다. 1.0 전에는 동작과 API가 바뀔 수 있습니다.
Changes of the public edition only. Before 1.0 behaviour and APIs may change.

## 0.9.0-rc.2 (2027-01-02)

태그와 GitHub Release로 내는 첫 공개판입니다. 0.9.0-rc.1은 공개판에서 태그로 내지 않았습니다. 짝이 되는 명세는 k-ztop/spec의 같은 판입니다.
First public edition with a tag and a GitHub Release (0.9.0-rc.1 was never tagged here). Use it with the same version of k-ztop/spec.

### 호환 영향 / Compatibility

지금까지의 공개판을 쓰고 있다면 아래를 확인해 주세요. / Check these when you already use the public edition.

| 바뀐 동작 | 영향을 받는 경우 | 대응 |
|---|---|---|
| PDP가 서명 없는 번들 파일을 거부합니다. `-bundle-file`에 검증 키가 없으면 시작하지 않습니다. | `-bundle-file`로 띄우는 PDP | 운영: 서명된 형식(`ztop-bundle-file/v1`)을 쓰고 `-bundle-keys`로 공개키를 줍니다. 개발·시험: `-bundle-allow-stub`을 붙입니다. |
| 시작할 때 번들이 거부되면 종료하지 않고 떠서 모든 요청을 `DENY_NO_POLICY`로 거부합니다. | 시작 실패로 번들 오류를 알아내던 운영 절차 | 오류 로그 `bundle refused at start`나 사유 코드로 확인합니다. |
| 이미 적재한 것보다 낮은 리비전, 같은 리비전인데 내용이 다른 번들을 거부합니다. | 예전 리비전으로 되돌리던 경우 | 되돌릴 내용을 새 리비전으로 게시합니다. |
| `-bundle-url`을 쓰는 PDP가 60초 동안 번들을 받지 못하면 N2SF C·S 등급을 `DENY_GRADE_DISCONNECTED`로 거부합니다. O 등급은 가진 번들로 판단합니다. | 번들 서버와 끊긴 채로 C·S 등급을 판단하던 경우 | `-central-disconnect-after`로 시간을 바꿉니다. `0`이면 이 규칙을 쓰지 않습니다. |
| 외부 발급자(`-idp-file`의 둘째 항목부터)의 토큰은 그 발급자를 적은 `LoaMapping`이 있을 때만 `acr`을 인정합니다. | 외부 발급자의 `acr`로 보증 수준을 판단하던 정책 | 번들에 `spec.idp`가 그 발급자 이름인 `LoaMapping`을 넣습니다. |
| SDK는 PDP가 응답하지 않으면 캐시의 허용 중 O 등급으로 확인되지 않은 것을 바로 버립니다. | `failsafe: cache`를 쓰면서 자원 등급을 보내지 않는 앱 | O 등급 자원이면 요청의 자원 속성 `n2sf_grade`에 `O`를 적습니다. |
| 구성요소 인증서로 부른 판단은 기록의 PEP ID가 인증서 이름이 아니라 공개 이름(`ztop-radius-<테넌트>` → `radius`)입니다. | 결정 이벤트를 인증서 이름으로 찾던 경우 | 공개 이름으로 찾습니다. |
| PDP의 `/metrics`(`-metrics`)가 같은 서버의 수집기에만 답하고 나머지는 403입니다. loopback 연결이고 전달 헤더가 없어야 하며, TLS면 `-client-ca`가 확인한 구성요소 클라이언트 인증서(PEP 인증서 제외)가 필요합니다. | 다른 서버에서, 리버스 프록시를 거쳐, 또는 인증서 없이 TLS로 지표를 읽던 경우 | 같은 서버의 수집기가 클라이언트 인증서로 읽게 합니다. |

In short: unsigned bundle files need `-bundle-allow-stub` (development only) or a signed file with
`-bundle-keys`; a refused bundle at start means deny-all instead of exit; older bundle revisions are
refused; a PDP without a successful bundle poll for 60 s denies N2SF grades C and S
(`-central-disconnect-after`, 0 = off); an external issuer's `acr` counts only with a `LoaMapping`
naming that issuer; the SDKs drop cached permits not known to be for grade O when the PDP does not
answer; decisions asked with a component certificate are recorded under the component's public name;
`/metrics` answers a collector on the same host only (loopback, no forwarding header, and over TLS a
component client certificate).

### 추가 / Added

- PDP: 서명된 번들 파일 검증(서명, 리비전 순서, 유효기간). `-bundle-state-file`, `-bundle-expiry-grace`
- PDP: 중앙과 단절됐을 때 등급별 처리. 응답 헤더 `Ztop-Central-Link: down`, 분리 구간용 `-no-central-link`
- PDP: 허용한 구성요소가 PEP를 대신해 묻는 호출. 헤더 `X-Ztop-On-Behalf-Of-Cert`, 옵션 `-on-behalf-of`
- PDP: 발급자별 `amr` 변환(`amr_map`)과 사설 CA(`ca_file`)
- PEP SDK(Go·Java·TypeScript): PDP가 끊겼을 때 구간 안 로컬 PDP에 묻기(`LocalPDP`, `withLocalPdp`, `localPdp`)
- 정책 도구: 서명하지 않고 번들을 만드는 `build`의 `unsigned`
- 정책 속성 `device.registration`

### 바뀜 / Changed

- 승인된 세션 종료(`revoke_session`)가 그 세션의 판단 토큰도 폐기합니다.
- PDP 시작 때 판단 토큰 폐기 DB에 연결되지 않아도 PDP가 뜨고, 연결될 때까지 폐기 요청에는 503으로 답합니다.
- PDP의 PEP 등록 목록을 읽는 코드를 공용 패키지(`runtime/internal/pepreg`)로 옮겼습니다. 판단 결과는 그대로이고, 목록을 못 읽을 때의 로그 문구가 `PEP list not read, keeping the last one`으로 바뀌었습니다.
- Go 1.27.5, `golang.org/x/net` v0.65.0 등 의존성 판 올림

### 고침 / Fixed

- PDP가 시작하는 동안 `-bundle-file`의 파일이 바뀌면 새 번들을 놓치고, 파일이 다시 바뀔 때까지 이전 번들로 판단하던 문제를 고쳤습니다.

### 보안 / Security

- PDP의 지표를 켰을 때 `/pdp`를 떼고 PDP로 넘기는 리버스 프록시에서 `/pdp/metrics`가 인증 없이 열리던 것을 막았습니다. 지표를 켜지 않은 PDP는 해당하지 않습니다.
  With `-metrics` on, a reverse proxy that strips `/pdp` served `/pdp/metrics` without authentication; the PDP now refuses it.

### 문서 / Documentation

- 빠른 시작에 Windows(PowerShell) 실행 방법, 가짜 플랫폼 README에 자원 등록부 예시, PDP README의 빌드 명령 정리 (외부 기여)
- 이름 형식 정규식이 문서에서 잘려 나오던 것을 바로잡음
