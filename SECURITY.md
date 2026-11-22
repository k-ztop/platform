# 보안 정책 / Security Policy

## 취약점 신고 / Reporting a vulnerability

**공개 이슈·토론·PR에 취약점을 올리지 마세요.** / Please do not report vulnerabilities in public issues, discussions or pull requests.

- GitHub의 **Security → Report a vulnerability**(비공개 취약점 신고)를 씁니다.
- 메일로도 받습니다: [sga-zt-platform@sgacorp.kr](mailto:sga-zt-platform@sgacorp.kr)
- Use GitHub private vulnerability reporting (Security → Report a vulnerability), or e-mail [sga-zt-platform@sgacorp.kr](mailto:sga-zt-platform@sgacorp.kr).

신고에 넣어 주세요 / Please include: 영향받는 버전·구성요소, 재현 방법, 영향(가능하면 개념 증명), 연락처. / affected version and component, steps to reproduce, impact, how to reach you.

## 처리 기한 / Response targets

| 단계 / Step | 목표 / Target |
|---|---|
| 접수 확인 / Acknowledgement | 영업일 3일 이내 / 3 business days |
| 1차 판정(심각도) / Triage | 10일 이내 / 10 days |
| 수정 배포 - 심각(Critical)·높음(High) / Fix - critical, high | 30일 이내 / 30 days |
| 수정 배포 - 보통 이하 / Fix - medium, low | 다음 정기 릴리스 / next scheduled release |

수정이 나오면 보안 공지(GitHub Security Advisory)를 내고, 필요하면 CVE를 받습니다. 신고자는 원하면 공지에 이름을 올립니다.
Fixes are announced with a GitHub Security Advisory and a CVE where applicable; reporters are credited if they wish.

## 지원 버전 / Supported versions

| 버전 / Version | 지원 / Supported |
|---|---|
| 0.9.x (첫 공개, 2026-12) | 예 / yes |
| `main` (개발) | 최신 커밋만 / latest commit only |

## 소스와 의존성 / Source and dependencies

이 저장소는 소스로 배포합니다. Go 모듈의 의존성은 `go.mod`·`go.sum`으로 판과 체크섬을 고정하고, Go 체크섬 데이터베이스로 검증합니다.
This repository is distributed as source. Go dependencies are pinned by version and checksum in `go.mod` and `go.sum` and verified against the Go checksum database.
