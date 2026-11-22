# 보안 정책 / Security Policy

> 상태: **초안**. 신고 창구·기한은 공개 전(2026-12)에 확정합니다.
> Status: draft. The reporting channel and timelines are finalised before the public release.

## 취약점 신고 / Reporting a vulnerability

**공개 이슈·토론·PR에 취약점을 올리지 마세요.** / Please do not report vulnerabilities in public issues, discussions or pull requests.

- 저장소 공개 후: GitHub의 **Security → Report a vulnerability**(비공개 취약점 신고)를 씁니다.
- 공개 전·대체 창구: 보안 신고 전용 메일 주소 - **공개 전에 여기에 적습니다**.
- After the repository is public, use GitHub private vulnerability reporting (Security → Report a vulnerability). A dedicated e-mail address will be listed here before release.

신고에 넣어 주세요 / Please include: 영향받는 버전·구성요소, 재현 방법, 영향(가능하면 개념 증명), 연락처. / affected version and component, steps to reproduce, impact, how to reach you.

## 처리 기한 (초안) / Response targets (draft)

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

LTS 정책이 정해지면 이 표를 고칩니다. / This table follows the LTS policy once decided.

## 설치와 공급망 / Installation and supply chain

K-ZTOP은 오픈소스 프로젝트입니다. 설치기는 이 저장소를 git으로 받아 **K-ZTOP 구성요소를 서버에서 소스로 빌드**하고, PostgreSQL·Keycloak·Traefik 같은 다른 오픈소스는 공식 배포본을 **다이제스트로 고정**해 받습니다. 미리 빌드한 K-ZTOP 이미지·바이너리 배포(서명·SBOM 포함)는 이후 단계에서 추가합니다.
K-ZTOP is an open source project. The installer clones this repository, builds the K-ZTOP components from source on the server, and fetches other open source components from their official distributions pinned by digest. Prebuilt, signed K-ZTOP images and binaries come in a later phase.
