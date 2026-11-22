# 기여 안내 / Contributing

K-ZTOP 플랫폼 본체(`k-ztop/platform`)에 기여해 주셔서 고맙습니다. 이 저장소는 **공개 전 개발본**이며 2026-12에 공개될 예정입니다.
Thank you for contributing to the K-ZTOP platform. This repository is a pre-release development tree; it becomes public in December 2026.

## 시작하기 / Getting started

- 필요한 도구, 빌드·시험 명령은 [docs/development/README.md](docs/development/README.md)에 있습니다.
- PR 전에 `make check`를 돌려 주세요. CI(`build.yml`)가 같은 검사를 합니다.
- 클론한 뒤 한 번 `git config core.hooksPath .githooks`를 실행합니다. `commit-msg` 훅이 아래 7번을 검사합니다. / After cloning, run `git config core.hooksPath .githooks` once.
- Tools and commands: [docs/development/README.md](docs/development/README.md). Run `make check` before opening a pull request; CI runs the same checks.

## PR 규칙 / Pull requests

1. **작게, 하나씩.** 한 PR에는 한 가지 변경만 넣습니다. / One change per pull request.
2. **DCO 서명.** 모든 커밋에 `Signed-off-by:`를 붙입니다(`git commit -s`). 기여한 코드를 Apache-2.0으로 제공한다는 확인입니다 ([DCO 1.1](https://developercertificate.org/)). / Sign off every commit (Developer Certificate of Origin); contributions are made under Apache-2.0.
3. **보안 체크리스트.** PR 설명의 체크리스트를 채웁니다. "해당 없음"도 표시합니다. / Fill in the security checklist in the PR template.
4. **새 의존성.** 라이선스가 정책 A 분류(Apache-2.0·MIT·BSD·ISC·PostgreSQL)인지 확인하고 PR에 적습니다. B 분류(MPL·EPL·LGPL)는 리뷰 후 [tools/license/policy.yaml](tools/license/policy.yaml) 예외 목록에 올립니다. GPL·AGPL·SSPL·BUSL 등은 쓰지 않습니다. / New dependencies must be license class A; class B needs a reviewed exception; GPL/AGPL/SSPL/BUSL are not allowed.
5. **비밀값 금지.** 비밀번호·토큰·키·내부 접속 정보를 커밋하지 않습니다. 모든 PR은 비밀값 검사(gitleaks)를 거칩니다. / Never commit secrets; every PR is scanned.
6. **리뷰.** 메인테이너 1명 이상의 승인 후 병합합니다. 보안 관련 경로(`runtime/crypto/`, 인증·감사, 설치기 등, [CODEOWNERS](.github/CODEOWNERS))는 보안 담당 리뷰가 필요합니다. / At least one maintainer approval; security paths need a security review.
7. **자동 생성 표기 금지.** 커밋 메시지·소스·문서에 코드 생성 도구의 공동 작성자 줄이나 도구 광고 문구를 넣지 않습니다. 작성 책임은 커밋한 사람에게 있습니다. / No tool-generated co-author trailers or tool advertisements in commits, sources or docs.

## 구성요소 성숙도 / Component maturity

구성요소 폴더마다 `metadata.yaml`에 성숙도(`development` → `alpha` → `beta` → `stable`)를 적습니다. 올리는 조건과 형식은 [docs/development/metadata.md](docs/development/metadata.md)를 보세요.
Each component folder carries its maturity in `metadata.yaml`; see [docs/development/metadata.md](docs/development/metadata.md).

## 보안 취약점 / Security issues

취약점은 공개 이슈로 올리지 말고 [SECURITY.md](SECURITY.md)의 방법으로 알려 주세요.
Do not open public issues for vulnerabilities; follow [SECURITY.md](SECURITY.md).

## 라이선스 / License

기여한 코드는 [Apache License 2.0](LICENSE)으로 배포됩니다. / Contributions are licensed under the Apache License 2.0.
