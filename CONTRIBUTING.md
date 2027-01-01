# 기여 안내 / Contributing

K-ZTOP 플랫폼(`k-ztop/platform`)에 기여해 주셔서 고맙습니다. 이 저장소는 1차년도(2026) 공개판입니다.
Thank you for contributing to the K-ZTOP platform. This repository is the first-year public edition.

## 시작하기 / Getting started

- Go 1.27 이상이 필요합니다. 빌드와 시험은 `make build`, `make test`입니다([README](README.md)).
- PR 전에 `make check`(gofmt 검사 + 시험)를 돌려 주세요.
- Go 1.27 or later. Build and test with `make build` and `make test`; run `make check` before opening a pull request.

## 참여 순서 / How to contribute

1. [이슈](https://github.com/k-ztop/platform/issues)에서 할 일을 고르거나 새로 만듭니다. 처음이라면 `good first issue` 라벨을 보세요.
2. 저장소를 포크하고 브랜치를 만듭니다.
3. Pull request를 보냅니다. 받아들인 변경은 메인테이너가 개발 저장소에도 옮겨 다음 공개판에 이어집니다.

Pick or open an issue, fork, and send a pull request. Accepted changes are carried into the development tree, so later public editions keep them.

## PR 규칙 / Pull requests

1. **작게, 하나씩.** 한 PR에는 한 가지 변경만 넣습니다. / One change per pull request.
2. **DCO 서명.** 모든 커밋에 `Signed-off-by:`를 붙입니다(`git commit -s`). 기여한 코드를 Apache-2.0으로 제공한다는 확인입니다 ([DCO 1.1](https://developercertificate.org/)). / Sign off every commit (Developer Certificate of Origin); contributions are made under Apache-2.0.
3. **새 의존성.** 라이선스가 허용 분류(Apache-2.0·MIT·BSD·ISC·PostgreSQL)인지 확인하고 PR에 적습니다. MPL·EPL·LGPL은 리뷰가 필요하고, GPL·AGPL·SSPL·BUSL 등은 쓰지 않습니다. / New dependencies must use a permissive license; MPL, EPL and LGPL need a review; GPL, AGPL, SSPL and BUSL are not allowed.
4. **비밀값 금지.** 비밀번호·토큰·키·내부 접속 정보를 커밋하지 않습니다. / Never commit secrets.
5. **리뷰.** 메인테이너 1명 이상의 승인 후 병합합니다. / At least one maintainer approval.
6. **자동 생성 표기 금지.** 커밋 메시지·소스·문서에 코드 생성 도구의 공동 작성자 줄이나 도구 광고 문구를 넣지 않습니다. 작성 책임은 커밋한 사람에게 있습니다. / No tool-generated co-author trailers or tool advertisements; the committer is responsible for the change.

## 명세 변경 / Specification changes

API·데이터 모델·이벤트 스키마를 바꾸려면 [k-ztop/spec](https://github.com/k-ztop/spec)에 먼저 이슈나 PR을 올려 주세요. 이 저장소는 명세를 따릅니다.
Changes to the API, data model or event schemas start in [k-ztop/spec](https://github.com/k-ztop/spec).

## 구성요소 성숙도 / Component maturity

구성요소 폴더마다 `metadata.yaml`에 성숙도(`development` → `alpha` → `beta` → `stable`)를 적습니다.
Each component folder carries its maturity in `metadata.yaml`.

## 보안 취약점 / Security issues

취약점은 공개 이슈로 올리지 말고 [SECURITY.md](SECURITY.md)의 방법으로 알려 주세요.
Do not open public issues for vulnerabilities; follow [SECURITY.md](SECURITY.md).

## 라이선스 / License

기여한 코드는 [Apache License 2.0](LICENSE)으로 배포됩니다. / Contributions are licensed under the Apache License 2.0.
