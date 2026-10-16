# specgen - spec 생성 모델 받는 자리

`k-ztop/spec`(표준 API·데이터 모델·이벤트·종)에서 **태그마다 Go·Java 모델 패키지**가 생성됩니다(운영 구조 v0.3 2.1, B5). 이 폴더는 그것을 본체가 받는 자리입니다.

> 상태: **자리만**. 생성 방식은 spec 작업이 정하는 중이며, 정해지면 이 문서와 빌드 설정을 맞춥니다.

## 받는 방식

| 안 | 방식 | 장점 | 단점 |
|---|---|---|---|
| **V (비공개 기간 권장)** | spec 태그의 생성 코드를 이 폴더에 **복사해 커밋** (`specgen/go/`, `specgen/java/`) + `spec.lock`(spec 태그·커밋·생성기 버전). 갱신은 스크립트 1개 + PR | 비공개 저장소 간 인증 불필요(CI 비밀값 없음), 빌드가 오프라인·재현 가능, 리뷰에서 API 변경이 diff로 보임 | 생성 코드가 저장소에 들어옴 |
| M | Go: `github.com/k-ztop/spec/gen/go` 모듈을 `require`, Java: Maven 저장소에서 받기 | 표준적인 의존성 관리 | 비공개 기간엔 CI에 다른 저장소 읽기 토큰 필요(`GOPRIVATE`, Secrets), GitHub Packages Maven은 공개 후에도 읽을 때 인증 필요 ★ → 공개 후 Maven Central 검토 |

V로 시작해 공개 후 M으로 옮기는 것도 가능합니다(가져오는 import 경로를 처음부터 같게 두면 코드 변경 없음).

## spec 작업과 맞출 것

- Go 모듈 경로와 패키지 이름 (예: `github.com/k-ztop/spec/gen/go/...`)
- Java 그룹·패키지 (본체는 지금 `kr.ztop`)
- 생성기·버전(OpenAPI·JSON Schema·proto)과 그 라이선스(생성 코드에 붙는 런타임 라이브러리 포함 - 정책 A여야 함)
- 태그 규칙 (본체와 같은 MAJOR.MINOR - 운영 구조 6절)
