# specgen - spec 생성 모델 받는 자리

`k-ztop/spec`(표준 API·데이터 모델·이벤트·종)에서 **태그마다 Go·Java 모델 패키지**가 생성됩니다(운영 구조 v0.3 2.1, B5). 이 폴더는 그것을 본체가 받는 자리입니다.

> 상태 (2026-10-19, spec `d77f909`): **Go는 안 V로 받음** - `specgen/go/`(모듈 `github.com/k-ztop/spec/gen/go`)에 spec 커밋의 `gen/go`(go-jsonschema 모델 `model/v1`, buf 생성 `ztop/...` protobuf·gRPC)를 복사하고 `specgen/go/spec.lock`에 spec 커밋을 적습니다. Java는 지금처럼 옆 spec 체크아웃을 복합 빌드로 받습니다(`management/settings.gradle.kts`).

## Go: 받기와 쓰기

```bash
./specgen/sync-go.sh            # 옆 ../spec 의 HEAD 커밋에서 복사 (커밋된 것만, 작업 트리는 안 봄)
./specgen/sync-go.sh ../spec v0.9.0-alpha.1
```

- 쓰는 모듈은 `require github.com/k-ztop/spec/gen/go v0.0.0` + `replace github.com/k-ztop/spec/gen/go => ../../specgen/go`(상대 경로). replace는 전이되지 않으므로 그 모듈을 쓰는 모듈(예: toolchain을 쓰는 pdp·adapters/kisa)에도 같은 replace가 필요합니다.
- import 경로는 공개 뒤 안 M(모듈 require)으로 옮겨도 그대로입니다(spec에 `gen/go/go.mod`를 두면 replace만 지움).
- 공개판: `specgen/**`는 공개 목록에 있지만 `model/v1/models.go`는 내보낼 때 공개 코드가 쓰는 형만 남깁니다(`tools/public-export/trimmodels`). 그래서 개발판 전용 kind(신원 관리·SCIM 등)의 모델을 여기 받아도 공개판으로 나가지 않습니다.
- `specgen/go`는 손으로 고치지 않습니다. CI(`devtool gomods`)는 이 모듈도 vet·시험·lint·tidy하지만 go.mod의 toolchain 줄은 검사하지 않습니다(생성물). 바뀌면 replace로 쓰는 모듈이 다시 시험됩니다.
- 지금 생성 타입으로 바꾼 곳: 정책 번들의 `Policy.spec`·`LoaMapping.spec`·`TrustException.spec`·`Profile.spec`(`ProfileThresholds`·`GradeRule`, 엄격 디코딩으로 오타 키는 번들 거부, runtime/toolchain), 정책 도구 검증 입력, 결정 토큰 폐기 요청·응답(runtime/pdp), Source SPI·정책 엔진 SPI의 gRPC 형(protobuf).
- 손으로 쓴 타입이 남은 곳과 이유: 정책 모델·사이트(`PolicyModelSpec`의 칸 병합·완화 비교·기본값 해석을 위해 판정용 형으로 받음 - 키 이름은 spec과 같음), 관리 API에서 읽는 RadiusClient·SiemTarget·ProvisioningTarget·Source(`secret_ref`·`ca_ref`를 로컬 파일 경로로 바꾼 구성요소 설정 형), RiskRule·대응 규칙(조건식이 spec에서 자유 객체 - 0.9 식 형태를 판정 형으로), F2 요청(필드별 RFC 9457 오류를 직접 만듦), 이벤트 `data`(맵으로 만들고 events가 스키마로 검사 - 형 전환은 이벤트별로), SIEM 대상(로컬 파일 경로 필드 추가), 결정 토큰 클레임(수신자는 모르는 클레임을 무시해야 함). 생성 모델에는 `UnmarshalJSON` 검증이 없으므로 스키마 검사는 지금처럼 JSON Schema(관리 서버 M5, events 검사기)로 합니다.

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
