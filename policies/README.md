# ztop-policies

기본 정책 모델·기본 허용 정책·기본 대응 규칙  
Default policy models, allow policies and response rules

- 성숙도: `development` (`metadata.yaml`)
- 모두 **플랫폼 기본(읽기 전용)**이고 `metadata.tenant_id: platform`입니다. 테넌트는 복사해서 고친 모델을 만들고(더 엄격하게만), 관리 서버가 시드로 넣습니다.
- 형식은 spec `data-model`의 kind와 같습니다. 한 파일에 여러 문서(`---`)를 둘 수 있습니다. 시험(`runtime/toolchain/policy` `TestDefaultModels`·`TestModelScenarios`)이 모델 검사와 참조, 판단 표를 확인합니다.

| 경로 | 내용 |
|---|---|
| `models/n2sf.yaml` | N2SF형: 등급 C·S·O, 주체 유형 4종(일반·관리자·외부·워크로드), 정책모델 v0.2 4.1 표 |
| `models/nist.yaml` | NIST형: 영향도 high·moderate·low, 800-63-4 인증 수준 출발점·세션 값 |
| `models/kzta.yaml` | K-ZTA형: 민감도 high·medium·low, KISA 2.0 성숙도 "향상" 단계 목표(K-ZTOP 해석) |
| `allow/ztop-base.yaml` | 기본 허용 정책 세트 `ztop-base`: 읽기·접속은 누구나, 그 밖의 작업은 자원의 `allowed_actions`일 때만 |
| `response/detection_rules.yaml` | 0.9 탐지 규칙 RR-4·RR-6a·RR-6b(신호 이벤트 `event_claims`로 일치) |
| `response/response_rules.yaml` | 0.9 대응 규칙 RR-3·RR-4(가장 높은 등급·두 번째 등급)·RR-6a·RR-6b |
| `response/playbooks.yaml` | 표준 플레이북 PB-1~PB-9(+ 세션 재평가). PB-6·PB-8·PB-9는 승인 실행·기본 꺼짐 |
| `response/risk_rules.yaml` | 기본 위험 규칙: 로그인한 사용자·상태가 알려진 기기에 기준 점수 0(위험 점수 없음 = 거부를 막음), 기기 비준수 +60, 상태 모름 +20 |
| `identity/loa_mapping.yaml` | 기본 인증 수준 대응 `builtin`(내장 IdP): hwk → loa3, pwd+otp·pwd+swk·mfa(Casdoor) → loa2, pwd → loa1, SMS 안 씀, 단계 인증 5분 |
| `catalog/attributes.yaml` | 기본 속성 카탈로그: 위험·기기 자세·인가 등급·인사 부서·로그인 주소·인증 수준·세션 수·대응 엔진 상태. 빈 카탈로그로 수집 값이 버려지는 설치를 막음. 테넌트가 더하거나 고칠 수 있음 |

- 값은 모두 [선택] K-ZTOP 초기 설정값이고, 각 값의 근거 성격(required·recommended·choice)은 모델의 `mapping`(표준 대응표)에 있습니다.
- 대응 규칙의 `scope.levels`에는 세 모델의 등급 이름을 함께 적습니다(가장 높은 등급 `C`·`high`, 두 번째 `S`·`moderate`·`medium`).
