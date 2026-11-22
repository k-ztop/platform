# ztop-providerkit

Provider 프레임워크 최소판 (RT-20, 기초설계 3.4)  
Provider framework

- 성숙도: `development` (`metadata.yaml`)
- `runtime/internal`과 달리 **저장소 밖 Provider도 가져다 쓸 수 있는** 공개 라이브러리입니다.

## 쓰는 법

Provider(플러그인)는 자기 프로세스입니다 - 컨테이너, 또는 호스트 모드에서는 자기 systemd 서비스. 코어와 **mTLS gRPC**로 말하고, 공통 `ztop.spi.v1.ProviderService`(Describe·Configure·Health)와 자기 슬롯 서비스(spec `slots/slots.yaml`)를 제공합니다.

```go
m, _ := providerkit.LoadManifest("provider.yaml")      // slots/provider_manifest.v1 + configSchema 파일
err := providerkit.Serve(ctx, ":9443", providerkit.TLS{CertFile: crt, KeyFile: key, CAFile: ca}, m, providerkit.Hooks{
    Configure: func(ctx context.Context, tenant string, cfg map[string]any) []string { … },   // 스키마를 통과한 설정만 옴
    Health:    func(ctx context.Context) (spiv1.HealthState, string) { … },
    Register:  func(s *grpc.Server) { sourcev1.RegisterSourceServiceServer(s, impl) },      // 슬롯 서비스
})
```

코어 쪽:

```go
conn, _ := providerkit.Dial("provider.example:9443", providerkit.TLS{CertFile: coreCrt, KeyFile: coreKey, CAFile: ca, ServerName: "provider.example"})
desc, health, err := providerkit.Check(ctx, conn)   // Provider:test(M5 연결 시험)에 씀
```

- mTLS: Provider는 설치기 CA가 발급한 클라이언트 인증서만 받습니다(`RequireAndVerifyClientCert`). 다른 CA의 인증서는 TLS 단계에서 끊깁니다.
- Configure: 매니페스트 `configSchema`(JSON Schema)로 먼저 검사하고, 통과한 설정만 `Hooks.Configure`로 넘깁니다. 비밀값은 참조로만 옵니다(ConfigureRequest).
- Describe: 매니페스트 값과 설정 스키마 원문.
- 호스트 모드: [`systemd/ztop-provider@.service`](systemd/ztop-provider@.service) - Provider 하나 = 서비스 하나(인스턴스 이름 = Provider 이름), 샌드박스 옵션 포함. 설치기 연결은 IN 세션(개발 뒤).

## 시험

`go test ./...` - 임시 CA로 Provider를 띄워 Describe·Health, 스키마 통과·위반 설정, Provider 거절, 다른 CA 인증서 차단을 확인합니다.

## 다음

- 코어가 Provider를 부르는 곳: Source `Collect`(RT-13), 정책 엔진 `Evaluate`(RT-21), 암호 SPI(RT-22).
- 관리 서버의 `Provider` kind·연결 시험(M5)과 잇기.
