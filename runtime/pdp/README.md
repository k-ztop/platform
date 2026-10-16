# ztop-pdp

정책 결정 지점 (OPA 내장, F1 AuthZEN)  
Policy Decision Point

- 성숙도: `development` (`metadata.yaml`)
- 이미지: `ztop-pdp` - 보류(최종 연차)

## 빌드 / Build

```bash
make go-test C=runtime/pdp     # 시험
make go-build C=runtime/pdp    # bin/ztop-pdp
make image C=runtime/pdp       # (보류) 컨테이너 이미지
```
