# 빠른 시작 요청 예시

`make run-pdp`로 PDP를 띄운 뒤(시험용 정책 `testkit/fixtures/conformance.rego`) 판단을 물어봅니다.

| 파일 | 요청 | 기대 결과 |
|---|---|---|
| `evaluation.request.json` | 사용자가 공개 등급(O) 웹 페이지 읽기 | 허용 (`ALLOW_POLICY`) |
| `evaluation.deny.request.json` | dev 그룹이 아닌 사용자가 서버 접속 | 거부 (`DENY_NO_POLICY`) |

```bash
curl -s http://127.0.0.1:8181/access/v1/evaluation -H 'Content-Type: application/json' -d @samples/quickstart/evaluation.request.json
curl -s http://127.0.0.1:8181/access/v1/evaluation -H 'Content-Type: application/json' -d @samples/quickstart/evaluation.deny.request.json
```

## Windows (PowerShell, make 없이)

`make`가 없는 Windows에서는 PowerShell과 Go만으로 같은 일을 할 수 있습니다. Go 1.27 이상이 필요합니다.

첫째 창을 저장소 맨 위 폴더에서 열고, 빌드한 뒤 PDP를 띄웁니다.

```powershell
New-Item -ItemType Directory -Force .build | Out-Null
Push-Location testkit; go build -o ../.build/ztop-testkit.exe ./cmd/ztop-testkit; Pop-Location
Push-Location runtime/pdp; go build -o ../../.build/ztop-pdp.exe ./cmd/ztop-pdp; Pop-Location
cmd /c ".build\ztop-testkit.exe fixture bundle > .build\bundle.json"
.build\ztop-pdp.exe -listen 127.0.0.1:8181 -bundle-file .build/bundle.json -bundle-allow-stub -insecure
```

- 번들을 `cmd /c`로 저장하는 이유: PowerShell 5.1의 `>`는 UTF-16으로 저장해 PDP가 파일을 읽지 못할 수 있습니다.
- `-insecure`는 인증서 없이 띄우는 개발용 옵션입니다.

둘째 창을 같은 폴더에서 열고 판단을 물어봅니다.

```powershell
curl.exe -s http://127.0.0.1:8181/access/v1/evaluation -H "Content-Type: application/json" -d "@samples/quickstart/evaluation.request.json"
curl.exe -s http://127.0.0.1:8181/access/v1/evaluation -H "Content-Type: application/json" -d "@samples/quickstart/evaluation.deny.request.json"
```

- `curl`이 아니라 `curl.exe`로 적습니다. PowerShell 5.1에서 `curl`은 다른 명령의 별칭입니다.
- 첫 응답에는 `"decision":true`, 둘째 응답에는 `"decision":false`가 나옵니다.
- 끝낼 때는 첫째 창에서 `Ctrl+C`를 누릅니다.
