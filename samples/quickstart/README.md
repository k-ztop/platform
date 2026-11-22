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
