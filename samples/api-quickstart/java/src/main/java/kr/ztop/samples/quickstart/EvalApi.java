// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Purpose: Decision calls for the K-ZTOP API quickstart: (a) POST /access/v1/evaluation with the
// JDK HttpClient over mTLS, and the common result type also used by the PEP SDK variant.

package kr.ztop.samples.quickstart;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import kr.ztop.samples.quickstart.Http.Result;

/** ④ 판단 API (AuthZEN 1.0 Access Evaluation). */
final class EvalApi {
    /** 판단 하나: decision(true·false), reason_codes, 그리고 HTTP 오류면 그 설명. */
    record Outcome(Boolean decision, List<String> reasons, String error) {
        static Outcome failed(String error) {
            return new Outcome(null, List.of(), error);
        }

        /** 표에 쓰는 값: true·false 또는 HTTP 오류. */
        String shown() {
            return decision == null ? error : decision.toString();
        }
    }

    /** 판단 호출 방법. (a) {@link Direct} 또는 (b) {@link SdkEval}. */
    interface Evaluator {
        Outcome evaluate(String name, String requestJson) throws IOException, InterruptedException;
    }

    /**
     * (a) 표준 HttpClient 로 직접 부르기. 인증은 PEP 클라이언트 인증서(mTLS)로만 한다 —
     * Authorization 머리글 없음. httpWithClientCert 는 {@link Tls#context} 에 인증서·키를 준 것.
     */
    static final class Direct implements Evaluator {
        private final Http http;
        private final String evalUrl;

        Direct(Http httpWithClientCert, String evalUrl) {
            this.http = httpWithClientCert;
            this.evalUrl = evalUrl;
        }

        @Override
        public Outcome evaluate(String name, String requestJson) throws IOException, InterruptedException {
            // X-Request-ID 는 선택: 서버 로그에서 이 요청을 찾을 때 쓴다
            Result r = http.send("POST", evalUrl,
                Map.of("X-Request-ID", "quickstart-" + name + "-" + ProcessHandle.current().pid()), requestJson);
            if (r.status() != 200) {
                return Outcome.failed("HTTP" + r.status() + " " + Http.problem(r).replace('\n', ' '));
            }
            return fromResponse(r.json());
        }
    }

    /** 응답 본문 {"decision": bool, "context": {"reason_codes": [...]}} 을 읽는다. */
    static Outcome fromResponse(Map<String, Object> body) {
        Object d = body.get("decision");
        if (!(d instanceof Boolean b)) {
            return Outcome.failed("응답에 decision 없음");
        }
        return new Outcome(b, reasonCodes(body.get("context")), null);
    }

    static List<String> reasonCodes(Object context) {
        List<String> out = new ArrayList<>();
        if (context instanceof Map<?, ?> cx && cx.get("reason_codes") instanceof List<?> l) {
            l.forEach(x -> out.add(String.valueOf(x)));
        }
        return out;
    }

    private EvalApi() {
    }
}
