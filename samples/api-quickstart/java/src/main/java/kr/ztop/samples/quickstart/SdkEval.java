// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Purpose: Decision calls for the K-ZTOP API quickstart, variant (b): the K-ZTOP Java PEP SDK
// (runtime/pepsdk/java) with its cache and failsafe.

package kr.ztop.samples.quickstart;

import java.io.IOException;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

import kr.ztop.pepsdk.Client;
import kr.ztop.pepsdk.Model.Action;
import kr.ztop.pepsdk.Model.ClientError;
import kr.ztop.pepsdk.Model.Decision;
import kr.ztop.pepsdk.Model.Entity;
import kr.ztop.pepsdk.Model.Failsafe;
import kr.ztop.pepsdk.Model.Request;

/**
 * (b) PEP SDK 로 부르기. SDK 는 판단을 ttl 동안 캐시하고, PDP 가 답하지 못하면 failsafe
 * (기본 거부)를 돌려준다(source=offline). 4xx 는 요청이 잘못된 것이라 ClientError 로 던진다.
 */
final class SdkEval implements EvalApi.Evaluator {
    private static final String EVAL_PATH = "/access/v1/evaluation";
    private final Client client;

    /**
     * @param httpWithClientCert mTLS 인증서가 든 HttpClient (SDK 는 받은 HttpClient 를 그대로 쓴다)
     * @param evalUrl            판단 API 주소 (…/access/v1/evaluation). SDK 에는 그 앞부분만 준다.
     */
    SdkEval(Http httpWithClientCert, String evalUrl) {
        String pdp = evalUrl.endsWith(EVAL_PATH) ? evalUrl.substring(0, evalUrl.length() - EVAL_PATH.length()) : evalUrl;
        Client.Config cfg = Client.Config.of(pdp, httpWithClientCert.client())
            .withFailsafe(Failsafe.DENY) // PDP 가 답하지 못하면 거부
            .withTimeout(Duration.ofSeconds(10)); // 기본 1초는 같은 망 PDP 기준, 공개 데모는 넉넉히
        this.client = new Client(cfg);
    }

    @Override
    public EvalApi.Outcome evaluate(String name, String requestJson) throws IOException, InterruptedException {
        try {
            Decision d = client.evaluate(toRequest(Json.parseObject(requestJson)));
            if ("offline".equals(d.source())) {
                // failsafe 판단: PDP 에 닿지 못함 (주소·인증서·망 확인)
                return EvalApi.Outcome.failed("offline(" + String.join(",", d.reasonCodes()) + ")");
            }
            return new EvalApi.Outcome(d.decision(), d.reasonCodes(), null);
        } catch (ClientError e) {
            return EvalApi.Outcome.failed("HTTP" + e.status());
        }
    }

    /** 판단 요청 JSON(subject·resource·action·context)을 SDK 의 Request 로. */
    @SuppressWarnings("unchecked")
    static Request toRequest(Map<String, Object> j) {
        Map<String, Object> act = (Map<String, Object>) j.get("action");
        return new Request(entity(j.get("subject")), entity(j.get("resource")),
            new Action((String) act.get("name"), props(act)),
            j.get("context") instanceof Map<?, ?> c ? (Map<String, Object>) c : Map.of());
    }

    @SuppressWarnings("unchecked")
    private static Entity entity(Object o) {
        Map<String, Object> m = (Map<String, Object>) o;
        return new Entity((String) m.get("type"), (String) m.get("id"), props(m));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> props(Map<String, Object> m) {
        return m.get("properties") instanceof Map<?, ?> p ? new LinkedHashMap<>((Map<String, Object>) p) : Map.of();
    }
}
