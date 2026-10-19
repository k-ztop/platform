// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-18
// Purpose: PEP caller sample in Java that sends AuthZEN evaluation requests to the PEP Agent.

// P1 REST 직접 호출 (Java 21, 표준 라이브러리만: java.net.http) - AuthZEN 1.0 POST /access/v1/evaluation 을 PEP Agent에 보낸다.
// 세 기능을 한 흐름으로: ① 인증(ID 토큰을 넘김, 부족하면 추가 인증) ② 권한 확인(공개·민감·기밀) ③ 차단(위험 신호 뒤 같은 요청이 막힘).
//
//   ZTOP_PEP_URL=http://127.0.0.1:8280 ZTOP_ID_TOKEN=… ZTOP_ID_TOKEN_STEPUP=… java Flow.java
//
// 실제 앱은 JSON 라이브러리(Jackson 등)로 응답을 읽는다. 이 샘플은 의존성 없이 돌도록 필요한 칸만 꺼낸다.
// 시험용 가짜 플랫폼은 ZTOP_FAKE=1 이면 /fake/token 에서 토큰을 받는다.

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class Flow {
    static final String PEP = env("ZTOP_PEP_URL", "http://127.0.0.1:8280").replaceAll("/+$", "");
    static final String PREFIX = env("ZTOP_RESOURCE_PREFIX", "/demo/pages/");
    static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    static String env(String k, String def) {
        String v = System.getenv(k);
        return v == null || v.isEmpty() ? def : v;
    }

    static String q(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }

    /** subject.id 를 채우려고 토큰 내용에서 sub 만 읽는다(검증은 PDP). */
    static String subOf(String token) {
        String[] p = token.split("\\.");
        if (p.length < 2) return "";
        String json = new String(Base64.getUrlDecoder().decode(p[1].replace("=", "")), StandardCharsets.UTF_8);
        Matcher m = Pattern.compile("\"sub\"\\s*:\\s*\"([^\"]*)\"").matcher(json);
        return m.find() ? m.group(1) : "";
    }

    record Decision(boolean allow, List<String> obligations, String stepUp, String reasons) {}

    static Decision evaluate(String token, String grade) throws Exception {
        String body = "{\"subject\":{\"type\":\"user\",\"id\":" + q(subOf(token)) + ",\"properties\":{\"id_token\":" + q(token) + "}},"
                + "\"resource\":{\"type\":\"web_page\",\"id\":" + q(PREFIX + grade) + ",\"properties\":{\"n2sf_grade\":" + q(grade) + "}},"
                + "\"action\":{\"name\":\"read\"}}";
        HttpResponse<String> res = HTTP.send(HttpRequest.newBuilder(URI.create(PEP + "/access/v1/evaluation"))
                .header("Content-Type", "application/json").timeout(Duration.ofSeconds(5))
                .POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
        if (res.statusCode() != 200) throw new IllegalStateException("HTTP " + res.statusCode());
        String j = res.body();
        boolean allow = j.matches("(?s).*\"decision\"\\s*:\\s*true.*");
        List<String> obl = new ArrayList<>();
        String step = null;
        Matcher t = Pattern.compile("\"type\"\\s*:\\s*\"([a-z_]+)\"").matcher(j.substring(Math.max(0, j.indexOf("\"obligations\""))));
        while (j.contains("\"obligations\"") && t.find()) {
            if (t.group(1).equals("step_up")) {
                Matcher a = Pattern.compile("\"acr_values\"\\s*:\\s*\"([^\"]+)\"").matcher(j);
                Matcher m = Pattern.compile("\"max_age\"\\s*:\\s*(\\d+)").matcher(j);
                step = (a.find() ? a.group(1) : "?") + " (" + (m.find() ? m.group(1) : "?") + "초 안 인증)";
            } else {
                obl.add(t.group(1));
            }
        }
        Matcher r = Pattern.compile("\"reason_codes\"\\s*:\\s*\\[([^\\]]*)\\]").matcher(j);
        String reasons = r.find() ? r.group(1).replace("\"", "").replace(" ", "") : "";
        return new Decision(allow, obl, step, reasons);
    }

    static void show(String label, Decision d) {
        if (d.allow()) System.out.println("   " + label + " → 허용" + (d.obligations().isEmpty() ? "" : " (의무: " + String.join(", ", d.obligations()) + ")"));
        else if (d.stepUp() != null) System.out.println("   " + label + " → 추가 인증 필요: " + d.stepUp());
        else System.out.println("   " + label + " → 거부 " + d.reasons());
    }

    static String fakeToken(String sub, String acr) throws Exception {
        String j = HTTP.send(HttpRequest.newBuilder(URI.create(PEP + "/fake/token?sub=" + sub + "&acr=" + acr)).build(), HttpResponse.BodyHandlers.ofString()).body();
        Matcher m = Pattern.compile("\"id_token\"\\s*:\\s*\"([^\"]+)\"").matcher(j);
        return m.find() ? m.group(1) : "";
    }

    public static void main(String[] args) throws Exception {
        String tok = env("ZTOP_ID_TOKEN", ""), strong = env("ZTOP_ID_TOKEN_STEPUP", "");
        if ("1".equals(System.getenv("ZTOP_FAKE"))) {
            tok = fakeToken("u-1024", "loa2");
            strong = fakeToken("u-1024", "loa3");
        }
        if (tok.isEmpty()) {
            System.err.println("ZTOP_ID_TOKEN (통합 로그인 ID 토큰)이 필요합니다");
            System.exit(2);
        }
        System.out.println("K-ZTOP 호출 샘플 - P1 REST 직접 호출 (Java)");
        System.out.println("① 인증: 사용자 " + subOf(tok) + " 의 ID 토큰을 판단 요청에 넣습니다");
        System.out.println("② 권한 확인");
        show("공개(O)", evaluate(tok, "O"));
        show("민감(S)", evaluate(tok, "S"));
        Decision c = evaluate(tok, "C");
        show("기밀(C)", c);
        if (!c.allow() && !strong.isEmpty()) {
            System.out.println("   → 더 강한 인증으로 다시 로그인한 토큰으로 다시 묻습니다");
            show("기밀(C)", evaluate(strong, "C"));
        }
        int wait = Integer.parseInt(env("ZTOP_WAIT", "60"));
        System.out.println("③ 차단: 같은 요청(민감 S)을 1초마다 다시 묻습니다(최대 " + wait + "초). 위험 신호가 오면 막힙니다");
        for (int i = 0; i < wait; i++) {
            Decision d = evaluate(tok, "S");
            if (!d.allow()) {
                show("민감(S)", d);
                return;
            }
            Thread.sleep(1000);
        }
        System.out.println("   제한 시간 안에 차단되지 않았습니다");
        System.exit(3);
    }
}
