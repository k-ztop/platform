// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Purpose: HTTP calls for the K-ZTOP API quickstart (java.net.http): JSON bodies, 429
// Retry-After handling and short text of RFC 9457 problem answers.

package kr.ztop.samples.quickstart;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import javax.net.ssl.SSLContext;

/** HttpClient 하나와 호출 함수. 관리 API 용(서버 인증만)과 판단 API 용(mTLS)을 따로 만든다. */
final class Http {
    /** 응답: 상태 코드와 본문. */
    record Result(int status, String body, String contentType) {
        /** 본문 JSON (객체). */
        Map<String, Object> json() {
            return Json.parseObject(body.isEmpty() ? "null" : body);
        }
    }

    /** 호출 실패(HTTP 오류 응답 포함). result 는 응답이 있었을 때만. */
    static final class ApiException extends Exception {
        private static final long serialVersionUID = 1L;
        private final transient Result result;

        ApiException(String message, Result result) {
            super(message);
            this.result = result;
        }

        Result result() {
            return result;
        }
    }

    static final Duration TIMEOUT = Duration.ofSeconds(20);
    private static final int MAX_429_RETRIES = 3;

    private final HttpClient client;

    Http(SSLContext tls) {
        HttpClient.Builder b = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10));
        if (tls != null) {
            b.sslContext(tls);
        }
        this.client = b.build();
    }

    /** 이 객체의 HttpClient (PEP SDK 에 그대로 넘길 때). */
    HttpClient client() {
        return client;
    }

    /**
     * 요청 하나. body 가 String 이면 그대로, Map·List 면 JSON 으로 보낸다. 429 를 받으면
     * Retry-After(초)만큼 기다렸다가 최대 3번 다시 보낸다. 4xx·5xx 도 예외 없이 Result 로 돌려준다.
     */
    Result send(String method, String url, Map<String, String> headers, Object body)
        throws IOException, InterruptedException {
        String data = body == null ? null : body instanceof String s ? s : Json.write(body);
        for (int attempt = 0;; attempt++) {
            HttpRequest.Builder rb = HttpRequest.newBuilder(URI.create(url)).timeout(TIMEOUT)
                .header("Accept", "application/json");
            if (data != null && (headers == null || !headers.containsKey("Content-Type"))) {
                rb.header("Content-Type", "application/json");
            }
            if (headers != null) {
                headers.forEach(rb::header);
            }
            rb.method(method, data == null ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(data, StandardCharsets.UTF_8));
            HttpResponse<String> r = client.send(rb.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (r.statusCode() == 429 && attempt < MAX_429_RETRIES) {
                long wait = retryAfterSeconds(r.headers().firstValue("Retry-After").orElse(""));
                System.err.printf("  요청 한도 초과(429): %d초 뒤 다시 보냄%n", wait);
                Thread.sleep(wait * 1000);
                continue;
            }
            return new Result(r.statusCode(), r.body() == null ? "" : r.body(),
                r.headers().firstValue("Content-Type").orElse(""));
        }
    }

    /** Retry-After 초 (없거나 날짜 형식이면 1초, 최대 30초). */
    static long retryAfterSeconds(String v) {
        try {
            return Math.max(1, Math.min(30, Long.parseLong(v.trim())));
        } catch (NumberFormatException e) {
            return 1;
        }
    }

    /** RFC 9457 problem+json 을 짧은 글로 (problem 이 아니면 본문 앞 300자). */
    static String problem(Result r) {
        if (r == null) {
            return "";
        }
        try {
            Map<String, Object> p = r.json();
            if (!p.containsKey("title") && !p.containsKey("detail")) {
                // problem 이 아님: OAuth 오류({"error", "error_description"})면 그것, 아니면 본문
                return p.containsKey("error") ? p.get("error") + ": " + p.getOrDefault("error_description", "") : r.body();
            }
            StringBuilder b = new StringBuilder();
            b.append(p.getOrDefault("title", "")).append(": ").append(p.getOrDefault("detail", ""));
            if (p.get("errors") instanceof List<?> errs) {
                for (Object o : errs) {
                    if (o instanceof Map<?, ?> e) {
                        b.append("\n  - ").append(e.get("path")).append(' ').append(e.get("code"))
                            .append(": ").append(e.get("message"));
                    }
                }
            }
            return b.toString();
        } catch (IllegalArgumentException e) {
            String s = r.body();
            return s.length() > 300 ? s.substring(0, 300) : s;
        }
    }
}
