// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Purpose: Token and policy management API calls for the K-ZTOP API quickstart:
// token, get, apply, validate, publish and delete.

package kr.ztop.samples.quickstart;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import kr.ztop.samples.quickstart.Http.ApiException;
import kr.ztop.samples.quickstart.Http.Result;

/** 정책 관리 API(/mgmt/v1). 함수 하나가 API 하나. */
final class MgmtApi {
    private final Http http;
    private final String adminUrl;
    private final Map<String, String> auth;

    /**
     * @param adminUrl 관리 API 주소 (끝의 /mgmt/v1 은 빼고)
     * @param token    {@link #getToken} 으로 받은 액세스 토큰
     */
    MgmtApi(Http http, String adminUrl, String token) {
        this.http = http;
        this.adminUrl = adminUrl.replaceAll("/+$", "");
        this.auth = Map.of("Authorization", "Bearer " + token);
    }

    /**
     * ① 토큰 발급: OAuth 2.0 client credentials. 클라이언트 ID·비밀 값은 Basic 인증 머리글로
     * 보낸다(주소·로그에 남지 않게). 돌려주는 값은 액세스 토큰 문자열.
     */
    static String getToken(Http http, String tokenUrl, String clientId, String clientSecret)
        throws IOException, InterruptedException, ApiException {
        String basic = Base64.getEncoder().encodeToString(
            (clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
        Result r = http.send("POST", tokenUrl,
            Map.of("Authorization", "Basic " + basic, "Content-Type", "application/x-www-form-urlencoded"),
            "grant_type=client_credentials");
        if (r.status() != 200) {
            throw new ApiException("토큰 발급 HTTP " + r.status() + " (" + tokenUrl + ")", r);
        }
        Map<String, Object> t = r.json();
        System.out.printf("  받음: 유효 %s초%n", t.get("expires_in"));
        return (String) t.get("access_token");
    }

    /** 리소스 조회 GET /mgmt/v1/{kind}/{name}. 없으면 null. kind 예: policies, policy-sets. */
    Map<String, Object> get(String kind, String name) throws IOException, InterruptedException, ApiException {
        Result r = call("GET", "/mgmt/v1/" + kind + "/" + name, null);
        if (r.status() == 404) {
            return null;
        }
        if (r.status() != 200) {
            throw new ApiException(kind + "/" + name + " 조회 HTTP " + r.status(), r);
        }
        return r.json();
    }

    /**
     * 지금 판(metadata.version). 없으면 null. 이미 있는 리소스를 apply 할 때는 이 값을
     * metadata.version 에 넣어야 한다(낙관적 잠금, 안 넣으면 409).
     */
    Object versionOf(String kind, String name) throws IOException, InterruptedException, ApiException {
        Map<String, Object> cur = get(kind, name);
        return cur == null ? null : meta(cur).get("version");
    }

    /** ② 적용 POST /mgmt/v1:apply. 돌려주는 값은 results 배열(kind·name·version·phase). */
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> apply(List<Map<String, Object>> resources)
        throws IOException, InterruptedException, ApiException {
        Result r = call("POST", "/mgmt/v1:apply", Map.of("resources", resources));
        if (r.status() != 200) {
            throw new ApiException("적용 HTTP " + r.status(), r);
        }
        return (List<Map<String, Object>>) r.json().get("results");
    }

    /**
     * ③ 검증 POST /mgmt/v1:validate. 통과면 빈 목록, 아니면 문제 목록("경로 코드: 설명").
     * 검증은 저장하지 않으므로 apply 전에 불러도 된다.
     */
    List<String> validate(List<Map<String, Object>> resources)
        throws IOException, InterruptedException, ApiException {
        Result r = call("POST", "/mgmt/v1:validate", Map.of("resources", resources));
        if (r.status() != 200) {
            throw new ApiException("검증 HTTP " + r.status(), r);
        }
        Map<String, Object> v = r.json();
        List<String> issues = new ArrayList<>();
        if (Boolean.TRUE.equals(v.get("valid"))) {
            return issues;
        }
        if (v.get("results") instanceof List<?> results) {
            for (Object res : results) {
                if (res instanceof Map<?, ?> m && m.get("issues") instanceof List<?> l) {
                    for (Object o : l) {
                        if (o instanceof Map<?, ?> i) {
                            issues.add(i.get("path") + " " + i.get("code") + ": " + i.get("message"));
                        }
                    }
                }
            }
        }
        if (issues.isEmpty()) {
            issues.add("valid=false");
        }
        return issues;
    }

    /**
     * ③ 게시 POST /mgmt/v1:publish. 정책 세트의 한 판을 PDP 로 내보낸다. 돌려주는 값은
     * bundle_revision. 202 는 결재가 켜진 설치본에서 승인을 기다린다는 뜻(공개 데모는 결재 꺼짐).
     */
    String publish(String policySet, Object version) throws IOException, InterruptedException, ApiException {
        Result r = call("POST", "/mgmt/v1:publish", Map.of("policy_set", policySet, "version", version));
        if (r.status() == 202) {
            throw new ApiException("게시가 결재를 기다립니다(approval_required). 운영 쪽에 문의하세요.", r);
        }
        if (r.status() != 200) {
            throw new ApiException("게시 HTTP " + r.status(), r);
        }
        return String.valueOf(r.json().get("bundle_revision"));
    }

    /** 삭제 DELETE /mgmt/v1/{kind}/{name}. 돌려주는 값은 HTTP 상태(204 삭제, 404 없음). */
    int delete(String kind, String name) throws IOException, InterruptedException, ApiException {
        Result r = call("DELETE", "/mgmt/v1/" + kind + "/" + name, null);
        if (r.status() != 204 && r.status() != 404) {
            throw new ApiException(kind + "/" + name + " 삭제 HTTP " + r.status(), r);
        }
        return r.status();
    }

    // ---- 리소스 만들기 (apply·validate 본문)

    /** Policy 리소스. version 은 이미 있을 때만(없으면 null). */
    static Map<String, Object> policy(String tenant, String name, Object version, String regoSource) {
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("tenant_id", tenant);
        meta.put("name", name);
        if (version != null) {
            meta.put("version", version);
        }
        Map<String, Object> spec = new LinkedHashMap<>();
        spec.put("engine", "opa");
        spec.put("language", "rego");
        spec.put("source", Map.of("inline", regoSource));
        return resource("Policy", meta, spec);
    }

    /**
     * 지금 정책 세트에 policy 를 넣거나(add) 뺀 PolicySet 리소스. 다른 필드(spec)와 판은
     * 조회한 그대로 둔다.
     */
    @SuppressWarnings("unchecked")
    Map<String, Object> policySetWith(String tenant, String policySet, String policy, boolean add)
        throws IOException, InterruptedException, ApiException {
        Map<String, Object> cur = get("policy-sets", policySet);
        if (cur == null) {
            throw new ApiException("정책 세트 " + policySet + " 가 없음", null);
        }
        Map<String, Object> spec = new LinkedHashMap<>((Map<String, Object>) cur.get("spec"));
        List<Object> policies = new ArrayList<>((List<Object>) spec.getOrDefault("policies", List.of()));
        policies.remove(policy);
        if (add) {
            policies.add(policy);
        }
        spec.put("policies", policies);
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("tenant_id", tenant);
        meta.put("name", meta(cur).get("name"));
        meta.put("version", meta(cur).get("version"));
        return resource("PolicySet", meta, spec);
    }

    private static Map<String, Object> resource(String kind, Map<String, Object> meta, Map<String, Object> spec) {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("apiVersion", "kr.ztop/v1");
        r.put("kind", kind);
        r.put("metadata", meta);
        r.put("spec", spec);
        return r;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> meta(Map<String, Object> res) {
        return (Map<String, Object>) res.get("metadata");
    }

    private Result call(String method, String path, Object body) throws IOException, InterruptedException {
        return http.send(method, adminUrl + path, auth, body);
    }
}
