// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: AuthZEN request and decision types for the Java PEP SDK.

package kr.ztop.pepsdk;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** AuthZEN request and decision types (the same contract as the Go SDK, runtime/pepsdk). */
public final class Model {
    private Model() {
    }

    /** Failsafe modes (Pep.spec.failsafe). */
    public enum Failsafe {
        DENY, ALLOW, CACHE;

        /** Parses deny, allow or cache. */
        public static Failsafe of(String s) {
            return switch (s) {
                case "deny" -> DENY;
                case "allow" -> ALLOW;
                case "cache" -> CACHE;
                default -> throw new IllegalArgumentException("failsafe " + s + ": want deny, allow or cache");
            };
        }
    }

    public static final String DENY_PDP_UNAVAILABLE = "DENY_PDP_UNAVAILABLE";
    /** A PDP cut off from the centre, or the local PDP of a network segment, does not decide N2SF C and S resources. */
    public static final String DENY_GRADE_DISCONNECTED = "DENY_GRADE_DISCONNECTED";
    public static final String ALLOW_FAILSAFE = "ALLOW_FAILSAFE";
    /** A permit decided twice on a context that changed meanwhile is not used. */
    public static final String POLICY_CONTEXT_INCOMPLETE = "POLICY_CONTEXT_INCOMPLETE";
    public static final String DENY_OBLIGATION_UNSUPPORTED = "DENY_OBLIGATION_UNSUPPORTED";

    /** An AuthZEN subject or resource. */
    public record Entity(String type, String id, Map<String, Object> properties) implements Json.Jsonable {
        public Entity(String type, String id) {
            this(type, id, Map.of());
        }

        @Override
        public Object toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("type", type);
            m.put("id", id);
            if (properties != null && !properties.isEmpty()) {
                m.put("properties", properties);
            }
            return m;
        }
    }

    /** An AuthZEN action. */
    public record Action(String name, Map<String, Object> properties) implements Json.Jsonable {
        public Action(String name) {
            this(name, Map.of());
        }

        @Override
        public Object toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", name);
            if (properties != null && !properties.isEmpty()) {
                m.put("properties", properties);
            }
            return m;
        }
    }

    /** One evaluation request; context holds K-ZTOP keys such as session_id, pep_id and time. */
    public record Request(Entity subject, Entity resource, Action action, Map<String, Object> context) implements Json.Jsonable {
        @Override
        public Object toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("subject", subject);
            m.put("resource", resource);
            m.put("action", action);
            if (context != null && !context.isEmpty()) {
                m.put("context", context);
            }
            return m;
        }
    }

    /** obligation.v1. */
    public record Obligation(String type, Map<String, Object> params) {
    }

    /**
     * An AuthZEN decision. context is decision_context.v1 as received (unknown keys kept);
     * source is online (PDP), cache or offline (failsafe).
     */
    public record Decision(boolean decision, Map<String, Object> context, String source) {
        /** Seconds it may be cached (0: never). */
        public long ttl() {
            return context.get("ttl") instanceof Number n ? n.longValue() : 0;
        }

        /** reason_codes. */
        public List<String> reasonCodes() {
            List<String> out = new ArrayList<>();
            if (context.get("reason_codes") instanceof List<?> l) {
                l.forEach(x -> out.add(String.valueOf(x)));
            }
            return out;
        }

        /** Whether the decision carries a reason code. */
        public boolean has(String reason) {
            return reasonCodes().contains(reason);
        }

        /** obligations. */
        @SuppressWarnings("unchecked")
        public List<Obligation> obligations() {
            List<Obligation> out = new ArrayList<>();
            if (context.get("obligations") instanceof List<?> l) {
                for (Object o : l) {
                    if (o instanceof Map<?, ?> m && m.get("type") instanceof String t) {
                        Map<String, Object> p = m.get("params") instanceof Map<?, ?> pm ? (Map<String, Object>) pm : Map.of();
                        out.add(new Obligation(t, p));
                    }
                }
            }
            return out;
        }

        /** policy_revision ("" when absent). */
        public String policyRevision() {
            return context.get("policy_revision") instanceof String s ? s : "";
        }

        /** decision_token ("" when absent). */
        public String decisionToken() {
            return context.get("decision_token") instanceof String s ? s : "";
        }

        Decision withSource(String s) {
            return new Decision(decision, context, s);
        }
    }

    /** A 4xx answer of the PDP: the request is wrong, failsafe does not apply. */
    public static final class ClientError extends Exception {
        private static final long serialVersionUID = 1L;
        private final int status;

        public ClientError(int status, String body) {
            super("PDP refused the request (" + status + "): " + body);
            this.status = status;
        }

        public int status() {
            return status;
        }
    }
}
