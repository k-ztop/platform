// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Tests of the Java PEP SDK against a fake PDP.

package kr.ztop.pepsdk;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiFunction;

import com.sun.net.httpserver.HttpServer;

import kr.ztop.pepsdk.Model.Action;
import kr.ztop.pepsdk.Model.ClientError;
import kr.ztop.pepsdk.Model.Decision;
import kr.ztop.pepsdk.Model.Entity;
import kr.ztop.pepsdk.Model.Failsafe;
import kr.ztop.pepsdk.Model.Request;

/**
 * Tests of the Java PEP SDK against a fake PDP (the same cases as the Go and TypeScript SDKs).
 * Plain JDK, no test framework: run with {@code java -cp ... kr.ztop.pepsdk.SdkTest}.
 */
public final class SdkTest {
    private SdkTest() {
    }

    private record Answer(int status, String body) {
    }

    private static final class Fake implements AutoCloseable {
        final HttpServer srv;
        final AtomicInteger calls = new AtomicInteger();

        Fake(BiFunction<String, Map<String, Object>, Answer> h) throws IOException {
            srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            srv.createContext("/", ex -> {
                calls.incrementAndGet();
                String in = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                @SuppressWarnings("unchecked")
                Map<String, Object> body = in.isEmpty() ? Map.of() : (Map<String, Object>) Json.parse(in);
                Answer a = h.apply(ex.getRequestURI().getPath(), body);
                byte[] out = a.body().getBytes(StandardCharsets.UTF_8);
                ex.sendResponseHeaders(a.status(), out.length);
                try (OutputStream os = ex.getResponseBody()) {
                    os.write(out);
                }
            });
            srv.start();
        }

        String url() {
            return "http://127.0.0.1:" + srv.getAddress().getPort() + "/pdp";
        }

        @Override
        public void close() {
            srv.stop(0);
        }
    }

    private static Request req(String sub, String grade) {
        return new Request(new Entity("user", sub, Map.of("device_id", "d-1")),
            new Entity("web_page", "/doc", Map.of("n2sf_grade", grade)), new Action("read"),
            Map.of("session_id", "s-1", "time", String.valueOf(System.nanoTime())));
    }

    private static void check(boolean ok, String what) {
        if (!ok) {
            throw new AssertionError(what);
        }
    }

    @SuppressWarnings("unchecked")
    private static String sub(Map<String, Object> body) {
        return String.valueOf(((Map<String, Object>) body.get("subject")).get("id"));
    }

    static void cacheAndInvalidate() throws Exception {
        try (Fake f = new Fake((path, body) -> {
            check(path.equals("/pdp/access/v1/evaluation"), "path " + path);
            long ttl = sub(body).equals("u-0") ? 0 : 60;
            return new Answer(200, "{\"decision\":true,\"context\":{\"decision_id\":\"x\",\"ttl\":" + ttl + ",\"policy_revision\":\"r1\",\"extra_key\":1}}");
        })) {
            Client c = new Client(Client.Config.of(f.url(), null));
            Decision d = c.evaluate(req("u-1", "O"));
            check(d.decision() && d.source().equals("online") && Long.valueOf(1).equals(d.context().get("extra_key")), "first " + d);
            check(c.evaluate(req("u-1", "O")).source().equals("cache"), "cache (time not in the key)");
            check(f.calls.get() == 1, "calls");
            check(c.invalidate("session", "s-1") == 1, "invalidate session");
            check(c.evaluate(req("u-1", "O")).source().equals("online"), "after invalidate");
            check(c.invalidate("device", "d-1") == 1, "invalidate device");
            c.evaluate(req("u-0", "O"));
            check(c.evaluate(req("u-0", "O")).source().equals("online"), "ttl 0 never cached");
        }
    }

    // PCH-T22: a permit decided while an invalidate came is asked again and not cached
    static void latePermit() throws Exception {
        Client[] c = new Client[1];
        AtomicInteger n = new AtomicInteger();
        try (Fake f = new Fake((path, body) -> {
            if (n.incrementAndGet() == 1) {
                c[0].invalidate("user", "u-1");
                return new Answer(200, "{\"decision\":true,\"context\":{\"decision_id\":\"d-1\",\"ttl\":300}}");
            }
            return new Answer(200, "{\"decision\":false,\"context\":{\"decision_id\":\"d-2\",\"reason_codes\":[\"DENY_RISK\"]}}");
        })) {
            c[0] = new Client(Client.Config.of(f.url(), null));
            Decision d = c[0].evaluate(req("u-1", "S"));
            check(!d.decision() && n.get() == 2, "late permit asked again: " + d + " after " + n.get());
            c[0].evaluate(req("u-1", "S"));
            check(n.get() == 3, "nothing cached across the invalidate");
        }
    }

    // PCH-T22: a permit read on a context older than a revision given to noteContextRevision
    static void oldContextRevision() throws Exception {
        AtomicInteger n = new AtomicInteger();
        java.util.concurrent.atomic.AtomicLong rev = new java.util.concurrent.atomic.AtomicLong(4);
        try (Fake f = new Fake((path, body) -> {
            n.incrementAndGet();
            return new Answer(200, "{\"decision\":true,\"context\":{\"decision_id\":\"d-1\",\"ttl\":300,"
                    + "\"context_revisions\":[{\"entity_type\":\"user\",\"entity_id\":\"u-1\",\"revision\":" + rev.get() + "}]}}");
        })) {
            Client c = new Client(Client.Config.of(f.url(), null));
            c.evaluate(req("u-1", "S"));
            check(n.get() == 1, "first ask");
            c.noteContextRevision("user", "u-1", 5);
            c.invalidate("user", "u-1");
            n.set(0);
            c.evaluate(req("u-1", "S"));
            check(n.get() == 2, "old revision asked again: " + n.get());
            c.evaluate(req("u-1", "S"));
            check(n.get() == 4, "old revision not cached: " + n.get());
            rev.set(5);
            n.set(0);
            c.evaluate(req("u-1", "S"));
            c.evaluate(req("u-1", "S"));
            check(n.get() == 1, "current revision cached: " + n.get());
        }
    }

    // PCH-T22: a permit late twice is not used (deny POLICY_CONTEXT_INCOMPLETE, as the PDP does)
    static void latePermitTwice() throws Exception {
        Client[] c = new Client[1];
        AtomicInteger n = new AtomicInteger();
        try (Fake f = new Fake((path, body) -> {
            n.incrementAndGet();
            c[0].invalidate("user", "u-1");
            return new Answer(200, "{\"decision\":true,\"context\":{\"decision_id\":\"d-1\",\"ttl\":300}}");
        })) {
            c[0] = new Client(Client.Config.of(f.url(), null));
            Decision d = c[0].evaluate(req("u-1", "S"));
            check(!d.decision() && d.has(Model.POLICY_CONTEXT_INCOMPLETE) && n.get() == 2, "late twice denied: " + d + " after " + n.get());
        }
    }

    // PCH-T22 in a batch: a late permit is asked again on its own, the others are used and cached
    @SuppressWarnings("unchecked")
    static void batchLatePermit() throws Exception {
        Client[] c = new Client[1];
        AtomicInteger batches = new AtomicInteger();
        AtomicInteger singles = new AtomicInteger();
        try (Fake f = new Fake((path, body) -> {
            if (path.endsWith("/evaluations")) {
                batches.incrementAndGet();
                c[0].invalidate("user", "u-1");
                return new Answer(200, "{\"evaluations\":[{\"decision\":true,\"context\":{\"decision_id\":\"d-1\",\"ttl\":300}},"
                        + "{\"decision\":true,\"context\":{\"decision_id\":\"d-2\",\"ttl\":300}}]}");
            }
            singles.incrementAndGet();
            return new Answer(200, "{\"decision\":false,\"context\":{\"decision_id\":\"d-3\",\"reason_codes\":[\"DENY_RISK\"]}}");
        })) {
            c[0] = new Client(Client.Config.of(f.url(), null));
            List<Decision> out = c[0].evaluations(List.of(req("u-1", "O"), req("u-2", "O")));
            check(!out.get(0).decision() && out.get(1).decision() && singles.get() == 1,
                "batch late permit: " + out + " singles " + singles.get());
        }
    }

    // The local PEP Agent hands reevaluate (with context_revision) to the application: its cache
    // drops the target's permits, a permit read on the older context is not used, the callback runs.
    @SuppressWarnings("unchecked")
    static void localReevaluate() throws Exception {
        java.util.concurrent.atomic.AtomicLong risk = new java.util.concurrent.atomic.AtomicLong();
        AtomicInteger n = new AtomicInteger();
        java.util.concurrent.ConcurrentLinkedQueue<String> queue = new java.util.concurrent.ConcurrentLinkedQueue<>();
        java.util.concurrent.LinkedBlockingQueue<Map<String, Object>> answers = new java.util.concurrent.LinkedBlockingQueue<>();
        java.util.concurrent.atomic.AtomicReference<String> caps = new java.util.concurrent.atomic.AtomicReference<>("");
        java.util.concurrent.CountDownLatch left = new java.util.concurrent.CountDownLatch(1);
        try (Fake f = new Fake((path, body) -> {
            n.incrementAndGet();
            return risk.get() == 2
                ? new Answer(200, "{\"decision\":false,\"context\":{\"decision_id\":\"d-3\",\"ttl\":0,\"reason_codes\":[\"DENY_RISK\"]}}")
                : new Answer(200, "{\"decision\":true,\"context\":{\"decision_id\":\"d-1\",\"ttl\":300,"
                    + "\"context_revisions\":[{\"entity_type\":\"user\",\"entity_id\":\"u-1\",\"revision\":4}]}}");
        }); Fake agent = new Fake((path, body) -> {
            if (path.startsWith("/pep/v1/local/apps/")) { // DELETE: the application stops
                left.countDown();
            }
            return new Answer(200, "{}");
        })) {
            // the command path: GET long poll, POST {id}/result
            agent.srv.createContext("/pep/v1/local/commands", ex -> {
                if (ex.getRequestMethod().equals("GET")) {
                    caps.set(ex.getRequestURI().getQuery());
                    String c = queue.poll();
                    if (c == null) {
                        try {
                            Thread.sleep(50);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                    }
                    byte[] out = ("{\"commands\":[" + (c == null ? "" : c) + "]}").getBytes(StandardCharsets.UTF_8);
                    ex.sendResponseHeaders(200, out.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(out);
                    }
                    return;
                }
                answers.add((Map<String, Object>) Json.parse(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
                ex.sendResponseHeaders(204, -1);
                ex.close();
            });
            Client c = new Client(Client.Config.of(f.url(), null));
            java.util.concurrent.LinkedBlockingQueue<LocalCommands.Command> got = new java.util.concurrent.LinkedBlockingQueue<>();
            String base = "http://127.0.0.1:" + agent.srv.getAddress().getPort();
            LocalCommands l = LocalCommands.start(c, LocalCommands.Config.of(base, "sdk-app").withPollWait(Duration.ofSeconds(1)).withOnReevaluate(got::add));
            try {
                check(c.evaluate(req("u-1", "S")).decision() && c.evaluate(req("u-1", "S")).source().equals("cache"), "permit cached");
                risk.set(1); // the PDP has not caught up with revision 5 yet
                queue.add("{\"command_id\":\"c-1\",\"type\":\"reevaluate\",\"target_type\":\"user\",\"target_id\":\"u-1\",\"params\":{\"context_revision\":5}}");
                Map<String, Object> a = answers.poll(5, java.util.concurrent.TimeUnit.SECONDS);
                LocalCommands.Command cmd = got.poll(5, java.util.concurrent.TimeUnit.SECONDS);
                check(a != null && Boolean.TRUE.equals(a.get("ok")) && "sdk-app".equals(a.get("app")) && String.valueOf(a.get("detail")).contains("dropped 1"), "answer " + a);
                check(cmd != null && cmd.contextRevision() == 5, "callback " + cmd);
                n.set(0);
                Decision d = c.evaluate(req("u-1", "S"));
                check(!d.decision() && d.has(Model.POLICY_CONTEXT_INCOMPLETE) && n.get() == 2, "old context permit used: " + d + " after " + n.get());
                risk.set(2);
                d = c.evaluate(req("u-1", "S"));
                check(!d.decision() && d.has("DENY_RISK") && d.source().equals("online"), "new decision " + d);
                check(caps.get().contains("caps=reevaluate&"), "caps " + caps.get());
                queue.add("{\"command_id\":\"c-2\",\"type\":\"wipe_device\",\"target_type\":\"device\",\"target_id\":\"d-1\"}");
                a = answers.poll(5, java.util.concurrent.TimeUnit.SECONDS);
                check(a != null && Boolean.FALSE.equals(a.get("ok")) && "unsupported_capability".equals(a.get("error_code")), "unknown command " + a);
            } finally {
                l.close();
            }
            check(left.await(5, java.util.concurrent.TimeUnit.SECONDS), "close leaves the agent");
        }
    }

    static void failsafe() throws Exception {
        try (Fake f = new Fake((p, b) -> new Answer(503, "{}"))) {
            Decision deny = new Client(Client.Config.of(f.url(), null)).evaluate(req("u-1", "O"));
            check(!deny.decision() && deny.source().equals("offline") && deny.has(Model.DENY_PDP_UNAVAILABLE), "deny " + deny);
            Client allow = new Client(Client.Config.of(f.url(), null).withFailsafe(Failsafe.ALLOW));
            check(allow.evaluate(req("u-1", "O")).has(Model.ALLOW_FAILSAFE), "allow");
            check(!allow.evaluate(req("u-1", "S")).decision(), "allow never for S");
        }
        Client down = new Client(Client.Config.of("http://127.0.0.1:1/pdp", null).withFailsafe(Failsafe.CACHE).withTimeout(Duration.ofMillis(300)));
        check(!down.evaluate(req("u-1", "O")).decision(), "cache mode without entry");
    }

    /** The PDP is away: C and S denied without asking the local PDP, anything else decided there, never cached. */
    static void cutOff() throws Exception {
        String permit = "{\"decision\":true,\"context\":{\"decision_id\":\"d-local\",\"reason_codes\":[\"ALLOW_POLICY\"],\"ttl\":300}}";
        try (Fake away = new Fake((p, b) -> new Answer(502, "{}")); Fake local = new Fake((p, b) -> {
            check(p.equals("/pdp/access/v1/evaluation"), "local path " + p);
            return new Answer(200, permit);
        })) {
            for (Failsafe mode : Failsafe.values()) {
                Client c = new Client(Client.Config.of(away.url(), null).withFailsafe(mode).withLocalPdp(local.url() + "/"));
                for (String g : List.of("C", "S")) {
                    int before = local.calls.get();
                    Decision d = c.evaluate(req("u-1", g));
                    check(!d.decision() && d.has(Model.DENY_PDP_UNAVAILABLE) && d.source().equals("offline") && local.calls.get() == before,
                        mode + " grade " + g + ": " + d);
                }
                int before = local.calls.get();
                for (int i = 0; i < 2; i++) { // not cached: asked each time, so the PDP decides again once it is back
                    Decision d = c.evaluate(req("u-1", "O"));
                    check(d.decision() && d.source().equals("offline") && "d-local".equals(d.context().get("decision_id")), mode + " grade O: " + d);
                }
                check(local.calls.get() == before + 2, mode + ": local asked " + (local.calls.get() - before) + " times, want 2");
                // a request without a grade goes to the local PDP too (it knows the resource's grade)
                Request noGrade = new Request(new Entity("user", "u-1", Map.of()), new Entity("web_page", "/doc", null), new Action("read"), Map.of());
                check(c.evaluate(noGrade).decision(), mode + " no grade");
                // a batch follows the same rule per request
                List<Decision> out = c.evaluations(List.of(req("u-2", "O"), req("u-2", "C")));
                check(out.get(0).decision() && !out.get(1).decision(), mode + " batch " + out);
            }
            // the local PDP is away too, or refuses: failsafe as without one
            Client both = new Client(Client.Config.of(away.url(), null).withFailsafe(Failsafe.ALLOW).withLocalPdp(away.url()));
            check(both.evaluate(req("u-1", "O")).has(Model.ALLOW_FAILSAFE), "both away, grade O");
            check(!both.evaluate(req("u-1", "S")).decision(), "both away, grade S");
        }
        try (Fake away = new Fake((p, b) -> new Answer(502, "{}")); Fake refuses = new Fake((p, b) -> new Answer(400, "{}"))) {
            Decision d = new Client(Client.Config.of(away.url(), null).withLocalPdp(refuses.url())).evaluate(req("u-1", "O"));
            check(!d.decision() && d.has(Model.DENY_PDP_UNAVAILABLE), "local PDP refuses: " + d);
        }
        // the PDP answers: the local PDP is never asked
        try (Fake up = new Fake((p, b) -> new Answer(200, permit.replace("d-local", "d-central"))); Fake local = new Fake((p, b) -> new Answer(200, permit))) {
            Decision d = new Client(Client.Config.of(up.url(), null).withLocalPdp(local.url())).evaluate(req("u-1", "O"));
            check(d.source().equals("online") && "d-central".equals(d.context().get("decision_id")) && local.calls.get() == 0, "PDP up: " + d);
        }
    }

    /** The PDP goes away or says it is cut off: cached permits not known to be grade O are dropped at once. */
    static void cutOffDropsCache() throws Exception {
        String permit = "{\"decision\":true,\"context\":{\"decision_id\":\"d\",\"reason_codes\":[\"ALLOW_POLICY\"],\"ttl\":300}}";
        String cut = "{\"decision\":false,\"context\":{\"decision_id\":\"d\",\"reason_codes\":[\"DENY_GRADE_DISCONNECTED\"],\"ttl\":0}}";
        for (int how = 1; how <= 2; how++) {
            AtomicInteger state = new AtomicInteger(); // 0 up, 1 away, 2 cut off from the centre
            try (Fake f = new Fake((p, b) -> state.get() == 1 ? new Answer(502, "{}") : new Answer(200, state.get() == 2 ? cut : permit))) {
                Client c = new Client(Client.Config.of(f.url(), null));
                Request noGrade = new Request(new Entity("user", "u-1", Map.of()), new Entity("web_page", "/doc", null), new Action("read"), Map.of());
                List<Request> guarded = List.of(req("u-1", "C"), req("u-1", "S"), noGrade);
                for (Request r : guarded) {
                    check(c.evaluate(r).decision() && c.evaluate(r).source().equals("cache"), how + ": not cached");
                }
                check(c.evaluate(req("u-1", "O")).decision() && c.evaluate(req("u-1", "O")).source().equals("cache"), how + ": O not cached");
                state.set(how);
                c.evaluate(req("u-2", "C")); // this one has to ask and finds the centre away
                for (Request r : guarded) {
                    Decision d = c.evaluate(r);
                    check(!d.decision() && !d.source().equals("cache"), how + ": still served from the cache: " + d);
                }
                Decision o = c.evaluate(req("u-1", "O"));
                check(o.decision() && o.source().equals("cache"), how + ": grade O " + o);
            }
        }
    }

    static void clientError() throws Exception {
        try (Fake f = new Fake((p, b) -> new Answer(400, "{\"title\":\"bad\"}"))) {
            try {
                new Client(Client.Config.of(f.url(), null)).evaluate(req("u-1", "O"));
                throw new AssertionError("4xx must throw");
            } catch (ClientError e) {
                check(e.status() == 400, "status");
            }
        }
    }

    @SuppressWarnings("unchecked")
    static void batch() throws Exception {
        try (Fake f = new Fake((path, body) -> {
            if (path.endsWith("/evaluations")) {
                StringBuilder sb = new StringBuilder("{\"evaluations\":[");
                List<Object> ev = (List<Object>) body.get("evaluations");
                for (int i = 0; i < ev.size(); i++) {
                    sb.append(i > 0 ? "," : "").append("{\"decision\":").append(!sub((Map<String, Object>) ev.get(i)).equals("u-2")).append(",\"context\":{\"ttl\":0}}");
                }
                return new Answer(200, sb.append("]}").toString());
            }
            return new Answer(200, "{\"decision\":true,\"context\":{\"ttl\":0}}");
        })) {
            List<Decision> out = new Client(Client.Config.of(f.url(), null)).evaluations(List.of(req("u-1", "O"), req("u-2", "O")));
            check(out.get(0).decision() && !out.get(1).decision(), "batch");
        }
        try (Fake agent = new Fake((path, b) -> path.endsWith("/evaluations") ? new Answer(404, "{}") : new Answer(200, "{\"decision\":true,\"context\":{\"ttl\":0}}"))) {
            List<Decision> out = new Client(Client.Config.of(agent.url(), null)).evaluations(List.of(req("u-1", "O"), req("u-2", "O")));
            check(out.get(0).decision() && out.get(1).decision(), "one by one at a PEP Agent");
        }
    }

    static void enforcer() {
        Enforcer e = new Enforcer(Map.of("watermark", o -> { }), Set.of("notify"));
        Decision permit = new Decision(true, Map.of("ttl", 0L, "obligations", List.of(Map.of("type", "watermark"), Map.of("type", "notify"))), "online");
        check(e.enforce(permit).ok(), "handled");
        Decision unknown = new Decision(true, Map.of("obligations", List.of(Map.of("type", "record_session"))), "online");
        check(!e.enforce(unknown).ok() && e.enforce(unknown).reason().startsWith(Model.DENY_OBLIGATION_UNSUPPORTED), "unknown obligation");
        Enforcer failing = new Enforcer(Map.of("watermark", o -> {
            throw new IllegalStateException("no");
        }), Set.of());
        check(!failing.enforce(permit).ok(), "failing handler");
        Decision deny = new Decision(false, Map.of("obligations", List.of(Map.of("type", "step_up", "params", Map.of("acr_values", "loa3")))), "online");
        check(!e.enforce(deny).ok(), "deny");
        check("loa3".equals(Enforcer.stepUp(deny).orElseThrow().params().get("acr_values")), "step up");
        Request a = new Request(new Entity("user", "u"), new Entity("r", "1"), new Action("read"), Map.of("b", 1, "a", 2));
        Request b = new Request(new Entity("user", "u"), new Entity("r", "1"), new Action("read"), new java.util.TreeMap<>(Map.of("a", 2, "b", 1)));
        check(Client.cacheKey(a).equals(Client.cacheKey(b)), "cache key order");
        check(Json.write(Json.parse("{\"s\":\"a\\\"b\\u00e9\",\"n\":[1,2.5,true,null]}"), true).equals("{\"n\":[1,2.5,true,null],\"s\":\"a\\\"bé\"}"), "json round trip");
    }

    // F3: every decision returned is one kr.ztop.enforcement.v1 (online, cache, deny, failsafe offline)
    @SuppressWarnings("unchecked")
    static void events() throws Exception {
        java.util.List<Map<String, Object>> got = java.util.Collections.synchronizedList(new java.util.ArrayList<>());
        java.util.concurrent.atomic.AtomicBoolean down = new java.util.concurrent.atomic.AtomicBoolean();
        HttpServer ev = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        ev.createContext("/events/v1", ex -> {
            check("application/cloudevents-batch+json".equals(ex.getRequestHeaders().getFirst("Content-Type")), "content type");
            for (Object o : (java.util.List<Object>) Json.parse(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8))) {
                got.add((Map<String, Object>) o);
            }
            ex.sendResponseHeaders(200, -1);
            ex.close();
        });
        ev.start();
        try (Fake f = new Fake((path, body) -> {
            if (down.get()) {
                return new Answer(503, "down");
            }
            boolean read = "read".equals(((Map<String, Object>) body.get("action")).get("name"));
            return read ? new Answer(200, "{\"decision\":true,\"context\":{\"decision_id\":\"d-1\",\"ttl\":60,\"obligations\":[{\"type\":\"watermark\"}]}}")
                : new Answer(200, "{\"decision\":false,\"context\":{\"decision_id\":\"d-2\",\"reason_codes\":[\"DENY_GRADE\"]}}");
        })) {
            Events e = new Events(Events.Config.of("http://127.0.0.1:" + ev.getAddress().getPort(), "default", "pep-app-1", null));
            Client c = new Client(Client.Config.of(f.url(), null), e);
            c.evaluate(req("u-1", "S"));
            c.evaluate(req("u-1", "S"));
            Request w = new Request(new Entity("user", "u-1"), new Entity("web_page", "/doc", Map.of("n2sf_grade", "O")), new Action("write"),
                Map.of("session_id", "s-1"));
            c.evaluate(w);
            down.set(true);
            c.evaluate(new Request(new Entity("user", "u-1"), new Entity("web_page", "/doc2"), new Action("write"), Map.of()));
            e.flush(java.time.Duration.ofSeconds(5));
            check(got.size() == 4 && e.dropped() == 0, "4 events, got " + got.size());
            String[][] want = {{"online", "allow"}, {"cache", "allow"}, {"online", "deny"}, {"offline", "deny"}};
            for (int i = 0; i < 4; i++) {
                Map<String, Object> d = (Map<String, Object>) got.get(i).get("data");
                check("kr.ztop.enforcement.v1".equals(got.get(i).get("type")) && "pep-app-1".equals(got.get(i).get("pepid"))
                    && want[i][0].equals(d.get("mode")) && want[i][1].equals(d.get("outcome")) && "enforced".equals(d.get("result")),
                    "event " + i + " " + got.get(i));
                check(String.valueOf(got.get(i).get("id")).matches("[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"), "uuid7");
            }
            Map<String, Object> first = (Map<String, Object>) got.get(0).get("data");
            check("d-1".equals(got.get(0).get("decisionid")) && "s-1".equals(got.get(0).get("sessionid")) && "S".equals(first.get("n2sf_grade"))
                && java.util.List.of("watermark").equals(first.get("obligations_applied")), "permit event " + got.get(0));
            check(java.util.List.of("DENY_GRADE").equals(((Map<String, Object>) got.get(2).get("data")).get("reason_codes")), "deny reasons");
            // through the local PEP Agent (it reports what the PDP answered): only the SDK's own
            got.clear();
            down.set(false);
            Events s = new Events(Events.Config.of("http://127.0.0.1:" + ev.getAddress().getPort(), "default", "p", null).withSkipOnline(true));
            Client c2 = new Client(Client.Config.of(f.url(), null), s);
            c2.evaluate(req("u-2", "O"));
            c2.evaluate(req("u-2", "O"));
            s.flush(java.time.Duration.ofSeconds(5));
            check(got.size() == 1 && "cache".equals(((Map<String, Object>) got.get(0).get("data")).get("mode")), "skip online: " + got);
            boolean refused = false;
            try {
                new Events(Events.Config.of("http://x", "", "p", null));
            } catch (IllegalArgumentException ex) {
                refused = true;
            }
            check(refused, "events without tenant accepted");
        } finally {
            ev.stop(0);
        }
    }

    public static void main(String[] args) throws Exception {
        cacheAndInvalidate();
        latePermit();
        oldContextRevision();
        latePermitTwice();
        batchLatePermit();
        localReevaluate();
        failsafe();
        cutOff();
        cutOffDropsCache();
        clientError();
        batch();
        enforcer();
        events();
        DecisionTokenTest.run();
        System.out.println("pepsdk java: all tests passed");
    }
}
