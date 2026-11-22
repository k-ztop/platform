// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-22
// Purpose: Sends enforcement events (F3) for the decisions an application PEP used, in the background (same contract as the Go SDK).

package kr.ztop.pepsdk;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import kr.ztop.pepsdk.Model.Decision;
import kr.ztop.pepsdk.Model.Request;

/**
 * Sends kr.ztop.enforcement.v1 (F3, RT-17) for every decision the application got from
 * {@link Client#evaluate} or {@link Client#evaluations}: mode online (the PDP answered), cache or
 * offline (failsafe), like the PEP Agent's events. Batches go to ztop-events
 * ({@code POST <url>/events/v1}, application/cloudevents-batch+json) with the PEP certificate on a
 * daemon thread; a full queue or three failed tries drop events (counted in {@link #dropped}), the
 * application is never slowed down. For an application that asks the tenant PDP directly - one
 * behind the local PEP Agent sends through the agent instead. (안)
 */
public final class Events {
    /** Where and as whom the events go; skipOnline leaves out what the PDP answered. */
    public record Config(String url, String tenant, String pepId, String pepType, HttpClient http, boolean skipOnline) {
        /** Events for a tenant's ztop-events (e.g. https://127.0.0.1:8183) with the PEP certificate. */
        public static Config of(String url, String tenant, String pepId, HttpClient http) {
            return new Config(url, tenant, pepId, "app", http, false);
        }

        public Config withSkipOnline(boolean s) {
            return new Config(url, tenant, pepId, pepType, http, s);
        }
    }

    private static final SecureRandom RANDOM = new SecureRandom();
    private final Config cfg;
    private final String url;
    private final ArrayBlockingQueue<Object> queue = new ArrayBlockingQueue<>(4096);
    private final AtomicLong seq = new AtomicLong();
    private final AtomicLong dropped = new AtomicLong();

    /** Starts the sender thread. */
    public Events(Config cfg) {
        if (cfg == null || blank(cfg.url()) || blank(cfg.tenant()) || blank(cfg.pepId())) {
            throw new IllegalArgumentException("events: URL, tenant and PEP id are required");
        }
        HttpClient http = cfg.http() != null ? cfg.http() : HttpClient.newHttpClient();
        this.cfg = new Config(cfg.url(), cfg.tenant(), cfg.pepId(), blank(cfg.pepType()) ? "app" : cfg.pepType(), http, cfg.skipOnline());
        this.url = cfg.url().replaceAll("/+$", "") + "/events/v1";
        Thread t = new Thread(this::loop, "ztop-pepsdk-events");
        t.setDaemon(true);
        t.start();
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }

    /** Events that were not delivered. */
    public long dropped() {
        return dropped.get();
    }

    /** Sends what is queued now and waits for it (at most max), e.g. before the application exits. */
    public void flush(Duration max) {
        CountDownLatch done = new CountDownLatch(1);
        try {
            if (queue.offer(done, max.toMillis(), TimeUnit.MILLISECONDS)) {
                done.await(max.toMillis(), TimeUnit.MILLISECONDS);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Queues the event of one decision; never blocks. */
    void enforced(Request req, Decision d) {
        if ("online".equals(d.source()) && cfg.skipOnline()) {
            return;
        }
        boolean allow = d.decision();
        List<String> applied = new ArrayList<>();
        if (allow) {
            d.obligations().forEach(o -> applied.add(o.type()));
        }
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("tenant_id", cfg.tenant());
        data.put("actor", Map.of("type", req.subject().type(), "id", req.subject().id()));
        data.put("target", Map.of("type", req.resource().type(), "id", req.resource().id()));
        data.put("action", req.action().name());
        data.put("outcome", allow ? "allow" : "deny");
        data.put("reason_codes", d.reasonCodes());
        data.put("severity", allow ? "info" : "low");
        data.put("pep_type", cfg.pepType());
        data.put("obligations_applied", applied);
        data.put("result", "enforced");
        data.put("mode", d.source() == null ? "online" : d.source());
        Map<String, Object> props = req.resource().properties();
        if (props != null && props.get("n2sf_grade") instanceof String g && (g.equals("O") || g.equals("S") || g.equals("C"))) {
            data.put("n2sf_grade", g);
        }
        Map<String, Object> ev = new LinkedHashMap<>();
        ev.put("specversion", "1.0");
        ev.put("id", uuid7());
        ev.put("source", "/ztop/" + cfg.tenant() + "/pep-sdk/" + cfg.pepId());
        ev.put("type", "kr.ztop.enforcement.v1");
        ev.put("time", Instant.now().toString());
        ev.put("datacontenttype", "application/json");
        ev.put("dataschema", "https://github.com/k-ztop/spec/blob/main/events/enforcement.v1.schema.json");
        ev.put("tenantid", cfg.tenant());
        ev.put("sequence", String.format("%020d", seq.incrementAndGet()));
        ev.put("data", data);
        ev.put("pepid", cfg.pepId());
        ev.put("subject", req.resource().id());
        if (d.context().get("decision_id") instanceof String id && !id.isEmpty()) {
            ev.put("decisionid", id);
        }
        if (req.context() != null && req.context().get("session_id") instanceof String s && !s.isEmpty()) {
            ev.put("sessionid", s);
        }
        if (!queue.offer(ev)) {
            dropped.incrementAndGet();
        }
    }

    private void loop() {
        List<Object> batch = new ArrayList<>();
        long next = System.nanoTime() + TimeUnit.SECONDS.toNanos(1);
        while (true) {
            try {
                Object o = queue.poll(Math.max(1, next - System.nanoTime()), TimeUnit.NANOSECONDS);
                if (o instanceof CountDownLatch done) {
                    queue.drainTo(batch);
                    List<CountDownLatch> waiting = new ArrayList<>(List.of(done));
                    batch.removeIf(x -> x instanceof CountDownLatch l && waiting.add(l));
                    send(batch);
                    waiting.forEach(CountDownLatch::countDown);
                } else if (o != null) {
                    batch.add(o);
                    if (batch.size() >= 100) {
                        send(batch);
                    }
                }
                if (System.nanoTime() >= next) {
                    send(batch);
                    next = System.nanoTime() + TimeUnit.SECONDS.toNanos(1);
                }
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    private void send(List<Object> batch) throws InterruptedException {
        if (batch.isEmpty()) {
            return;
        }
        String body = Json.write(batch, false);
        int n = batch.size();
        batch.clear();
        for (int attempt = 0; attempt < 3; attempt++) {
            try {
                HttpRequest r = HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(5))
                    .header("Content-Type", "application/cloudevents-batch+json").POST(HttpRequest.BodyPublishers.ofString(body)).build();
                if (cfg.http().send(r, HttpResponse.BodyHandlers.discarding()).statusCode() == 200) {
                    return;
                }
            } catch (java.io.IOException e) {
                // try again below
            }
            Thread.sleep((attempt + 1) * 200L);
        }
        dropped.addAndGet(n);
    }

    /** A UUIDv7 (D35): 48-bit milliseconds, version and variant, random rest. */
    static String uuid7() {
        byte[] b = new byte[16];
        RANDOM.nextBytes(b);
        ByteBuffer ms = ByteBuffer.allocate(8).putLong(System.currentTimeMillis());
        System.arraycopy(ms.array(), 2, b, 0, 6);
        b[6] = (byte) ((b[6] & 0x0f) | 0x70);
        b[8] = (byte) ((b[8] & 0x3f) | 0x80);
        StringBuilder s = new StringBuilder();
        for (int i = 0; i < 16; i++) {
            if (i == 4 || i == 6 || i == 8 || i == 10) {
                s.append('-');
            }
            s.append(String.format("%02x", b[i] & 0xff));
        }
        return s.toString();
    }
}
