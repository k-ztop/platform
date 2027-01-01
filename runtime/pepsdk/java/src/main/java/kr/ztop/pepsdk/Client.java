// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Java PEP SDK client that asks the PDP, caches decisions and applies failsafe.

package kr.ztop.pepsdk;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import kr.ztop.pepsdk.Model.ClientError;
import kr.ztop.pepsdk.Model.Decision;
import kr.ztop.pepsdk.Model.Failsafe;
import kr.ztop.pepsdk.Model.Request;

/**
 * PEP SDK for Java (RT-29, 0.9 part): a PEP's connection to its PDP, the same contract as the
 * Go SDK.
 * <ul>
 * <li>asks the tenant PDP (or a local PEP Agent, same endpoint, KR-6) over AuthZEN 1.0 F1, one
 * request or a batch; mTLS comes from the {@link HttpClient} the application passes (its
 * SSLContext holds the PEP certificate);</li>
 * <li>caches decisions for their ttl (deny and step-up come with ttl 0 and are never kept);</li>
 * <li>when the PDP cannot answer, applies the failsafe exactly as the PEP Agent: deny, allow
 * (never for C and S resources) or cache.</li>
 * </ul>
 * No dependencies besides the JDK; thread safe. It moves to k-ztop/sdk when that repository
 * opens.
 */
public final class Client {
    /** Configuration. */
    public record Config(String pdp, HttpClient http, Failsafe failsafe, Duration timeout, boolean noCache, int maxEntries, String localPdp) {
        /** Without a local PDP (the configuration before {@link #withLocalPdp}). */
        public Config(String pdp, HttpClient http, Failsafe failsafe, Duration timeout, boolean noCache, int maxEntries) {
            this(pdp, http, failsafe, timeout, noCache, maxEntries, null);
        }

        /** PDP URL with the defaults: deny, 1 s, cache on, 10000 entries, no local PDP. */
        public static Config of(String pdp, HttpClient http) {
            return new Config(pdp, http, Failsafe.DENY, Duration.ofSeconds(1), false, 10000, null);
        }

        public Config withFailsafe(Failsafe f) {
            return new Config(pdp, http, f, timeout, noCache, maxEntries, localPdp);
        }

        public Config withTimeout(Duration t) {
            return new Config(pdp, http, failsafe, t, noCache, maxEntries, localPdp);
        }

        public Config withNoCache(boolean n) {
            return new Config(pdp, http, failsafe, timeout, n, maxEntries, localPdp);
        }

        /**
         * Base URL of a PDP inside the application's network segment that decides on signed bundles
         * brought to it (ztop-pdp -no-central-link). While the PDP cannot be reached, requests that
         * are not N2SF C or S are decided there (source offline, not cached); C and S are denied.
         * null or empty = failsafe only. An application behind a PEP Agent leaves it out: the agent
         * does this (its -local-pdp-url and -segment).
         */
        public Config withLocalPdp(String url) {
            return new Config(pdp, http, failsafe, timeout, noCache, maxEntries, url);
        }
    }

    /** guarded: the request did not say grade O; dropped at once when the PDP is away or cut off ({@link #dropGuarded}). */
    private record Entry(Decision d, long expires, List<String> keys, boolean guarded) {
    }

    private static final SecureRandom RANDOM = new SecureRandom();

    private final String pdp;
    private final String localPdp; // "" = none
    private final HttpClient http;
    private final Duration timeout;
    private final boolean noCache;
    private final int maxEntries;
    private volatile Failsafe failsafe;
    private volatile String lastRev = "";
    private final Map<String, Entry> cache = new ConcurrentHashMap<>();
    // invalidations per entity: a decision asked before an invalidation of its entities is not
    // cached and a permit is asked again (PCH-T22, late permit)
    private final Map<String, Long> gen = new ConcurrentHashMap<>();
    private final java.util.concurrent.atomic.AtomicLong epoch = new java.util.concurrent.atomic.AtomicLong();
    // newest context revision per entity given to noteContextRevision: a decision that read an
    // older one (context.context_revisions) is not cached and a permit is asked again
    private final Map<String, Long> minRev = new ConcurrentHashMap<>();
    private final Events events;

    public Client(Config cfg) {
        this(cfg, null);
    }

    /**
     * A client that also sends an enforcement event (F3) for every decision it returns (events
     * may be null).
     */
    public Client(Config cfg, Events events) {
        this.events = events;
        if (cfg.pdp() == null || cfg.pdp().isEmpty()) {
            throw new IllegalArgumentException("PDP URL is required");
        }
        this.pdp = cfg.pdp().replaceAll("/+$", "");
        this.localPdp = cfg.localPdp() == null ? "" : cfg.localPdp().replaceAll("/+$", "");
        this.http = cfg.http() != null ? cfg.http() : HttpClient.newHttpClient();
        this.failsafe = cfg.failsafe() != null ? cfg.failsafe() : Failsafe.DENY;
        this.timeout = cfg.timeout() != null ? cfg.timeout() : Duration.ofSeconds(1);
        this.noCache = cfg.noCache();
        this.maxEntries = cfg.maxEntries() > 0 ? cfg.maxEntries() : 10000;
    }

    /**
     * Answers one request through the cache, the PDP and the failsafe. It throws only for a
     * request the PDP refused; an unavailable PDP gives the failsafe decision (source offline).
     */
    public Decision evaluate(Request req) throws ClientError {
        Decision d = evaluate0(req);
        if (events != null) {
            events.enforced(req, d);
        }
        return d;
    }

    private Decision evaluate0(Request req) throws ClientError {
        String key = cacheKey(req);
        Decision hit = cached(key);
        if (hit != null) {
            return hit;
        }
        try {
            List<String> keys = entityKeys(req);
            for (int attempt = 0;; attempt++) {
                List<Long> snap = snapshot(keys);
                Decision d = parse(post(pdp, "/access/v1/evaluation", Json.write(req, false)));
                if (d == null) {
                    break;
                }
                if (!snap.equals(snapshot(keys)) || oldContext(d)) {
                    // an invalidate came while the PDP was deciding, or the PDP read a context older
                    // than a revision given to noteContextRevision: not cached, a permit asked again
                    if (d.decision() && attempt == 0) {
                        continue;
                    }
                    return d.decision() ? lateDeny(d) : d; // late again: not used (the PDP denies the same way)
                }
                remember(key, req, d);
                return d;
            }
        } catch (ClientError e) {
            throw e;
        } catch (IOException | RuntimeException e) {
            // unavailable: failsafe below
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return cutOff(req);
    }

    /** Answers a batch (AuthZEN 1.0 7, execute_all) in one call; cached requests are not sent. */
    public List<Decision> evaluations(List<Request> reqs) throws ClientError {
        List<Decision> out = evaluations0(reqs);
        if (events != null) {
            for (int i = 0; i < reqs.size() && i < out.size(); i++) {
                events.enforced(reqs.get(i), out.get(i));
            }
        }
        return out;
    }

    private List<Decision> evaluations0(List<Request> reqs) throws ClientError {
        Decision[] out = new Decision[reqs.size()];
        String[] keys = new String[reqs.size()];
        List<Integer> ask = new ArrayList<>();
        for (int i = 0; i < reqs.size(); i++) {
            keys[i] = cacheKey(reqs.get(i));
            Decision hit = cached(keys[i]);
            if (hit != null) {
                out[i] = hit;
            } else {
                ask.add(i);
            }
        }
        if (!ask.isEmpty()) {
            List<Object> items = new ArrayList<>();
            ask.forEach(i -> items.add(reqs.get(i)));
            List<List<Long>> snaps = new ArrayList<>();
            ask.forEach(i -> snaps.add(snapshot(entityKeys(reqs.get(i)))));
            Object res = null;
            try {
                res = Json.parse(post(pdp, "/access/v1/evaluations", Json.write(Map.of("evaluations", items), false)));
            } catch (ClientError e) {
                if (e.status() != 404 && e.status() != 405) {
                    throw e;
                }
                // A PEP Agent has no batch endpoint: ask one by one.
                for (int i : ask) {
                    out[i] = evaluate0(reqs.get(i));
                }
                return List.of(out);
            } catch (IOException | RuntimeException e) {
                // unavailable: failsafe below
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            List<?> list = res instanceof Map<?, ?> m && m.get("evaluations") instanceof List<?> l ? l : null;
            boolean ok = list != null && list.size() == ask.size();
            for (int j = 0; j < ask.size(); j++) {
                int i = ask.get(j);
                Decision d = ok ? parseValue(list.get(j)) : null;
                if (d != null && (!snaps.get(j).equals(snapshot(entityKeys(reqs.get(i)))) || oldContext(d))) {
                    // late: a permit is asked again on its own, nothing is cached
                    out[i] = d.decision() ? evaluate0(reqs.get(i)) : d;
                } else if (d != null) {
                    remember(keys[i], reqs.get(i), d);
                    out[i] = d;
                } else {
                    out[i] = cutOff(reqs.get(i));
                }
            }
        }
        return List.of(out);
    }

    /**
     * Records the newest context revision of an entity, as an F5 reevaluate command names it
     * (params.context_revision, RFC 0001 3.12). Call it before {@link #invalidate}: a decision
     * whose context_revisions show an older revision of the entity is then not cached, and such a
     * permit is asked once more. An older revision never lowers a newer one.
     */
    public void noteContextRevision(String entityType, String id, long rev) {
        if (minRev.size() > 100000) { // bound memory (then only the generation counters guard)
            minRev.clear();
        }
        minRev.merge(entityType + "/" + id, rev, Math::max);
    }

    boolean oldContext(Decision d) {
        if (d.context() == null || !(d.context().get("context_revisions") instanceof List<?> revs)) {
            return false;
        }
        for (Object o : revs) {
            if (!(o instanceof Map<?, ?> r) || !(r.get("revision") instanceof Number n)) {
                return true; // unreadable: not trusted to be current
            }
            if (n.longValue() < minRev.getOrDefault(r.get("entity_type") + "/" + r.get("entity_id"), 0L)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Drops cached decisions of an entity: "session", a subject type ("user", "service") or
     * "device" (F5 reevaluate, revoke_session, block_subject, restrict, CAEP). Returns how many.
     */
    public int invalidate(String entityType, String id) {
        String k = entityType + "/" + id;
        if (gen.size() > 100000) { // bound memory: forget the counters, every older snapshot is stale
            gen.clear();
            epoch.incrementAndGet();
        }
        gen.merge(k, 1L, Long::sum);
        int n = 0;
        for (Iterator<Entry> it = cache.values().iterator(); it.hasNext();) {
            if (it.next().keys().contains(k)) {
                it.remove();
                n++;
            }
        }
        return n;
    }

    /** Drops every cached decision (a new policy revision). */
    public void flush() {
        epoch.incrementAndGet(); // decisions being asked now are not cached either
        cache.clear();
    }

    /** Changes the failsafe mode (F5 ConfigUpdate). */
    public void setFailsafe(Failsafe f) {
        this.failsafe = f;
    }

    private String post(String base, String path, String body) throws IOException, InterruptedException, ClientError {
        HttpRequest r = HttpRequest.newBuilder(URI.create(base + path)).timeout(timeout)
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)).build();
        HttpResponse<String> res = http.send(r, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        int st = res.statusCode();
        if (st >= 500) {
            throw new IOException("PDP error " + st);
        }
        if (st >= 400) {
            throw new ClientError(st, res.body().trim());
        }
        if (st != 200) {
            throw new IOException("PDP answered " + st);
        }
        return res.body();
    }

    private static Decision parse(String body) {
        return parseValue(Json.parse(body));
    }

    @SuppressWarnings("unchecked")
    private static Decision parseValue(Object v) {
        if (!(v instanceof Map<?, ?> m) || !(m.get("decision") instanceof Boolean b)) {
            return null;
        }
        Map<String, Object> cx = m.get("context") instanceof Map<?, ?> c ? new LinkedHashMap<>((Map<String, Object>) c) : new LinkedHashMap<>();
        return new Decision(b, cx, "online");
    }

    private Decision cached(String key) {
        if (noCache) {
            return null;
        }
        Entry e = cache.get(key);
        if (e == null) {
            return null;
        }
        if (System.currentTimeMillis() > e.expires()) {
            cache.remove(key);
            return null;
        }
        return e.d().withSource("cache");
    }

    private static Object grade(Request req) {
        return req.resource().properties() == null ? null : req.resource().properties().get("n2sf_grade");
    }

    /**
     * Removes the cached permits that are not known to be for grade O resources: the PDP is away
     * or cut off from the centre, and N2SF C and S are not permitted then.
     */
    private void dropGuarded() {
        cache.values().removeIf(Entry::guarded);
    }

    private void remember(String key, Request req, Decision d) {
        if (d.has(Model.DENY_GRADE_DISCONNECTED)) {
            dropGuarded(); // the PDP answers but is cut off from the centre
        }
        if (!d.policyRevision().isEmpty()) {
            lastRev = d.policyRevision();
        }
        if (noCache || d.ttl() <= 0) {
            return;
        }
        long now = System.currentTimeMillis();
        if (cache.size() >= maxEntries) {
            cache.values().removeIf(e -> now > e.expires());
            if (cache.size() >= maxEntries) {
                return; // full of live entries: ask the PDP rather than grow
            }
        }
        cache.put(key, new Entry(d, now + Math.min(d.ttl(), MAX_CACHE_TTL_SECONDS) * 1000, entityKeys(req), !"O".equals(grade(req))));
    }

    /** A permit is kept at most this long, whatever ttl the PDP gives (policy model v0.2). */
    public static final long MAX_CACHE_TTL_SECONDS = 300;

    /** The deny for a permit decided twice on a context that changed meanwhile. */
    private Decision lateDeny(Decision d) {
        Map<String, Object> cx = new LinkedHashMap<>();
        if (d.context() != null && d.context().get("decision_id") != null) {
            cx.put("decision_id", d.context().get("decision_id"));
        }
        cx.put("reason_codes", List.of(Model.POLICY_CONTEXT_INCOMPLETE));
        if (!d.policyRevision().isEmpty()) {
            cx.put("policy_revision", d.policyRevision());
        }
        cx.put("result", "deny");
        cx.put("ttl", 0L);
        return new Decision(false, cx, d.source());
    }

    /**
     * The decision while the PDP cannot be reached. A C or S request gets the failsafe decision,
     * which never permits it. Any other is decided by the local PDP on the bundle it holds when
     * there is one; its answer is not cached, so the PDP decides again once it is back. Without a
     * local PDP, or when it does not answer either: failsafe.
     */
    private Decision cutOff(Request req) {
        dropGuarded();
        Object grade = grade(req);
        if (localPdp.isEmpty() || "C".equals(grade) || "S".equals(grade)) {
            return failsafe(req);
        }
        try {
            Decision d = parse(post(localPdp, "/access/v1/evaluation", Json.write(req, false)));
            if (d != null) {
                return new Decision(d.decision(), d.context(), "offline");
            }
        } catch (ClientError | IOException | RuntimeException e) {
            // the local PDP gave no decision either: failsafe below
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return failsafe(req);
    }

    private Decision failsafe(Request req) {
        Object grade = req.resource().properties() == null ? null : req.resource().properties().get("n2sf_grade");
        boolean allow = failsafe == Failsafe.ALLOW && !"C".equals(grade) && !"S".equals(grade);
        Map<String, Object> cx = new LinkedHashMap<>();
        cx.put("decision_id", uuidv7());
        cx.put("reason_codes", List.of(allow ? Model.ALLOW_FAILSAFE : Model.DENY_PDP_UNAVAILABLE));
        if (!lastRev.isEmpty()) {
            cx.put("policy_revision", lastRev);
        }
        cx.put("result", allow ? "permit" : "deny");
        cx.put("ttl", 0L);
        return new Decision(allow, cx, "offline");
    }

    /** subject type/id, device/id, session/id of a request. */
    private List<Long> snapshot(List<String> keys) {
        List<Long> s = new ArrayList<>();
        s.add(epoch.get());
        for (String k : keys) {
            s.add(k == null || k.isEmpty() ? 0L : gen.getOrDefault(k, 0L));
        }
        return s;
    }

    private static List<String> entityKeys(Request r) {
        String sub = "";
        String dev = "";
        String sid = "";
        if (r.subject() != null && r.subject().type() != null && !r.subject().type().isEmpty()) {
            sub = r.subject().type() + "/" + r.subject().id();
            if ("device".equals(r.subject().type())) {
                dev = sub;
            }
            if (r.subject().properties() != null && r.subject().properties().get("device_id") instanceof String d && !d.isEmpty()) {
                dev = "device/" + d;
            }
        }
        if (r.context() != null && r.context().get("session_id") instanceof String s && !s.isEmpty()) {
            sid = "session/" + s;
        }
        return List.of(sub, dev, sid);
    }

    /** The whole request without context.time (as the PEP Agent), hashed. */
    static String cacheKey(Request r) {
        Map<String, Object> cx = new LinkedHashMap<>();
        if (r.context() != null) {
            r.context().forEach((k, v) -> {
                if (!"time".equals(k)) {
                    cx.put(k, v);
                }
            });
        }
        String s = Json.write(new Request(r.subject(), r.resource(), r.action(), cx), true);
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** decision_id of the SDK's own decisions (RFC 9562 UUIDv7). */
    static String uuidv7() {
        byte[] b = new byte[16];
        RANDOM.nextBytes(b);
        long ms = System.currentTimeMillis();
        for (int i = 5; i >= 0; i--) {
            b[i] = (byte) (ms & 0xff);
            ms >>>= 8;
        }
        b[6] = (byte) ((b[6] & 0x0f) | 0x70);
        b[8] = (byte) ((b[8] & 0x3f) | 0x80);
        String h = HexFormat.of().formatHex(b);
        return h.substring(0, 8) + "-" + h.substring(8, 12) + "-" + h.substring(12, 16) + "-" + h.substring(16, 20) + "-" + h.substring(20);
    }
}
