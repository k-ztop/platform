// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: Receives F5 commands from the local PEP Agent: reevaluate drops the target's cached decisions and notes its context revision.

package kr.ztop.pepsdk;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * The local PEP Agent's command path for an application with its own decision cache (the same
 * contract as the Go SDK's {@code Client.Listen}). It long-polls
 * {@code GET /pep/v1/local/commands?app=…&caps=reevaluate[,…]} on the agent's loopback listener
 * and answers {@code POST /pep/v1/local/commands/{id}/result}; the agent's F5 ack waits for that
 * answer.
 * <ul>
 * <li>reevaluate: notes {@code params.context_revision} ({@link Client#noteContextRevision}),
 * drops the target's cached decisions ({@link Client#invalidate}), calls {@code onReevaluate} and
 * answers ok. A permit read on the old context is then neither served from the cache nor cached
 * when it comes late.</li>
 * <li>revoke_session, block_subject, quarantine_device (only those named in {@code ends}): drops
 * the target's cached decisions and answers what {@code onCommand} says.</li>
 * </ul>
 * An agent that does not hand reevaluate to applications (an older one) simply sends none.
 */
public final class LocalCommands implements AutoCloseable {
    /** An F5 command as the agent hands it over. */
    public record Command(String id, String type, String targetType, String targetId, String controlId, Map<String, Object> params) {
        /** The target's context revision a reevaluate names (params.context_revision), 0 when none. */
        public long contextRevision() {
            return params != null && params.get("context_revision") instanceof Number n ? n.longValue() : 0L;
        }
    }

    /** The application's answer. */
    public record Result(boolean ok, String errorCode, String detail, int ended) {
        public static Result ok(String detail, int ended) {
            return new Result(true, null, detail, ended);
        }

        public static Result failed(String errorCode, String detail) {
            return new Result(false, errorCode, detail, 0);
        }
    }

    /** Where the agent is and what the application does with the commands. */
    public record Config(String agent, String app, HttpClient http, Consumer<Command> onReevaluate, Set<String> ends,
            Function<Command, Result> onCommand, Duration pollWait, String localToken) {
        /** The agent's loopback base URL (e.g. http://127.0.0.1:8280) and the application name (1-64 characters). */
        public static Config of(String agent, String app) {
            return new Config(agent, app, null, null, Set.of(), null, Duration.ofSeconds(5), null);
        }

        /** Called after the target's cached decisions were dropped (its context changed). */
        public Config withOnReevaluate(Consumer<Command> f) {
            return new Config(agent, app, http, f, ends, onCommand, pollWait, localToken);
        }

        /** The session-ending commands the application takes and how it ends its sessions. */
        public Config withSessionCommands(Set<String> types, Function<Command, Result> f) {
            return new Config(agent, app, http, onReevaluate, Set.copyOf(types), f, pollWait, localToken);
        }

        public Config withHttp(HttpClient h) {
            return new Config(agent, app, h, onReevaluate, ends, onCommand, pollWait, localToken);
        }

        /**
         * The agent's local application secret, sent as Authorization Bearer on the local paths: an
         * installed agent (-local-token-file) refuses them without it (401). The installer gives it to
         * its samples as a credential file (ZTOP_PEP_LOCAL_TOKEN_FILE).
         */
        public Config withLocalToken(String token) {
            return new Config(agent, app, http, onReevaluate, ends, onCommand, pollWait, token);
        }

        /** Long-poll time in whole seconds (at least 1, the agent keeps at most 8). */
        public Config withPollWait(Duration w) {
            return new Config(agent, app, http, onReevaluate, ends, onCommand, w, localToken);
        }
    }

    private final Client client;
    private final Config cfg;
    private final String base;
    private final HttpClient http;
    private volatile boolean running = true;
    private Thread thread;

    private LocalCommands(Client client, Config cfg) {
        if (cfg.agent() == null || cfg.agent().isEmpty() || cfg.app() == null || cfg.app().isEmpty() || cfg.app().length() > 64) {
            throw new IllegalArgumentException("agent URL and app name (1-64 characters) are required");
        }
        this.client = client;
        this.cfg = cfg;
        this.base = cfg.agent().replaceAll("/+$", "");
        this.http = cfg.http() != null ? cfg.http() : HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
    }

    /** Starts taking commands on a daemon thread; {@link #close} stops and tells the agent. */
    public static LocalCommands start(Client client, Config cfg) {
        LocalCommands l = new LocalCommands(client, cfg);
        l.thread = new Thread(l::run, "ztop-local-commands");
        l.thread.setDaemon(true);
        l.thread.start();
        return l;
    }

    /** Carries out one command as the poller does (for an application that takes commands another way). */
    public static Result handle(Client client, Config cfg, Command c) {
        switch (c.type()) {
            case "reevaluate" -> {
                long rev = c.contextRevision();
                if (rev > 0) {
                    client.noteContextRevision(c.targetType(), c.targetId(), rev);
                }
                int n = client.invalidate(c.targetType(), c.targetId());
                if (cfg.onReevaluate() != null) {
                    cfg.onReevaluate().accept(c);
                }
                return Result.ok("dropped " + n + " cached decisions of " + c.targetType() + "/" + c.targetId(), 0);
            }
            case "revoke_session", "block_subject", "quarantine_device" -> {
                client.invalidate(c.targetType(), c.targetId());
                return cfg.onCommand() == null ? Result.ok("cached decisions dropped", 0) : cfg.onCommand().apply(c);
            }
            default -> {
                return Result.failed("unsupported_capability", "the application does not take " + c.type());
            }
        }
    }

    private void run() {
        List<String> caps = new ArrayList<>(List.of("reevaluate"));
        caps.addAll(cfg.ends());
        long wait = Math.max(1, cfg.pollWait() == null ? 5 : cfg.pollWait().toSeconds());
        URI poll = URI.create(base + "/pep/v1/local/commands?app=" + enc(cfg.app()) + "&caps=" + enc(String.join(",", caps)) + "&wait=" + wait);
        while (running) {
            try {
                HttpResponse<String> res = http.send(req(poll).timeout(Duration.ofSeconds(wait + 5)).GET().build(),
                        HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
                if (res.statusCode() != 200) {
                    Thread.sleep(2000);
                    continue;
                }
                if (Json.parse(res.body()) instanceof Map<?, ?> m && m.get("commands") instanceof List<?> list) {
                    for (Object o : list) {
                        if (o instanceof Map<?, ?> c) {
                            Command cmd = command(c);
                            Result r;
                            try {
                                r = handle(client, cfg, cmd);
                            } catch (RuntimeException e) { // the application's callback failed
                                r = Result.failed("app_failed", e.toString());
                            }
                            answer(cmd.id(), r);
                        }
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (Exception e) {
                // the agent restarts or is not there yet: try again shortly
                try {
                    Thread.sleep(2000);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static Command command(Map<?, ?> c) {
        Map<String, Object> params = c.get("params") instanceof Map<?, ?> p ? (Map<String, Object>) p : Map.of();
        return new Command(str(c.get("command_id")), str(c.get("type")), str(c.get("target_type")), str(c.get("target_id")),
                str(c.get("control_id")), params);
    }

    private static String str(Object o) {
        return o instanceof String s ? s : "";
    }

    private void answer(String id, Result r) throws Exception {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("app", cfg.app());
        m.put("ok", r.ok());
        if (r.errorCode() != null) {
            m.put("error_code", r.errorCode());
        }
        if (r.detail() != null) {
            m.put("detail", r.detail());
        }
        if (r.ended() > 0) {
            m.put("ended", (long) r.ended());
        }
        http.send(req(URI.create(base + "/pep/v1/local/commands/" + enc(id) + "/result")).timeout(Duration.ofSeconds(5))
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(Json.write(m, false), StandardCharsets.UTF_8)).build(),
                HttpResponse.BodyHandlers.discarding());
    }

    /** A request to the agent's local paths, with the local secret when there is one. */
    private HttpRequest.Builder req(URI u) {
        HttpRequest.Builder b = HttpRequest.newBuilder(u);
        if (cfg.localToken() != null && !cfg.localToken().isEmpty()) {
            b.header("Authorization", "Bearer " + cfg.localToken());
        }
        return b;
    }

    /** Stops polling and tells the agent not to wait for this application any more. */
    @Override
    public void close() {
        running = false;
        if (thread != null) {
            thread.interrupt();
        }
        try {
            http.send(req(URI.create(base + "/pep/v1/local/apps/" + enc(cfg.app()))).timeout(Duration.ofSeconds(2)).DELETE().build(),
                    HttpResponse.BodyHandlers.discarding());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            // the agent forgets the application after 30 s anyway
        }
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
