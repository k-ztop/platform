// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: Receives F5 commands from the local PEP Agent: reevaluate drops the target's cached decisions and notes its context revision.

// The local PEP Agent's command path for an application with its own decision cache (the same
// contract as the Go SDK's Client.Listen): long-poll
// GET /pep/v1/local/commands?app=…&caps=reevaluate[,…] on the agent's loopback listener and
// answer POST /pep/v1/local/commands/{id}/result; the agent's F5 ack waits for that answer.
//  - reevaluate: notes params.context_revision (noteContextRevision), drops the target's cached
//    decisions (invalidate), calls onReevaluate and answers ok. A permit read on the old context
//    is then neither served from the cache nor cached when it comes late.
//  - revoke_session, block_subject, quarantine_device (only those named in ends): drops the
//    target's cached decisions and answers what onCommand says.
// An agent that does not hand reevaluate to applications (an older one) simply sends none.

/** The part of Client the command path uses. */
export interface CommandCache {
  noteContextRevision(entityType: string, id: string, rev: number): void;
  invalidate(entityType: string, id: string): number;
}

/** An F5 command as the agent hands it over. */
export interface Command {
  command_id: string;
  /** reevaluate, revoke_session, block_subject, quarantine_device */
  type: string;
  target_type: string;
  target_id: string;
  control_id?: string;
  expires_at?: string;
  params?: Record<string, unknown>;
}

/** The application's answer. */
export interface CommandResult {
  ok: boolean;
  error_code?: string;
  detail?: string;
  ended?: number;
}

export interface ListenConfig {
  /** The agent's loopback base URL, e.g. http://127.0.0.1:8280. */
  agent: string;
  /** The application name (1-64 characters). */
  app: string;
  /** Default globalThis.fetch. */
  fetch?: typeof fetch;
  /** Called after the target's cached decisions were dropped (its context changed). */
  onReevaluate?: (cmd: Command) => void | Promise<void>;
  /** The session-ending commands the application takes; onCommand ends its sessions. */
  ends?: string[];
  onCommand?: (cmd: Command) => CommandResult | Promise<CommandResult>;
  /** Long-poll time in whole seconds (default 5, at least 1; the agent keeps at most 8). */
  waitSeconds?: number;
  /**
   * The agent's local application secret, sent as Authorization Bearer on the local paths: an
   * installed agent (-local-token-file) refuses them without it (401). The installer gives it to
   * its samples as a credential file (ZTOP_PEP_LOCAL_TOKEN_FILE).
   */
  localToken?: string;
}

/** The target's context revision a reevaluate names (params.context_revision), 0 when none. */
export function contextRevision(cmd: Command): number {
  const v = cmd.params?.context_revision;
  return typeof v === "number" ? v : 0;
}

/** Carries out one command as the poller does (for an application that takes commands another way). */
export async function handleCommand(cache: CommandCache, cfg: ListenConfig, cmd: Command): Promise<CommandResult> {
  switch (cmd.type) {
    case "reevaluate": {
      const rev = contextRevision(cmd);
      if (rev > 0) cache.noteContextRevision(cmd.target_type, cmd.target_id, rev);
      const n = cache.invalidate(cmd.target_type, cmd.target_id);
      await cfg.onReevaluate?.(cmd);
      return { ok: true, detail: `dropped ${n} cached decisions of ${cmd.target_type}/${cmd.target_id}` };
    }
    case "revoke_session":
    case "block_subject":
    case "quarantine_device":
      cache.invalidate(cmd.target_type, cmd.target_id);
      return cfg.onCommand ? await cfg.onCommand(cmd) : { ok: true, detail: "cached decisions dropped" };
  }
  return { ok: false, error_code: "unsupported_capability", detail: `the application does not take ${cmd.type}` };
}

/** A running command path; stop() ends it and tells the agent. */
export interface Listener {
  stop(): Promise<void>;
  /** Settles when the poll loop has ended. */
  done: Promise<void>;
}

/** Starts taking commands from the local PEP Agent for the client's cache. */
export function listen(cache: CommandCache, cfg: ListenConfig): Listener {
  if (!cfg.agent || !cfg.app || cfg.app.length > 64) throw new Error("agent URL and app name (1-64 characters) are required");
  const f = cfg.fetch ?? globalThis.fetch.bind(globalThis);
  const base = cfg.agent.replace(/\/+$/, "");
  const wait = Math.max(1, Math.floor(cfg.waitSeconds ?? 5));
  const caps = ["reevaluate", ...(cfg.ends ?? [])].join(",");
  const poll = `${base}/pep/v1/local/commands?app=${encodeURIComponent(cfg.app)}&caps=${encodeURIComponent(caps)}&wait=${wait}`;
  const auth: Record<string, string> = cfg.localToken ? { Authorization: `Bearer ${cfg.localToken}` } : {};
  const stopper = new AbortController();
  const pause = (ms: number) =>
    new Promise<void>((r) => {
      const t = setTimeout(r, ms);
      stopper.signal.addEventListener("abort", () => (clearTimeout(t), r()), { once: true });
    });
  const done = (async () => {
    while (!stopper.signal.aborted) {
      try {
        const res = await f(poll, { headers: auth, signal: AbortSignal.any([stopper.signal, AbortSignal.timeout((wait + 5) * 1000)]) });
        if (res.status !== 200) {
          await res.body?.cancel();
          await pause(2000);
          continue;
        }
        const body = (await res.json()) as { commands?: Command[] };
        for (const cmd of body.commands ?? []) {
          let r: CommandResult;
          try {
            r = await handleCommand(cache, cfg, cmd);
          } catch (e) {
            r = { ok: false, error_code: "app_failed", detail: String(e) };
          }
          const ans = await f(`${base}/pep/v1/local/commands/${encodeURIComponent(cmd.command_id)}/result`, {
            method: "POST",
            headers: { "Content-Type": "application/json", ...auth },
            body: JSON.stringify({ app: cfg.app, ...r }),
            signal: AbortSignal.timeout(5000),
          });
          await ans.body?.cancel();
        }
      } catch {
        if (!stopper.signal.aborted) await pause(2000); // the agent restarts or is not there yet
      }
    }
  })();
  return {
    done,
    async stop() {
      stopper.abort();
      await done;
      try {
        const res = await f(`${base}/pep/v1/local/apps/${encodeURIComponent(cfg.app)}`, { method: "DELETE", headers: auth, signal: AbortSignal.timeout(2000) });
        await res.body?.cancel();
      } catch {
        // the agent forgets the application after 30 s anyway
      }
    },
  };
}
