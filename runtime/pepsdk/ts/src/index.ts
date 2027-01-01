// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: TypeScript PEP SDK client with PDP calls, decision cache, failsafe and obligation enforcer.

// PEP SDK for TypeScript (RT-29, 0.9 part): the same contract as the Go SDK (runtime/pepsdk).
//
//  - Client asks the tenant PDP (or a local PEP Agent, same endpoint, KR-6) over AuthZEN 1.0
//    F1 - one request or a batch. mTLS comes from the fetch function the application passes
//    (e.g. undici with the PEP certificate).
//  - Decisions are cached for their ttl; deny and step-up come with ttl 0 and are never kept.
//  - When the PDP cannot answer, the PEP's failsafe applies (Pep.spec.failsafe) exactly as in
//    the PEP Agent: deny, allow (never for C and S resources) or cache.
//  - Enforcer carries out obligations and refuses a permit with an obligation it cannot carry
//    out.
// No dependencies. It moves to k-ztop/sdk when that repository opens.

import type { Events } from "./events.ts";

export type Failsafe = "deny" | "allow" | "cache";

export const DENY_PDP_UNAVAILABLE = "DENY_PDP_UNAVAILABLE";
/** A PDP cut off from the centre, or the local PDP of a network segment, does not decide N2SF C and S resources. */
export const DENY_GRADE_DISCONNECTED = "DENY_GRADE_DISCONNECTED";
/** A permit decided twice on a context that changed meanwhile is not used. */
export const POLICY_CONTEXT_INCOMPLETE = "POLICY_CONTEXT_INCOMPLETE";
/** A permit is kept at most this long (seconds), whatever ttl the PDP gives (policy model v0.2). */
export const MAX_CACHE_TTL = 300;
export const ALLOW_FAILSAFE = "ALLOW_FAILSAFE";
export const DENY_OBLIGATION_UNSUPPORTED = "DENY_OBLIGATION_UNSUPPORTED";

export interface Entity {
  type: string;
  id: string;
  properties?: Record<string, unknown>;
}

export interface Action {
  name: string;
  properties?: Record<string, unknown>;
}

/** One AuthZEN evaluation request; context holds K-ZTOP keys such as session_id, pep_id, time. */
export interface Request {
  subject: Entity;
  resource: Entity;
  action: Action;
  context?: Record<string, unknown>;
}

export interface Obligation {
  type: string;
  params?: Record<string, unknown>;
}

/** The K-ZTOP part of a decision (decision_context.v1); unknown keys are kept. */
export interface DecisionContext {
  decision_id?: string;
  reason_codes?: string[];
  obligations?: Obligation[];
  policy_revision?: string;
  ttl: number;
  decision_token?: string;
  /** Four-state outcome: permit, permit_conditional, pending, deny, error. */
  result?: string;
  /** PCH(PIP) snapshot the decision read (RFC 0001 3.14; only when the PDP reads the policy context). */
  context_snapshot_id?: string;
  /** Context revision of each entity the decision read. */
  context_revisions?: ContextRevision[];
  [key: string]: unknown;
}

/** One entity and the context revision a decision read. */
export interface ContextRevision {
  entity_type: string;
  entity_id: string;
  revision: number;
}

export interface Decision {
  decision: boolean;
  context: DecisionContext;
  /** Where it came from: online (PDP), cache, offline (failsafe). */
  source: "online" | "cache" | "offline";
}

/** A 4xx answer of the PDP: the request is wrong, failsafe does not apply. */
export class ClientError extends Error {
  readonly status: number;
  readonly body: string;
  constructor(status: number, body: string) {
    super(`PDP refused the request (${status}): ${body}`);
    this.status = status;
    this.body = body;
  }
}

export interface Config {
  /** Tenant PDP base URL, or the local PEP Agent. */
  pdp: string;
  /** fetch with the PEP certificate (mTLS); default globalThis.fetch. */
  fetch?: typeof fetch;
  failsafe?: Failsafe;
  /**
   * Base URL of a PDP inside the application's network segment that decides on signed bundles
   * brought to it (ztop-pdp -no-central-link). While the PDP cannot be reached, requests that are
   * not N2SF C or S are decided there (source offline, not cached); C and S are denied. Unset =
   * failsafe only. An application behind a PEP Agent leaves it out: the agent does this (its
   * -local-pdp-url and -segment).
   */
  localPdp?: string;
  /** Per call, default 1000 ms. */
  timeoutMs?: number;
  /** Turns the decision cache off. */
  noCache?: boolean;
  /** Bounds the cache (default 10000). */
  maxEntries?: number;
  /** When set, an enforcement event (F3) for every decision returned. */
  events?: Events;
}

interface Entry {
  d: Decision;
  expires: number;
  keys: [string, string, string];
  /** The request did not say grade O: dropped at once when the PDP is away or cut off (dropGuarded). */
  guarded: boolean;
}

const known = ["decision_id", "reason_codes", "obligations", "policy_revision", "ttl", "decision_token", "result"];

/** A PEP's connection to its PDP. */
export class Client {
  private readonly pdp: string;
  private readonly localPdp: string; // "" = none
  private readonly fetchFn: typeof fetch;
  private failsafeMode: Failsafe;
  private readonly timeoutMs: number;
  private readonly noCache: boolean;
  private readonly maxEntries: number;
  private cache = new Map<string, Entry>();
  private lastRev = "";
  // invalidations per entity: a decision asked before an invalidation of its entities is not
  // cached and a permit is asked again (PCH-T22, late permit)
  private gen = new Map<string, number>();
  private epoch = 0;
  // newest context revision per entity given to noteContextRevision: a decision that read an
  // older one is not cached and a permit is asked again
  private minRev = new Map<string, number>();
  private readonly events?: Events;

  constructor(cfg: Config) {
    this.events = cfg.events;
    if (!cfg.pdp) throw new Error("PDP URL is required");
    const mode = cfg.failsafe ?? "deny";
    if (!["deny", "allow", "cache"].includes(mode)) throw new Error(`failsafe ${mode}: want deny, allow or cache`);
    this.pdp = cfg.pdp.replace(/\/+$/, "");
    this.localPdp = (cfg.localPdp ?? "").replace(/\/+$/, "");
    this.fetchFn = cfg.fetch ?? globalThis.fetch.bind(globalThis);
    this.failsafeMode = mode;
    this.timeoutMs = cfg.timeoutMs ?? 1000;
    this.noCache = cfg.noCache ?? false;
    this.maxEntries = cfg.maxEntries ?? 10000;
  }

  /**
   * Answers one request through the cache, the PDP and the failsafe. It throws only for a
   * request the PDP refused (ClientError); an unavailable PDP gives the failsafe decision.
   */
  async evaluate(req: Request): Promise<Decision> {
    const d = await this.evaluate0(req);
    this.events?.enforced(req, d);
    return d;
  }

  private async evaluate0(req: Request): Promise<Decision> {
    const key = cacheKey(req);
    const hit = this.cached(key);
    if (hit) return hit;
    try {
      const keys = entityKeys(req);
      for (let attempt = 0; ; attempt++) {
        const snap = this.snapshot(keys);
        const d = parseDecision(await this.post("/access/v1/evaluation", req));
        if (!d) break;
        if (snap !== this.snapshot(keys) || this.oldContext(d)) {
          // an invalidate came while the PDP was deciding, or the PDP read a context older than a
          // revision given to noteContextRevision: not cached, a permit asked again
          if (d.decision && attempt === 0) continue;
          return d.decision ? lateDeny(d) : d; // late again: not used (the PDP denies the same way)
        }
        this.remember(key, req, d);
        return d;
      }
    } catch (e) {
      if (e instanceof ClientError) throw e;
    }
    return this.cutOff(req);
  }

  /** Answers a batch (AuthZEN 1.0 7, execute_all) in one call; cached requests are not sent. */
  async evaluations(reqs: Request[]): Promise<Decision[]> {
    const out = await this.evaluations0(reqs);
    if (this.events) reqs.forEach((r, i) => this.events?.enforced(r, out[i]));
    return out;
  }

  private async evaluations0(reqs: Request[]): Promise<Decision[]> {
    const out: Decision[] = new Array(reqs.length);
    const keys = reqs.map(cacheKey);
    const ask: number[] = [];
    reqs.forEach((_, i) => {
      const hit = this.cached(keys[i]);
      if (hit) out[i] = hit;
      else ask.push(i);
    });
    if (ask.length === 0) return out;
    let res: unknown;
    const snaps = ask.map((i) => this.snapshot(entityKeys(reqs[i])));
    try {
      res = await this.post("/access/v1/evaluations", { evaluations: ask.map((i) => reqs[i]) });
    } catch (e) {
      if (e instanceof ClientError) {
        if (e.status !== 404 && e.status !== 405) throw e;
        // A PEP Agent has no batch endpoint: ask one by one.
        for (const i of ask) out[i] = await this.evaluate0(reqs[i]);
        return out;
      }
    }
    const list = (res as { evaluations?: unknown[] } | undefined)?.evaluations;
    const ok = Array.isArray(list) && list.length === ask.length;
    const late: number[] = [];
    const unanswered: number[] = [];
    ask.forEach((i, j) => {
      const d = ok ? parseDecision(list[j]) : undefined;
      if (d && (snaps[j] !== this.snapshot(entityKeys(reqs[i])) || this.oldContext(d))) {
        // late: a permit is asked again on its own, nothing is cached
        out[i] = d;
        if (d.decision) late.push(i);
      } else if (d) {
        this.remember(keys[i], reqs[i], d);
        out[i] = d;
      } else {
        unanswered.push(i);
      }
    });
    for (const i of unanswered) out[i] = await this.cutOff(reqs[i]);
    for (const i of late) out[i] = await this.evaluate0(reqs[i]);
    return out;
  }

  /**
   * Records the newest context revision of an entity, as an F5 reevaluate command names it
   * (params.context_revision, RFC 0001 3.12). Call it before invalidate: a decision whose
   * context_revisions show an older revision of the entity is then not cached, and such a permit
   * is asked once more. An older revision never lowers a newer one.
   */
  noteContextRevision(entityType: string, id: string, rev: number): void {
    if (this.minRev.size > 100000) this.minRev.clear(); // bound memory (then only the generation counters guard)
    const k = `${entityType}/${id}`;
    if (rev > (this.minRev.get(k) ?? 0)) this.minRev.set(k, rev);
  }

  private oldContext(d: Decision): boolean {
    for (const r of d.context.context_revisions ?? []) {
      if (typeof r?.revision !== "number") return true; // unreadable: not trusted to be current
      if (r.revision < (this.minRev.get(`${r.entity_type}/${r.entity_id}`) ?? 0)) return true;
    }
    return false;
  }

  /**
   * Drops cached decisions of an entity: "session", a subject type ("user", "service") or
   * "device" (F5 reevaluate, revoke_session, block_subject, restrict, CAEP). Returns how many.
   */
  invalidate(entityType: string, id: string): number {
    const k = `${entityType}/${id}`;
    if (this.gen.size > 100000) {
      this.gen.clear();
      this.epoch++;
    }
    this.gen.set(k, (this.gen.get(k) ?? 0) + 1);
    let n = 0;
    for (const [ck, e] of this.cache) {
      if (e.keys.includes(k)) {
        this.cache.delete(ck);
        n++;
      }
    }
    return n;
  }

  /** Drops every cached decision (a new policy revision). */
  flush(): void {
    this.epoch++; // decisions being asked now are not cached either
    this.cache.clear();
  }

  /** Changes the failsafe mode (F5 ConfigUpdate). */
  setFailsafe(mode: Failsafe): void {
    if (!["deny", "allow", "cache"].includes(mode)) throw new Error(`failsafe ${mode}`);
    this.failsafeMode = mode;
  }

  private async post(path: string, body: unknown, base: string = this.pdp): Promise<unknown> {
    const res = await this.fetchFn(base + path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const text = await res.text();
    if (res.status >= 500) throw new Error(`PDP error ${res.status}`);
    if (res.status >= 400) throw new ClientError(res.status, text.trim());
    if (res.status !== 200) throw new Error(`PDP answered ${res.status}`);
    return JSON.parse(text);
  }

  private snapshot(keys: [string, string, string]): string {
    return [this.epoch, ...keys.map((k) => (k ? (this.gen.get(k) ?? 0) : 0))].join(",");
  }

  private cached(key: string): Decision | undefined {
    if (this.noCache) return undefined;
    const e = this.cache.get(key);
    if (!e) return undefined;
    if (Date.now() > e.expires) {
      this.cache.delete(key);
      return undefined;
    }
    return { ...e.d, source: "cache" };
  }

  /**
   * Removes the cached permits that are not known to be for grade O resources: the PDP is away or
   * cut off from the centre, and N2SF C and S are not permitted then.
   */
  private dropGuarded(): void {
    for (const [k, e] of this.cache) if (e.guarded) this.cache.delete(k);
  }

  private remember(key: string, req: Request, d: Decision): void {
    if (d.context.reason_codes?.includes(DENY_GRADE_DISCONNECTED)) this.dropGuarded(); // the PDP is cut off from the centre
    if (d.context.policy_revision) this.lastRev = d.context.policy_revision;
    if (this.noCache || !(d.context.ttl > 0)) return;
    if (this.cache.size >= this.maxEntries) {
      const now = Date.now();
      for (const [k, e] of this.cache) if (now > e.expires) this.cache.delete(k);
      if (this.cache.size >= this.maxEntries) return; // full of live entries: ask the PDP rather than grow
    }
    const guarded = req.resource.properties?.["n2sf_grade"] !== "O";
    this.cache.set(key, { d, expires: Date.now() + Math.min(d.context.ttl, MAX_CACHE_TTL) * 1000, keys: entityKeys(req), guarded });
  }

  /**
   * The decision while the PDP cannot be reached. A C or S request gets the failsafe decision,
   * which never permits it. Any other is decided by the local PDP on the bundle it holds when
   * there is one; its answer is not cached, so the PDP decides again once it is back. Without a
   * local PDP, or when it does not answer either: failsafe.
   */
  private async cutOff(req: Request): Promise<Decision> {
    this.dropGuarded();
    const grade = req.resource.properties?.["n2sf_grade"];
    if (!this.localPdp || grade === "C" || grade === "S") return this.failsafe(req);
    try {
      const d = parseDecision(await this.post("/access/v1/evaluation", req, this.localPdp));
      if (d) return { ...d, source: "offline" };
    } catch {
      // the local PDP gave no decision either: failsafe below
    }
    return this.failsafe(req);
  }

  private failsafe(req: Request): Decision {
    const grade = req.resource.properties?.["n2sf_grade"];
    const allow = this.failsafeMode === "allow" && grade !== "C" && grade !== "S";
    return {
      decision: allow,
      source: "offline",
      context: {
        decision_id: uuidv7(),
        reason_codes: [allow ? ALLOW_FAILSAFE : DENY_PDP_UNAVAILABLE],
        policy_revision: this.lastRev || undefined,
        result: allow ? "permit" : "deny",
        ttl: 0,
      },
    };
  }
}

/** The deny for a permit decided twice on a context that changed meanwhile. */
function lateDeny(d: Decision): Decision {
  return {
    decision: false,
    source: d.source,
    context: {
      decision_id: d.context.decision_id,
      reason_codes: [POLICY_CONTEXT_INCOMPLETE],
      policy_revision: d.context.policy_revision,
      result: "deny",
      ttl: 0,
    },
  };
}

function parseDecision(v: unknown): Decision | undefined {
  if (typeof v !== "object" || v === null) return undefined;
  const o = v as { decision?: unknown; context?: unknown };
  if (typeof o.decision !== "boolean") return undefined;
  const cx = (typeof o.context === "object" && o.context !== null ? o.context : {}) as Record<string, unknown>;
  const context: DecisionContext = { ...cx, ttl: typeof cx.ttl === "number" ? cx.ttl : 0 };
  for (const k of known) if (context[k] === undefined) delete context[k];
  return { decision: o.decision, context, source: "online" };
}

/** subject type/id, device/<id>, session/<id> of a request. */
function entityKeys(r: Request): [string, string, string] {
  const k: [string, string, string] = ["", "", ""];
  if (r.subject.type) {
    k[0] = `${r.subject.type}/${r.subject.id}`;
    if (r.subject.type === "device") k[1] = k[0];
  }
  const dev = r.subject.properties?.["device_id"];
  if (typeof dev === "string" && dev) k[1] = `device/${dev}`;
  const sid = r.context?.["session_id"];
  if (typeof sid === "string" && sid) k[2] = `session/${sid}`;
  return k;
}

/** The whole request without context.time, as stable JSON (keys sorted). */
export function cacheKey(r: Request): string {
  const cx = r.context ? Object.fromEntries(Object.entries(r.context).filter(([k]) => k !== "time")) : undefined;
  return stable({ ...r, context: cx });
}

function stable(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(stable).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v)
      .filter((k) => (v as Record<string, unknown>)[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${stable((v as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

/** decision_id of the SDK's own decisions (RFC 9562 UUIDv7). */
function uuidv7(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  let ms = Date.now();
  for (let i = 5; i >= 0; i--) {
    b[i] = ms % 256;
    ms = Math.floor(ms / 256);
  }
  b[6] = (b[6] & 0x0f) | 0x70;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/** Carries out one obligation; a rejection means it could not be carried out (the request is denied). */
export type ObligationHandler = (o: Obligation) => Promise<void> | void;

/**
 * Turns a decision into allow or deny at the PEP: a permit is used only when every obligation
 * has a handler here and the handler succeeds. Types in ignore are skipped.
 */
export class Enforcer {
  readonly handlers: Record<string, ObligationHandler>;
  readonly ignore: string[];
  constructor(handlers: Record<string, ObligationHandler>, ignore: string[] = []) {
    this.handlers = handlers;
    this.ignore = ignore;
  }

  /** Obligation types this enforcer can carry out. */
  handled(): string[] {
    return [...Object.keys(this.handlers), ...this.ignore];
  }

  /** ok false with a reason when a permit was not used; a deny is just ok false. */
  async enforce(d: Decision): Promise<{ ok: boolean; reason?: string }> {
    if (!d.decision) return { ok: false };
    for (const o of d.context.obligations ?? []) {
      if (this.ignore.includes(o.type)) continue;
      const h = Object.hasOwn(this.handlers, o.type) ? this.handlers[o.type] : undefined; // not Object.prototype keys
      if (!h) return { ok: false, reason: `${DENY_OBLIGATION_UNSUPPORTED}: obligation "${o.type}" cannot be carried out here` };
      try {
        await h(o);
      } catch (e) {
        return { ok: false, reason: `${DENY_OBLIGATION_UNSUPPORTED}: obligation "${o.type}": ${String(e)}` };
      }
    }
    return { ok: true };
  }
}

/** The step_up obligation of a deny (acr_values, max_age), if any. */
export function stepUp(d: Decision): Obligation | undefined {
  return d.context.obligations?.find((o) => o.type === "step_up");
}

export * as dtoken from "./dtoken.ts";
export { Events, uuid7, type EventsConfig } from "./events.ts";
export { listen, handleCommand, contextRevision, type Command, type CommandResult, type ListenConfig, type Listener, type CommandCache } from "./local.ts";
