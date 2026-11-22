// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-22
// Purpose: Sends enforcement events (F3) for the decisions an application PEP used, in the background (same contract as the Go SDK).

import type { Decision, Request } from "./index.ts";

/** Where and as whom the events go. */
export interface EventsConfig {
  /** The tenant's ztop-events base URL, e.g. https://127.0.0.1:8183. */
  url: string;
  tenant: string;
  /** The registered PEP id (pepid). */
  pepId: string;
  /** pep.v1 PepType, default app. */
  pepType?: string;
  /** fetch with the PEP certificate (mTLS); default globalThis.fetch. */
  fetch?: typeof fetch;
  /** Leave out decisions the PDP answered (the PDP is the local PEP Agent, which reports those). */
  skipOnline?: boolean;
}

/**
 * Sends kr.ztop.enforcement.v1 (F3, RT-17) for every decision the application got from
 * Client.evaluate or Client.evaluations - mode online (the PDP answered), cache or offline
 * (failsafe), like the PEP Agent's events. Batches go to ztop-events (POST <url>/events/v1,
 * application/cloudevents-batch+json) every second or every 100 events; a full queue or three
 * failed tries drop events (dropped), the application is never slowed down. For an application
 * that asks the tenant PDP directly. (안)
 */
export class Events {
  private readonly cfg: Required<Omit<EventsConfig, "fetch">>;
  private readonly fetchFn: typeof fetch;
  private readonly url: string;
  private queue: Record<string, unknown>[] = [];
  private seq = 0;
  private sending: Promise<void> = Promise.resolve();
  private timer: ReturnType<typeof setInterval>;
  /** Events that were not delivered. */
  dropped = 0;

  constructor(cfg: EventsConfig) {
    if (!cfg.url || !cfg.tenant || !cfg.pepId) throw new Error("events: url, tenant and pepId are required");
    this.cfg = { url: cfg.url, tenant: cfg.tenant, pepId: cfg.pepId, pepType: cfg.pepType || "app", skipOnline: cfg.skipOnline ?? false };
    this.fetchFn = cfg.fetch ?? globalThis.fetch.bind(globalThis);
    this.url = cfg.url.replace(/\/+$/, "") + "/events/v1";
    this.timer = setInterval(() => void this.flush(), 1000);
    (this.timer as unknown as { unref?: () => void }).unref?.(); // Node: never keeps the process alive
  }

  /** Queues the event of one decision; never blocks. */
  enforced(req: Request, d: Decision): void {
    if (d.source === "online" && this.cfg.skipOnline) return;
    if (this.queue.length >= 4096) {
      this.dropped++;
      return;
    }
    const allow = d.decision;
    const data: Record<string, unknown> = {
      tenant_id: this.cfg.tenant,
      actor: { type: req.subject.type, id: req.subject.id },
      target: { type: req.resource.type, id: req.resource.id },
      action: req.action.name,
      outcome: allow ? "allow" : "deny",
      reason_codes: [...(d.context.reason_codes ?? [])],
      severity: allow ? "info" : "low",
      pep_type: this.cfg.pepType,
      obligations_applied: allow ? (d.context.obligations ?? []).map((o) => o.type) : [],
      result: "enforced",
      mode: d.source ?? "online",
    };
    const g = req.resource.properties?.["n2sf_grade"];
    if (g === "O" || g === "S" || g === "C") data.n2sf_grade = g;
    const ev: Record<string, unknown> = {
      specversion: "1.0",
      id: uuid7(),
      source: `/ztop/${this.cfg.tenant}/pep-sdk/${this.cfg.pepId}`,
      type: "kr.ztop.enforcement.v1",
      time: new Date().toISOString(),
      datacontenttype: "application/json",
      dataschema: "https://github.com/k-ztop/spec/blob/main/events/enforcement.v1.schema.json",
      tenantid: this.cfg.tenant,
      sequence: String(++this.seq).padStart(20, "0"),
      data,
      pepid: this.cfg.pepId,
      subject: req.resource.id,
    };
    if (d.context.decision_id) ev.decisionid = d.context.decision_id;
    const sid = req.context?.["session_id"];
    if (typeof sid === "string" && sid) ev.sessionid = sid;
    this.queue.push(ev);
    if (this.queue.length >= 100) void this.flush();
  }

  /** Sends what is queued now and waits for it, e.g. before the application exits. */
  flush(): Promise<void> {
    const batch = this.queue.splice(0, this.queue.length);
    this.sending = this.sending.then(() => (batch.length ? this.send(batch) : undefined));
    return this.sending;
  }

  /** Stops the timer (the queue is kept; call flush first to send it). */
  close(): void {
    clearInterval(this.timer);
  }

  private async send(batch: Record<string, unknown>[]): Promise<void> {
    const body = JSON.stringify(batch);
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const res = await this.fetchFn(this.url, {
          method: "POST",
          headers: { "Content-Type": "application/cloudevents-batch+json" },
          body,
          signal: AbortSignal.timeout(5000),
        });
        await res.arrayBuffer().catch(() => undefined);
        if (res.status === 200) return;
      } catch {
        // try again below
      }
      await new Promise((r) => setTimeout(r, (attempt + 1) * 200));
    }
    this.dropped += batch.length;
  }
}

/** A UUIDv7 (D35): 48-bit milliseconds, version and variant, random rest. */
export function uuid7(): string {
  const b = new Uint8Array(16);
  globalThis.crypto.getRandomValues(b);
  let ms = Date.now();
  for (let i = 5; i >= 0; i--) {
    b[i] = ms % 256;
    ms = Math.floor(ms / 256);
  }
  b[6] = (b[6] & 0x0f) | 0x70;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
