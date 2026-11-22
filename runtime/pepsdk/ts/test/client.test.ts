// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Tests for the TypeScript PEP SDK client against a fake PDP server.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { Client, ClientError, Enforcer, stepUp, cacheKey, type Request } from "../src/index.ts";

type Handler = (path: string, body: any, res: ServerResponse) => void;

async function pdp(h: Handler): Promise<{ url: string; calls: () => number; close: () => void }> {
  let n = 0;
  const srv = createServer((req: IncomingMessage, res: ServerResponse) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => {
      n++;
      h(req.url ?? "", b ? JSON.parse(b) : undefined, res);
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const port = (srv.address() as { port: number }).port;
  return { url: `http://127.0.0.1:${port}/pdp`, calls: () => n, close: () => srv.close() };
}

function json(res: ServerResponse, status: number, v: unknown) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(v));
}

const req = (sub: string, grade = "O", sid = "s-1"): Request => ({
  subject: { type: "user", id: sub, properties: { device_id: "d-1" } },
  resource: { type: "web_page", id: "/doc", properties: { n2sf_grade: grade } },
  action: { name: "read" },
  context: { session_id: sid, time: new Date().toISOString() },
});

test("evaluate, cache by ttl, invalidate", async () => {
  const s = await pdp((path, body, res) => {
    assert.equal(path, "/pdp/access/v1/evaluation");
    json(res, 200, { decision: true, context: { decision_id: "x", ttl: body.subject.id === "u-0" ? 0 : 60, policy_revision: "r1", extra_key: 1 } });
  });
  const c = new Client({ pdp: s.url });
  const d = await c.evaluate(req("u-1"));
  assert.equal(d.decision, true);
  assert.equal(d.source, "online");
  assert.equal(d.context.extra_key, 1);
  assert.equal((await c.evaluate(req("u-1"))).source, "cache"); // context.time is not in the key
  assert.equal(s.calls(), 1);
  assert.equal(c.invalidate("session", "s-1"), 1);
  assert.equal((await c.evaluate(req("u-1"))).source, "online");
  assert.equal(c.invalidate("device", "d-1"), 1);
  await c.evaluate(req("u-0")); // ttl 0: never cached
  assert.equal((await c.evaluate(req("u-0"))).source, "online");
  s.close();
});

test("failsafe: deny, allow except C and S, cache", async () => {
  const s = await pdp((_p, _b, res) => json(res, 503, {}));
  const deny = await new Client({ pdp: s.url }).evaluate(req("u-1"));
  assert.deepEqual([deny.decision, deny.source, deny.context.reason_codes], [false, "offline", ["DENY_PDP_UNAVAILABLE"]]);
  const allow = new Client({ pdp: s.url, failsafe: "allow" });
  assert.equal((await allow.evaluate(req("u-1"))).context.reason_codes?.[0], "ALLOW_FAILSAFE");
  assert.equal((await allow.evaluate(req("u-1", "S"))).decision, false);
  const down = new Client({ pdp: "http://127.0.0.1:1/pdp", failsafe: "cache", timeoutMs: 300 });
  assert.equal((await down.evaluate(req("u-1"))).decision, false);
  s.close();
});

test("4xx is an error, not failsafe", async () => {
  const s = await pdp((_p, _b, res) => json(res, 400, { title: "bad" }));
  await assert.rejects(new Client({ pdp: s.url }).evaluate(req("u-1")), (e) => e instanceof ClientError && e.status === 400);
  s.close();
});

test("evaluations: batch, and one by one at a PEP Agent", async () => {
  const s = await pdp((path, body, res) => {
    if (path.endsWith("/evaluations")) {
      json(res, 200, { evaluations: body.evaluations.map((e: any) => ({ decision: e.subject.id !== "u-2", context: { ttl: 0 } })) });
    } else json(res, 200, { decision: true, context: { ttl: 0 } });
  });
  const out = await new Client({ pdp: s.url }).evaluations([req("u-1"), req("u-2")]);
  assert.deepEqual(out.map((d) => d.decision), [true, false]);
  s.close();
  const agent = await pdp((path, _b, res) => (path.endsWith("/evaluations") ? json(res, 404, {}) : json(res, 200, { decision: true, context: { ttl: 0 } })));
  const out2 = await new Client({ pdp: agent.url }).evaluations([req("u-1"), req("u-2")]);
  assert.deepEqual(out2.map((d) => d.decision), [true, true]);
  agent.close();
});

test("enforcer and step-up", async () => {
  const e = new Enforcer({ watermark: () => {} }, ["notify"]);
  const permit = (types: string[]) => ({ decision: true, source: "online" as const, context: { ttl: 0, obligations: types.map((type) => ({ type })) } });
  assert.deepEqual(await e.enforce(permit(["watermark", "notify"])), { ok: true });
  assert.equal((await e.enforce(permit(["record_session"]))).ok, false);
  const failing = new Enforcer({ watermark: () => { throw new Error("no"); } });
  assert.match((await failing.enforce(permit(["watermark"]))).reason ?? "", /DENY_OBLIGATION_UNSUPPORTED/);
  const deny = { decision: false, source: "online" as const, context: { ttl: 0, obligations: [{ type: "step_up", params: { acr_values: "loa3" } }] } };
  assert.equal((await e.enforce(deny)).ok, false);
  assert.equal(stepUp(deny)?.params?.acr_values, "loa3");
  assert.equal(cacheKey({ ...req("u-1"), context: { b: 1, a: 2 } }), cacheKey({ ...req("u-1"), context: { a: 2, b: 1 } }));
});

test("a permit decided while an invalidate came is asked again (PCH-T22)", async () => {
  let c: Client;
  let n = 0;
  const s = await pdp((_path, _body, res) => {
    if (++n === 1) {
      c.invalidate("user", "u-1");
      json(res, 200, { decision: true, context: { decision_id: "d-1", ttl: 300 } });
      return;
    }
    json(res, 200, { decision: false, context: { decision_id: "d-2", reason_codes: ["DENY_RISK"] } });
  });
  try {
    c = new Client({ pdp: s.url });
    const d = await c.evaluate(req("u-1", "S"));
    assert.equal(d.decision, false);
    assert.equal(n, 2);
    await c.evaluate(req("u-1", "S"));
    assert.equal(n, 3, "nothing cached across the invalidate");
  } finally {
    s.close();
  }
});

test("a permit read on a context older than a noted revision is asked again, not cached (PCH-T22)", async () => {
  let n = 0;
  let rev = 4;
  const s = await pdp((_path, _body, res) => {
    n++;
    json(res, 200, {
      decision: true,
      context: { decision_id: "d-1", ttl: 300, context_revisions: [{ entity_type: "user", entity_id: "u-1", revision: rev }] },
    });
  });
  try {
    const c = new Client({ pdp: s.url });
    await c.evaluate(req("u-1", "S"));
    assert.equal(n, 1);
    c.noteContextRevision("user", "u-1", 5);
    c.invalidate("user", "u-1");
    n = 0;
    await c.evaluate(req("u-1", "S"));
    assert.equal(n, 2, "old revision asked again");
    await c.evaluate(req("u-1", "S"));
    assert.equal(n, 4, "old revision not cached");
    rev = 5;
    n = 0;
    await c.evaluate(req("u-1", "S"));
    await c.evaluate(req("u-1", "S"));
    assert.equal(n, 1, "current revision cached");
  } finally {
    s.close();
  }
});

test("a permit late twice is denied (PCH-T22)", async () => {
  let c: Client;
  const p = await pdp((_path, _b, res) => {
    c.invalidate("user", "u-1");
    json(res, 200, { decision: true, context: { decision_id: "d-1", ttl: 300 } });
  });
  try {
    c = new Client({ pdp: p.url });
    const d = await c.evaluate(req("u-1", "S"));
    assert.equal(d.decision, false);
    assert.deepEqual(d.context.reason_codes, ["POLICY_CONTEXT_INCOMPLETE"]);
    assert.equal(p.calls(), 2);
  } finally {
    p.close();
  }
});

test("a late permit in a batch is asked again on its own (PCH-T22)", async () => {
  let c: Client;
  let singles = 0;
  const p = await pdp((path, _b, res) => {
    if (path.endsWith("/evaluations")) {
      c.invalidate("user", "u-1");
      json(res, 200, { evaluations: [{ decision: true, context: { decision_id: "d-1", ttl: 300 } }, { decision: true, context: { decision_id: "d-2", ttl: 300 } }] });
      return;
    }
    singles++;
    json(res, 200, { decision: false, context: { decision_id: "d-3", reason_codes: ["DENY_RISK"] } });
  });
  try {
    c = new Client({ pdp: p.url });
    const out = await c.evaluations([req("u-1"), req("u-2")]);
    assert.equal(out[0].decision, false);
    assert.equal(out[1].decision, true);
    assert.equal(singles, 1);
  } finally {
    p.close();
  }
});

test("Object.prototype keys are not obligation handlers (PCH-T25)", async () => {
  const e = new Enforcer({});
  const r = await e.enforce({ decision: true, source: "online", context: { ttl: 0, obligations: [{ type: "constructor" }, { type: "toString" }] } } as any);
  assert.equal(r.ok, false);
});
