// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-21
// Purpose: Tests of listen against a fake local PEP Agent: reevaluate drops the cache and blocks permits read on an older context.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { Client, POLICY_CONTEXT_INCOMPLETE, listen, contextRevision, type Command, type Request } from "../src/index.ts";

async function server(h: (req: IncomingMessage, body: string, res: ServerResponse) => void): Promise<{ url: string; close: () => void }> {
  const srv = createServer((req, res) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => h(req, b, res));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${(srv.address() as { port: number }).port}`, close: () => srv.close() };
}

const req: Request = {
  subject: { type: "user", id: "u-1", properties: { device_id: "d-1" } },
  resource: { type: "web_page", id: "/doc", properties: { n2sf_grade: "S" } },
  action: { name: "read" },
  context: { session_id: "s-1" },
};

test("reevaluate from the local agent drops the cache and the old context", async () => {
  let risk = 0;
  let calls = 0;
  const pdp = await server((_req, _b, res) => {
    calls++;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify(
        risk === 2
          ? { decision: false, context: { decision_id: "d-3", ttl: 0, reason_codes: ["DENY_RISK"] } }
          : { decision: true, context: { decision_id: "d-1", ttl: 300, context_revisions: [{ entity_type: "user", entity_id: "u-1", revision: 4 }] } },
      ),
    );
  });
  const queue: Command[] = [];
  const answers: Record<string, unknown>[] = [];
  let caps = "";
  let left = false;
  const agent = await server((r, b, res) => {
    const u = new URL(r.url ?? "", "http://x");
    if (r.method === "GET" && u.pathname === "/pep/v1/local/commands") {
      caps = u.searchParams.get("caps") ?? "";
      const out = queue.splice(0);
      setTimeout(() => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ commands: out }));
      }, out.length ? 0 : 50);
      return;
    }
    if (r.method === "POST") answers.push(JSON.parse(b));
    if (r.method === "DELETE") left = true;
    res.writeHead(204);
    res.end();
  });
  const until = async (ok: () => boolean) => {
    for (let i = 0; i < 100 && !ok(); i++) await new Promise((r) => setTimeout(r, 50));
    assert.ok(ok(), "timed out");
  };
  try {
    const c = new Client({ pdp: pdp.url });
    const got: Command[] = [];
    const l = listen(c, { agent: agent.url, app: "sdk-app", waitSeconds: 1, onReevaluate: (cmd) => void got.push(cmd) });
    assert.equal((await c.evaluate(req)).source, "online");
    assert.equal((await c.evaluate(req)).source, "cache");

    risk = 1; // the PDP has not caught up with revision 5 yet
    queue.push({ command_id: "c-1", type: "reevaluate", target_type: "user", target_id: "u-1", params: { context_revision: 5 } });
    await until(() => answers.length === 1);
    assert.equal(answers[0].ok, true);
    assert.equal(answers[0].app, "sdk-app");
    assert.match(String(answers[0].detail), /dropped 1/);
    assert.equal(contextRevision(got[0]), 5);

    calls = 0;
    const late = await c.evaluate(req);
    assert.equal(late.decision, false);
    assert.ok(late.context.reason_codes?.includes(POLICY_CONTEXT_INCOMPLETE));
    assert.equal(calls, 2);
    risk = 2;
    const d = await c.evaluate(req);
    assert.equal(d.decision, false);
    assert.equal(d.source, "online");
    assert.deepEqual(d.context.reason_codes, ["DENY_RISK"]);
    assert.equal(caps, "reevaluate");

    queue.push({ command_id: "c-2", type: "wipe_device", target_type: "device", target_id: "d-1" });
    await until(() => answers.length === 2);
    assert.equal(answers[1].ok, false);
    assert.equal(answers[1].error_code, "unsupported_capability");

    await l.stop();
    assert.ok(left, "stop leaves the agent");
  } finally {
    pdp.close();
    agent.close();
  }
});

test("session commands go to onCommand when named in ends", async () => {
  const c = new Client({ pdp: "http://127.0.0.1:9" });
  const queue: Command[] = [{ command_id: "c-1", type: "revoke_session", target_type: "session", target_id: "s-1" }];
  const answers: Record<string, unknown>[] = [];
  let caps = "";
  const agent = await server((r, b, res) => {
    const u = new URL(r.url ?? "", "http://x");
    if (r.method === "GET") {
      caps = u.searchParams.get("caps") ?? "";
      const out = queue.splice(0);
      setTimeout(() => res.end(JSON.stringify({ commands: out })), out.length ? 0 : 50);
      return;
    }
    if (r.method === "POST") answers.push(JSON.parse(b));
    res.writeHead(204);
    res.end();
  });
  try {
    const l = listen(c, { agent: agent.url, app: "app", waitSeconds: 1, ends: ["revoke_session"], onCommand: () => ({ ok: true, ended: 2 }) });
    for (let i = 0; i < 100 && answers.length === 0; i++) await new Promise((r) => setTimeout(r, 50));
    await l.stop();
    assert.deepEqual(answers[0], { app: "app", ok: true, ended: 2 });
    assert.equal(caps, "reevaluate,revoke_session");
  } finally {
    agent.close();
  }
});
