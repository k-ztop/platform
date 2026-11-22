// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-22
// Purpose: Tests for the enforcement events (F3) the TypeScript SDK sends for the decisions it returns.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { Client, Events, type Request } from "../src/index.ts";

async function server(h: (path: string, body: any, req: IncomingMessage, res: ServerResponse) => void) {
  const srv = createServer((req, res) => {
    let b = "";
    req.on("data", (c) => (b += c));
    req.on("end", () => h(req.url ?? "", b ? JSON.parse(b) : undefined, req, res));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  return { url: `http://127.0.0.1:${(srv.address() as { port: number }).port}`, close: () => srv.close() };
}

const req = (action: string, grade: string, id = "/doc"): Request => ({
  subject: { type: "user", id: "u-1" },
  resource: { type: "web_page", id, properties: { n2sf_grade: grade } },
  action: { name: action },
  context: { session_id: "s-1" },
});

test("an enforcement event for every decision returned (online, cache, deny, failsafe)", async () => {
  let down = false;
  const pdp = await server((_p, body, _q, res) => {
    if (down) {
      res.writeHead(503).end("down");
      return;
    }
    const read = body.action.name === "read";
    res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(read
      ? { decision: true, context: { decision_id: "d-1", ttl: 60, obligations: [{ type: "watermark" }] } }
      : { decision: false, context: { decision_id: "d-2", reason_codes: ["DENY_GRADE"] } }));
  });
  const got: any[] = [];
  let ctype = "";
  const sink = await server((path, body, q, res) => {
    assert.equal(path, "/events/v1");
    ctype = String(q.headers["content-type"]);
    got.push(...body);
    res.writeHead(200).end();
  });
  try {
    const events = new Events({ url: sink.url, tenant: "default", pepId: "pep-app-1" });
    const c = new Client({ pdp: pdp.url, events });
    await c.evaluate(req("read", "S"));
    await c.evaluate(req("read", "S"));
    await c.evaluate(req("write", "O"));
    down = true;
    await c.evaluate(req("write", "O", "/doc2"));
    await events.flush();
    events.close();
    assert.equal(ctype, "application/cloudevents-batch+json");
    assert.equal(got.length, 4);
    const want = [["online", "allow"], ["cache", "allow"], ["online", "deny"], ["offline", "deny"]];
    got.forEach((e, i) => {
      assert.equal(e.type, "kr.ztop.enforcement.v1");
      assert.equal(e.pepid, "pep-app-1");
      assert.equal(e.data.mode, want[i][0]);
      assert.equal(e.data.outcome, want[i][1]);
      assert.equal(e.data.result, "enforced");
      assert.match(e.id, /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    });
    assert.equal(got[0].decisionid, "d-1");
    assert.equal(got[0].sessionid, "s-1");
    assert.equal(got[0].data.n2sf_grade, "S");
    assert.deepEqual(got[0].data.obligations_applied, ["watermark"]);
    assert.deepEqual(got[2].data.reason_codes, ["DENY_GRADE"]);
    assert.equal(events.dropped, 0);

    // through the local PEP Agent (it reports what the PDP answered): only the SDK's own
    got.length = 0;
    down = false;
    const skip = new Events({ url: sink.url, tenant: "default", pepId: "p", skipOnline: true });
    const c2 = new Client({ pdp: pdp.url, events: skip });
    await c2.evaluate(req("read", "O"));
    await c2.evaluate(req("read", "O"));
    await skip.flush();
    skip.close();
    assert.equal(got.length, 1);
    assert.equal(got[0].data.mode, "cache");
    assert.throws(() => new Events({ url: sink.url, tenant: "", pepId: "p" }));
  } finally {
    pdp.close();
    sink.close();
  }
});
