// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Tests for decision token verification in the TypeScript PEP SDK.

import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, createHash, constants, type KeyObject } from "node:crypto";
import { createServer } from "node:http";
import { verify, Rejected, JWKSSource, TYPE, certThumbprint, type Expect, type KeySource, type JWKS } from "../src/dtoken.ts";

const now = new Date(Date.UTC(2026, 9, 18, 9, 0, 0));
const t = Math.floor(now.getTime() / 1000);
const b64 = (b: Buffer | string) => Buffer.from(b).toString("base64url");

type Alg = "ES256" | "EdDSA" | "RS256" | "PS256";
function keyPair(alg: Alg, kid: string) {
  const kp =
    alg === "ES256" ? generateKeyPairSync("ec", { namedCurve: "P-256" }) : alg === "EdDSA" ? generateKeyPairSync("ed25519") : generateKeyPairSync("rsa", { modulusLength: 2048 });
  const jwk = { ...(kp.publicKey.export({ format: "jwk" }) as Record<string, unknown>), kid, alg };
  return { alg, kid, priv: kp.privateKey as KeyObject, jwk };
}

function signTok(k: ReturnType<typeof keyPair>, typ: string, claims: Record<string, unknown>) {
  const signed = `${b64(JSON.stringify({ alg: k.alg, kid: k.kid, typ }))}.${b64(JSON.stringify(claims))}`;
  const data = Buffer.from(signed);
  const sig =
    k.alg === "ES256"
      ? sign("sha256", data, { key: k.priv, dsaEncoding: "ieee-p1363" })
      : k.alg === "EdDSA"
        ? sign(null, data, k.priv)
        : k.alg === "PS256"
          ? sign("sha256", data, { key: k.priv, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 })
          : sign("sha256", data, k.priv);
  return `${signed}.${b64(sig)}`;
}

const claims = (): Record<string, unknown> => ({
  iss: "https://default.example.test/pdp", sub: "u-1", ztop_idp: "https://idp.example.test", sid: "s-1", aud: "/doc",
  ztop_res: { type: "web_page", id: "/doc" }, ztop_act: "read", acr: "loa2", amr: ["pwd", "otp"], auth_time: t - 100,
  decision_id: "0192f000-0000-7000-8000-000000000001", policy_rev: "default:base@3", rev_gen: 4, obl: ["watermark"],
  iat: t - 10, nbf: t - 10, exp: t + 290, jti: "0192f000-0000-7000-8000-0000000000aa", cnf: { "x5t#S256": "thumb" },
});
const expect = (): Expect => ({
  issuer: "https://default.example.test/pdp", audience: "/doc", subject: "u-1", subjectIdp: "https://idp.example.test",
  session: "s-1", resType: "web_page", resId: "/doc", action: "read", certThumb: "thumb", policyRev: "default:base@3",
  revGen: 4, handled: ["watermark"], now,
});
const fixed = (...ks: ReturnType<typeof keyPair>[]): KeySource => ({ keys: async () => ({ keys: ks.map((k) => k.jwk) }) as JWKS });

test("profile: valid token, obligations with params", async () => {
  const k = keyPair("ES256", "k1");
  const c = claims();
  c.ztop_obl = [{ type: "watermark", params: { text: "kim" } }];
  const got = await verify(signTok(k, TYPE, c), fixed(k), expect());
  assert.equal(got.ztop_obl?.[0].params?.text, "kim");
});

test("profile: every mismatch is rejected", async () => {
  const k = keyPair("ES256", "k1");
  const bad: Record<string, (e: Expect, c: Record<string, unknown>) => void> = {
    "other resource": (e) => { e.audience = "/other"; e.resId = "/other"; },
    "other action": (e) => { e.action = "write"; },
    "other subject": (e) => { e.subject = "u-2"; },
    "other session": (e) => { e.session = "s-2"; },
    "other certificate": (e) => { e.certThumb = "other"; },
    expired: (e) => { e.now = new Date(now.getTime() + 3600e3); },
    "newer policy": (e) => { e.policyRev = "default:base@4"; },
    "newer revocations": (e) => { e.revGen = 5; },
    "revoked jti": (e) => { e.revoked = (j) => j === "0192f000-0000-7000-8000-0000000000aa"; },
    "unhandled duty": (e) => { e.handled = []; },
    "auth too old": (e) => { e.maxAuthAgeSec = 60; },
    "no auth_time": (e, c) => { e.maxAuthAgeSec = 3600; delete c.auth_time; },
    "other issuer": (e) => { e.issuer = "https://other.example.test/pdp"; },
    "other idp": (e) => { e.subjectIdp = "https://evil.example.test"; },
    "not yet valid": (e) => { e.now = new Date(now.getTime() - 3600e3); },
    "other policy set": (e) => { e.policyRev = "default:other@1"; },
    "tampered audience": (_e, c) => { c.aud = "/other"; },
    "session-less token": (_e, c) => { delete c.sid; },
  };
  for (const [name, f] of Object.entries(bad)) {
    const e = expect();
    const c = claims();
    f(e, c);
    await assert.rejects(verify(signTok(k, TYPE, c), fixed(k), e), Rejected, name);
  }
  await assert.rejects(verify(signTok(k, "JWT", claims()), fixed(k), expect()), Rejected, "typ JWT");
  const forged = keyPair("ES256", "k1");
  await assert.rejects(verify(signTok(forged, TYPE, claims()), fixed(k), expect()), Rejected, "another key, same kid");
  const parts = signTok(k, TYPE, claims()).split(".");
  const none = `${b64(JSON.stringify({ alg: "none", kid: "k1", typ: TYPE }))}.${parts[1]}.`;
  await assert.rejects(verify(none, fixed(k), expect()), Rejected, "alg none");
  const hs = `${b64(JSON.stringify({ alg: "HS256", kid: "k1", typ: TYPE }))}.${parts[1]}.${parts[2]}`;
  await assert.rejects(verify(hs, { keys: async () => ({ keys: [{ kty: "oct", kid: "k1", k: "c2VjcmV0" }] }) }, expect()), Rejected, "HMAC");
});

test("EdDSA, RS256 and PS256 keys", async () => {
  for (const alg of ["EdDSA", "RS256", "PS256"] as const) {
    const k = keyPair(alg, `k-${alg}`);
    await verify(signTok(k, TYPE, claims()), fixed(k), expect());
  }
});

test("JWKS source: a rotated key refreshes once", async () => {
  let cur = keyPair("ES256", "k1");
  let fetches = 0;
  const srv = createServer((_req, res) => {
    fetches++;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ keys: [cur.jwk] }));
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const src = new JWKSSource(`http://127.0.0.1:${(srv.address() as { port: number }).port}/jwks.json`, undefined, 0);
  await verify(signTok(cur, TYPE, claims()), src, expect());
  cur = keyPair("ES256", "k2");
  const before = fetches;
  await verify(signTok(cur, TYPE, claims()), src, expect());
  assert.equal(fetches, before + 1);
  srv.close();
});

test("certificate thumbprint", async () => {
  const der = Buffer.from("not really a certificate");
  const want = createHash("sha256").update(der).digest("base64url");
  assert.equal(await certThumbprint(new Uint8Array(der)), want);
  const pem = `-----BEGIN CERTIFICATE-----\n${der.toString("base64")}\n-----END CERTIFICATE-----\n`;
  assert.equal(await certThumbprint(pem), want);
});
