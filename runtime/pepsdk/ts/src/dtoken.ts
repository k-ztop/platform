// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Decision token verification for the TypeScript PEP SDK using Web Crypto.

// Decision token verification (D21, RT-02), the same profile as the Go SDK (runtime/pepsdk/
// dtoken): a PEP or protected resource may skip the F1 call only when every check passes; a
// valid signature alone is never enough. Any failure means "ask the PDP again", never "deny".
// Only asymmetric algorithms (ES256, ES384, EdDSA, RS256, PS256); none and HMAC are refused.
// Web Crypto (globalThis.crypto.subtle): Node.js 20+ and browsers.

/** JOSE typ of a decision token. */
export const TYPE = "ztop-dt+jwt";

const ALLOWED = new Set(["ES256", "ES384", "EdDSA", "RS256", "PS256"]);

export interface JWK {
  kty: string;
  kid?: string;
  alg?: string;
  use?: string;
  crv?: string;
  x?: string;
  y?: string;
  n?: string;
  e?: string;
  k?: string;
}

export interface JWKS {
  keys: JWK[];
}

/** What the receiver knows about the request in front of it; every set field must match. */
export interface Expect {
  issuer: string; // tenant PDP, https://<tenant>.<server>/pdp
  audience: string; // the protected resource (KR-5: resource.id)
  subject: string;
  subjectIdp?: string; // ztop_idp; undefined = not checked
  session?: string; // sid; "" or undefined = the request has no session
  resType: string;
  resId: string;
  action: string;
  certThumb: string; // x5t#S256 of the presenter's mTLS certificate (cnf, RFC 8705)
  policyRev?: string; // newest policy revision the receiver knows; undefined = not checked
  revGen?: number; // newest revocation generation the receiver holds
  revoked?: (jti: string) => boolean;
  handled?: string[]; // obligation types the receiver can carry out
  maxAuthAgeSec?: number; // when the receiver asked for max_age (step-up)
  now?: Date;
  skewSec?: number; // default 30
}

export interface Obligation {
  type: string;
  params?: Record<string, unknown>;
}

/** Claims the profile reads (decision_token_claims.v1); ztop_obl carries obligations with params (KR-24). */
export interface Claims {
  iss: string;
  sub: string;
  ztop_idp?: string;
  sid?: string;
  aud: string;
  ztop_res: { type: string; id: string };
  ztop_act: string;
  acr?: string;
  amr?: string[];
  auth_time?: number;
  decision_id?: string;
  policy_rev?: string;
  rev_gen?: number;
  obl?: string[];
  ztop_obl?: Obligation[];
  iat?: number;
  nbf?: number;
  exp: number;
  jti?: string;
  cnf?: { "x5t#S256"?: string };
  [key: string]: unknown;
}

/** Why a token cannot be used: the receiver asks the PDP again. */
export class Rejected extends Error {
  readonly reason: string;
  constructor(reason: string) {
    super(`decision token not usable: ${reason}`);
    this.reason = reason;
  }
}

/** Gives the verification keys of the tenant PDP; refresh asks for a fresh copy (unknown kid). */
export interface KeySource {
  keys(kid: string, refresh: boolean): Promise<JWKS>;
}

/** Reads the tenant JWKS (GET <issuer base>/.well-known/jwks.json, D66) and caches it. */
export class JWKSSource implements KeySource {
  private set: JWKS | undefined;
  private fetched = 0;
  private readonly url: string;
  private readonly fetchFn: typeof fetch;
  private readonly minRefreshMs: number;

  constructor(url: string, fetchFn?: typeof fetch, minRefreshMs = 10000) {
    this.url = url;
    this.fetchFn = fetchFn ?? globalThis.fetch.bind(globalThis);
    this.minRefreshMs = minRefreshMs;
  }

  async keys(_kid: string, refresh: boolean): Promise<JWKS> {
    if (this.set && (!refresh || Date.now() - this.fetched < this.minRefreshMs)) return this.set;
    let res: Response;
    try {
      res = await this.fetchFn(this.url, { signal: AbortSignal.timeout(10000) });
    } catch (e) {
      if (this.set) return this.set;
      throw e;
    }
    if (res.status !== 200) throw new Error(`JWKS status ${res.status}`);
    const set = (await res.json()) as JWKS;
    if (!Array.isArray(set.keys)) throw new Error("not a JWKS");
    if (set.keys.some((k) => k.k !== undefined || k.kty === "oct")) throw new Error("JWKS holds a symmetric key");
    this.set = set;
    this.fetched = Date.now();
    return set;
  }
}

/** base64url (no padding) to bytes. */
export function b64u(s: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Rejected("bad base64url");
  const t = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(t + "=".repeat((4 - (t.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** x5t#S256 of a certificate (DER bytes or PEM text): base64url SHA-256 of the DER. */
export async function certThumbprint(cert: Uint8Array<ArrayBuffer> | string): Promise<string> {
  const der = typeof cert === "string" ? b64u(cert.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")) : cert;
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", der));
  return btoa(String.fromCharCode(...h)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

interface Parsed {
  header: Record<string, unknown>;
  payload: string;
  signed: Uint8Array<ArrayBuffer>;
  sig: Uint8Array<ArrayBuffer>;
}

function parse(token: string): Parsed {
  const p = token.split(".");
  if (p.length !== 3) throw new Rejected("not a compact JWS (3 parts)");
  try {
    const dec = new TextDecoder();
    return {
      header: JSON.parse(dec.decode(b64u(p[0]))) as Record<string, unknown>,
      payload: dec.decode(b64u(p[1])),
      signed: new TextEncoder().encode(`${p[0]}.${p[1]}`),
      sig: b64u(p[2]),
    };
  } catch {
    throw new Rejected("malformed JWS");
  }
}

// Web Crypto parameters per JWS algorithm and the key type each needs.
const ALG: Record<string, { kty: string; imp: AlgorithmIdentifier | EcKeyImportParams | RsaHashedImportParams; ver: AlgorithmIdentifier | EcdsaParams | RsaPssParams; sigLen?: number }> = {
  ES256: { kty: "EC", imp: { name: "ECDSA", namedCurve: "P-256" }, ver: { name: "ECDSA", hash: "SHA-256" }, sigLen: 64 },
  ES384: { kty: "EC", imp: { name: "ECDSA", namedCurve: "P-384" }, ver: { name: "ECDSA", hash: "SHA-384" }, sigLen: 96 },
  EdDSA: { kty: "OKP", imp: { name: "Ed25519" }, ver: { name: "Ed25519" } },
  RS256: { kty: "RSA", imp: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, ver: { name: "RSASSA-PKCS1-v1_5" } },
  PS256: { kty: "RSA", imp: { name: "RSA-PSS", hash: "SHA-256" }, ver: { name: "RSA-PSS", saltLength: 32 } },
};

async function verifyWith(j: Parsed, set: JWKS): Promise<void> {
  const alg = typeof j.header.alg === "string" ? j.header.alg : "";
  const a = ALG[alg];
  if (!ALLOWED.has(alg) || !a) throw new Rejected(`algorithm "${alg}" is not allowed`);
  const kid = j.header.kid;
  const k = set.keys.find((x) => (x.kid === undefined || x.kid === "" || x.kid === kid) && (!x.alg || x.alg === alg));
  if (!k) throw new Rejected(`no key with kid "${String(kid)}"`);
  if (k.kty === "oct" || k.k !== undefined) throw new Rejected("symmetric key in a JWKS");
  if (k.kty !== a.kty) throw new Rejected("key type does not match alg");
  if (k.kty === "RSA" && b64u(k.n ?? "").length * 8 < 2048) throw new Rejected("short RSA key");
  if (a.sigLen && j.sig.length !== a.sigLen) throw new Rejected("bad ECDSA signature length");
  const { kty, crv, x, y, n, e } = k;
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey("jwk", { kty, crv, x, y, n, e } as JsonWebKey, a.imp, false, ["verify"]);
  } catch {
    throw new Rejected("bad key");
  }
  if (!(await crypto.subtle.verify(a.ver, key, j.sig, j.signed))) throw new Rejected("signature does not verify");
}

/** revision a (<tenant>:<set>@<n>) older than b, or from another set. */
function olderRev(a: string | undefined, b: string): boolean {
  const [as, an] = (a ?? "").split("@");
  const [bs, bn] = b.split("@");
  if (an === undefined || bn === undefined || as !== bs) return true;
  const x = Number(an);
  const y = Number(bn);
  return !Number.isInteger(x) || !Number.isInteger(y) || x < y;
}

/** Applies the full profile and returns the claims when the token may be used. */
export async function verify(token: string, keys: KeySource, want: Expect): Promise<Claims> {
  const j = parse(token);
  if (j.header.typ !== TYPE) throw new Rejected(`typ ${String(j.header.typ)}, want ${TYPE}`);
  const kid = typeof j.header.kid === "string" ? j.header.kid : "";
  if (!kid) throw new Rejected("no kid");
  try {
    await verifyWith(j, await keys.keys(kid, false));
  } catch (e) {
    if (!(e instanceof Rejected)) throw e;
    // An unknown kid may be a key rotated in since the last fetch (instance restart).
    await verifyWith(j, await keys.keys(kid, true));
  }
  let c: Claims;
  try {
    c = JSON.parse(j.payload) as Claims;
  } catch {
    throw new Rejected("claims");
  }
  const n = Math.floor((want.now ?? new Date()).getTime() / 1000);
  const sk = want.skewSec ?? 30;
  const num = (v: unknown) => (typeof v === "number" ? v : 0);
  if (c.iss !== want.issuer) throw new Rejected(`iss ${c.iss}, want ${want.issuer}`);
  if (c.aud !== want.audience) throw new Rejected(`aud ${c.aud}, want ${want.audience}`);
  if (c.sub !== want.subject || (want.subjectIdp !== undefined && c.ztop_idp !== want.subjectIdp)) throw new Rejected("subject does not match");
  if ((c.sid ?? "") !== (want.session ?? "")) throw new Rejected("session does not match");
  if (c.ztop_res?.type !== want.resType || c.ztop_res?.id !== want.resId) throw new Rejected("resource does not match");
  if (c.ztop_act !== want.action) throw new Rejected("action does not match");
  if (!num(c.exp) || n > num(c.exp) + sk) throw new Rejected("expired");
  if (n + sk < num(c.nbf) || n + sk < num(c.iat)) throw new Rejected("not yet valid");
  const x5t = c.cnf?.["x5t#S256"];
  if (!x5t || x5t !== want.certThumb) throw new Rejected("cnf does not match the presenter certificate");
  if (want.policyRev !== undefined && want.policyRev !== "" && olderRev(c.policy_rev, want.policyRev)) throw new Rejected("issued under an older policy revision");
  if (num(c.rev_gen) < (want.revGen ?? 0)) throw new Rejected("issued before the newest revocation generation");
  if (want.revoked && want.revoked(c.jti ?? "")) throw new Rejected("revoked");
  if (want.maxAuthAgeSec && (!num(c.auth_time) || n - num(c.auth_time) > want.maxAuthAgeSec + sk)) throw new Rejected("authentication older than max_age");
  for (const o of c.obl ?? []) {
    if (!(want.handled ?? []).includes(o)) throw new Rejected(`obligation "${o}" cannot be carried out here`);
  }
  return c;
}
