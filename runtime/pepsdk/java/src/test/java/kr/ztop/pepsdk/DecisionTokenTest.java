// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: SGA Solutions <sga-zt-platform@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Decision token profile tests for the Java PEP SDK.

package kr.ztop.pepsdk;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiConsumer;

import kr.ztop.pepsdk.DecisionToken.Expect;
import kr.ztop.pepsdk.DecisionToken.Rejected;

/** Decision token profile tests (the same cases as the Go and TypeScript SDKs). */
final class DecisionTokenTest {
    private DecisionTokenTest() {
    }

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Instant NOW = Instant.parse("2026-10-18T09:00:00Z");
    private static final long T = NOW.getEpochSecond();

    private record Key(String alg, String kid, KeyPair kp, Map<String, Object> jwk) {
    }

    private static byte[] fixed(BigInteger v, int size) {
        byte[] b = v.toByteArray();
        if (b.length == size) {
            return b;
        }
        byte[] out = new byte[size];
        int n = Math.min(b.length, size);
        System.arraycopy(b, b.length - n, out, size - n, n);
        return out;
    }

    static Key key(String alg, String kid) throws Exception {
        Map<String, Object> jwk = new LinkedHashMap<>();
        KeyPair kp;
        switch (alg) {
            case "ES256" -> {
                KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
                g.initialize(new ECGenParameterSpec("secp256r1"));
                kp = g.generateKeyPair();
                ECPublicKey p = (ECPublicKey) kp.getPublic();
                jwk.putAll(Map.of("kty", "EC", "crv", "P-256", "x", B64.encodeToString(fixed(p.getW().getAffineX(), 32)),
                    "y", B64.encodeToString(fixed(p.getW().getAffineY(), 32))));
            }
            case "EdDSA" -> {
                kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
                byte[] enc = kp.getPublic().getEncoded();
                jwk.putAll(Map.of("kty", "OKP", "crv", "Ed25519", "x", B64.encodeToString(Arrays.copyOfRange(enc, enc.length - 32, enc.length))));
            }
            default -> {
                KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
                g.initialize(2048);
                kp = g.generateKeyPair();
                RSAPublicKey p = (RSAPublicKey) kp.getPublic();
                jwk.putAll(Map.of("kty", "RSA", "n", B64.encodeToString(fixed(p.getModulus(), 256)), "e", B64.encodeToString(p.getPublicExponent().toByteArray())));
            }
        }
        jwk.put("kid", kid);
        jwk.put("alg", alg);
        return new Key(alg, kid, kp, jwk);
    }

    static String sign(Key k, String typ, Map<String, Object> claims) throws Exception {
        String signed = B64.encodeToString(Json.write(Map.of("alg", k.alg(), "kid", k.kid(), "typ", typ), false).getBytes(StandardCharsets.UTF_8))
            + "." + B64.encodeToString(Json.write(claims, false).getBytes(StandardCharsets.UTF_8));
        Signature s;
        switch (k.alg()) {
            case "ES256" -> s = Signature.getInstance("SHA256withECDSAinP1363Format");
            case "EdDSA" -> s = Signature.getInstance("Ed25519");
            case "RS256" -> s = Signature.getInstance("SHA256withRSA");
            default -> {
                s = Signature.getInstance("RSASSA-PSS");
                s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
            }
        }
        s.initSign(k.kp().getPrivate());
        s.update(signed.getBytes(StandardCharsets.US_ASCII));
        return signed + "." + B64.encodeToString(s.sign());
    }

    static Map<String, Object> claims() {
        Map<String, Object> c = new HashMap<>();
        c.put("iss", "https://default.example.test/pdp");
        c.put("sub", "u-1");
        c.put("ztop_idp", "https://idp.example.test");
        c.put("sid", "s-1");
        c.put("aud", "/doc");
        c.put("ztop_res", Map.of("type", "web_page", "id", "/doc"));
        c.put("ztop_act", "read");
        c.put("auth_time", T - 100);
        c.put("policy_rev", "default:base@3");
        c.put("rev_gen", 4);
        c.put("obl", List.of("watermark"));
        c.put("iat", T - 10);
        c.put("nbf", T - 10);
        c.put("exp", T + 290);
        c.put("jti", "0192f000-0000-7000-8000-0000000000aa");
        c.put("cnf", Map.of("x5t#S256", "thumb"));
        return c;
    }

    private static final class E {
        String issuer = "https://default.example.test/pdp";
        String audience = "/doc";
        String subject = "u-1";
        String idp = "https://idp.example.test";
        String session = "s-1";
        String resId = "/doc";
        String action = "read";
        String thumb = "thumb";
        String rev = "default:base@3";
        long revGen = 4;
        java.util.function.Predicate<String> revoked;
        Set<String> handled = Set.of("watermark");
        Duration maxAge;
        Instant now = NOW;

        Expect build() {
            return new Expect(issuer, audience, subject, idp, session, "web_page", resId, action, thumb, rev, revGen, revoked, handled, maxAge, now, null);
        }
    }

    private static DecisionToken.KeySource keys(Key... ks) {
        return (kid, refresh) -> Arrays.stream(ks).map(Key::jwk).toList();
    }

    private static void check(boolean ok, String what) {
        if (!ok) {
            throw new AssertionError(what);
        }
    }

    private static boolean rejected(String token, DecisionToken.KeySource ks, Expect e) throws Exception {
        try {
            DecisionToken.verify(token, ks, e);
            return false;
        } catch (Rejected r) {
            return true;
        }
    }

    static void run() throws Exception {
        Key k = key("ES256", "k1");
        Map<String, Object> c0 = claims();
        c0.put("ztop_obl", List.of(Map.of("type", "watermark", "params", Map.of("text", "kim"))));
        Map<String, Object> got = DecisionToken.verify(sign(k, DecisionToken.TYPE, c0), keys(k), new E().build());
        check(Json.write(got.get("ztop_obl"), true).contains("\"text\":\"kim\""), "obligations with params");

        Map<String, BiConsumer<E, Map<String, Object>>> bad = new LinkedHashMap<>();
        bad.put("other resource", (e, c) -> { e.audience = "/other"; e.resId = "/other"; });
        bad.put("other action", (e, c) -> e.action = "write");
        bad.put("other subject", (e, c) -> e.subject = "u-2");
        bad.put("other session", (e, c) -> e.session = "s-2");
        bad.put("other certificate", (e, c) -> e.thumb = "other");
        bad.put("expired", (e, c) -> e.now = NOW.plusSeconds(3600));
        bad.put("newer policy", (e, c) -> e.rev = "default:base@4");
        bad.put("newer revocations", (e, c) -> e.revGen = 5);
        bad.put("revoked jti", (e, c) -> e.revoked = "0192f000-0000-7000-8000-0000000000aa"::equals);
        bad.put("unhandled duty", (e, c) -> e.handled = Set.of());
        bad.put("auth too old", (e, c) -> e.maxAge = Duration.ofMinutes(1));
        bad.put("no auth_time", (e, c) -> { e.maxAge = Duration.ofHours(1); c.remove("auth_time"); });
        bad.put("other issuer", (e, c) -> e.issuer = "https://other.example.test/pdp");
        bad.put("other idp", (e, c) -> e.idp = "https://evil.example.test");
        bad.put("not yet valid", (e, c) -> e.now = NOW.minusSeconds(3600));
        bad.put("other policy set", (e, c) -> e.rev = "default:other@1");
        bad.put("tampered audience", (e, c) -> c.put("aud", "/other"));
        bad.put("session-less token", (e, c) -> c.remove("sid"));
        for (var b : bad.entrySet()) {
            E e = new E();
            Map<String, Object> c = claims();
            b.getValue().accept(e, c);
            check(rejected(sign(k, DecisionToken.TYPE, c), keys(k), e.build()), b.getKey() + ": accepted");
        }
        check(rejected(sign(k, "JWT", claims()), keys(k), new E().build()), "typ JWT accepted");
        check(rejected(sign(key("ES256", "k1"), DecisionToken.TYPE, claims()), keys(k), new E().build()), "another key with the same kid");
        String[] parts = sign(k, DecisionToken.TYPE, claims()).split("\\.");
        String none = B64.encodeToString("{\"alg\":\"none\",\"kid\":\"k1\",\"typ\":\"ztop-dt+jwt\"}".getBytes(StandardCharsets.UTF_8)) + "." + parts[1] + ".";
        check(rejected(none, keys(k), new E().build()), "alg none accepted");
        String hs = B64.encodeToString("{\"alg\":\"HS256\",\"kid\":\"k1\",\"typ\":\"ztop-dt+jwt\"}".getBytes(StandardCharsets.UTF_8)) + "." + parts[1] + "." + parts[2];
        check(rejected(hs, (kid, r) -> List.of(Map.of("kty", "oct", "kid", "k1", "k", "c2VjcmV0")), new E().build()), "HMAC accepted");
        for (String alg : List.of("EdDSA", "RS256", "PS256")) {
            Key x = key(alg, "k-" + alg);
            DecisionToken.verify(sign(x, DecisionToken.TYPE, claims()), keys(x), new E().build());
        }
        // a rotated key: the first read misses the kid, the refresh finds it
        Key k2 = key("ES256", "k2");
        int[] fetches = {0};
        DecisionToken.KeySource rotating = (kid, refresh) -> {
            fetches[0]++;
            return refresh ? List.of(k2.jwk()) : List.of(k.jwk());
        };
        DecisionToken.verify(sign(k2, DecisionToken.TYPE, claims()), rotating, new E().build());
        check(fetches[0] == 2, "refresh once for a rotated key");
    }
}
