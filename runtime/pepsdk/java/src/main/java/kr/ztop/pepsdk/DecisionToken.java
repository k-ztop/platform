// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Author: Jail Koo (구자일) <jikoo@sgacorp.kr>
// Created: 2026-10-19
// Purpose: Decision token verification for the Java PEP SDK.

package kr.ztop.pepsdk;

import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Decision token verification (D21, RT-02), the same profile as the Go SDK
 * (runtime/pepsdk/dtoken): a PEP or protected resource may skip the F1 call only when every
 * check passes; a valid signature alone is never enough. Any failure means "ask the PDP
 * again", never "deny". Only asymmetric algorithms (ES256, ES384, EdDSA, RS256, PS256); none and
 * HMAC are refused. EdDSA needs Java 15 or later.
 */
public final class DecisionToken {
    private DecisionToken() {
    }

    /** JOSE typ of a decision token. */
    public static final String TYPE = "ztop-dt+jwt";

    private static final Set<String> ALLOWED = Set.of("ES256", "ES384", "EdDSA", "RS256", "PS256");
    private static final Base64.Decoder B64U = Base64.getUrlDecoder();

    /** Why a token cannot be used: the receiver asks the PDP again. */
    public static final class Rejected extends Exception {
        private static final long serialVersionUID = 1L;

        public Rejected(String reason) {
            super("decision token not usable: " + reason);
        }
    }

    /**
     * What the receiver knows about the request in front of it; every set field must match.
     * session "" = the request has no session; subjectIdp and policyRev null = not checked.
     */
    public record Expect(String issuer, String audience, String subject, String subjectIdp, String session,
        String resType, String resId, String action, String certThumb, String policyRev, long revGen,
        Predicate<String> revoked, Set<String> handled, Duration maxAuthAge, Instant now, Duration skew) {
    }

    /** Gives the tenant PDP's verification keys (JWKS keys); refresh asks for a fresh copy. */
    @FunctionalInterface
    public interface KeySource {
        List<Map<String, Object>> keys(String kid, boolean refresh) throws Exception;
    }

    /** Reads the tenant JWKS (GET <issuer base>/.well-known/jwks.json, D66) and caches it. */
    public static final class JwksSource implements KeySource {
        private final URI url;
        private final HttpClient http;
        private final Duration minRefresh;
        private List<Map<String, Object>> set;
        private Instant fetched = Instant.EPOCH;

        public JwksSource(URI url, HttpClient http, Duration minRefresh) {
            this.url = url;
            this.http = http != null ? http : HttpClient.newHttpClient();
            this.minRefresh = minRefresh != null ? minRefresh : Duration.ofSeconds(10);
        }

        @Override
        @SuppressWarnings("unchecked")
        public synchronized List<Map<String, Object>> keys(String kid, boolean refresh) throws Exception {
            if (set != null && (!refresh || Instant.now().isBefore(fetched.plus(minRefresh)))) {
                return set;
            }
            HttpResponse<String> res;
            try {
                res = http.send(HttpRequest.newBuilder(url).timeout(Duration.ofSeconds(10)).GET().build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            } catch (java.io.IOException e) {
                if (set != null) {
                    return set;
                }
                throw e;
            }
            if (res.statusCode() != 200) {
                throw new java.io.IOException("JWKS status " + res.statusCode());
            }
            if (!(Json.parse(res.body()) instanceof Map<?, ?> m) || !(m.get("keys") instanceof List<?> l)) {
                throw new java.io.IOException("not a JWKS");
            }
            List<Map<String, Object>> keys = new ArrayList<>();
            for (Object o : l) {
                if (o instanceof Map<?, ?> k) {
                    if (k.containsKey("k") || "oct".equals(k.get("kty"))) {
                        throw new java.io.IOException("JWKS holds a symmetric key");
                    }
                    keys.add((Map<String, Object>) k);
                }
            }
            set = List.copyOf(keys);
            fetched = Instant.now();
            return set;
        }
    }

    /** x5t#S256 of a certificate's DER bytes: base64url SHA-256. */
    public static String certThumbprint(byte[] der) {
        try {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(MessageDigest.getInstance("SHA-256").digest(der));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Applies the full profile and returns the claims when the token may be used. */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> verify(String token, KeySource keys, Expect want) throws Rejected, Exception {
        String[] p = token.split("\\.", -1);
        if (p.length != 3) {
            throw new Rejected("not a compact JWS (3 parts)");
        }
        Map<String, Object> header;
        Map<String, Object> c;
        byte[] sig;
        try {
            header = (Map<String, Object>) Json.parse(new String(B64U.decode(p[0]), StandardCharsets.UTF_8));
            c = (Map<String, Object>) Json.parse(new String(B64U.decode(p[1]), StandardCharsets.UTF_8));
            sig = B64U.decode(p[2]);
        } catch (RuntimeException e) {
            throw new Rejected("malformed JWS");
        }
        if (!TYPE.equals(header.get("typ"))) {
            throw new Rejected("typ " + header.get("typ") + ", want " + TYPE);
        }
        String kid = header.get("kid") instanceof String s ? s : "";
        if (kid.isEmpty()) {
            throw new Rejected("no kid");
        }
        byte[] signed = (p[0] + "." + p[1]).getBytes(StandardCharsets.US_ASCII);
        String alg = header.get("alg") instanceof String s ? s : "";
        try {
            verifyWith(alg, kid, signed, sig, keys.keys(kid, false));
        } catch (Rejected e) {
            // An unknown kid may be a key rotated in since the last fetch (instance restart).
            verifyWith(alg, kid, signed, sig, keys.keys(kid, true));
        }
        long n = (want.now() != null ? want.now() : Instant.now()).getEpochSecond();
        long sk = want.skew() != null ? want.skew().toSeconds() : 30;
        Map<String, Object> res = c.get("ztop_res") instanceof Map<?, ?> r ? (Map<String, Object>) r : Map.of();
        Map<String, Object> cnf = c.get("cnf") instanceof Map<?, ?> r ? (Map<String, Object>) r : Map.of();
        String x5t = str(cnf.get("x5t#S256"));
        if (!str(c.get("iss")).equals(want.issuer())) {
            throw new Rejected("iss " + c.get("iss") + ", want " + want.issuer());
        }
        if (!str(c.get("aud")).equals(want.audience())) {
            throw new Rejected("aud " + c.get("aud") + ", want " + want.audience());
        }
        if (!str(c.get("sub")).equals(want.subject()) || (want.subjectIdp() != null && !str(c.get("ztop_idp")).equals(want.subjectIdp()))) {
            throw new Rejected("subject does not match");
        }
        if (!str(c.get("sid")).equals(want.session() == null ? "" : want.session())) {
            throw new Rejected("session does not match");
        }
        if (!str(res.get("type")).equals(want.resType()) || !str(res.get("id")).equals(want.resId())) {
            throw new Rejected("resource does not match");
        }
        if (!str(c.get("ztop_act")).equals(want.action())) {
            throw new Rejected("action does not match");
        }
        if (num(c.get("exp")) == 0 || n > num(c.get("exp")) + sk) {
            throw new Rejected("expired");
        }
        if (n + sk < num(c.get("nbf")) || n + sk < num(c.get("iat"))) {
            throw new Rejected("not yet valid");
        }
        if (x5t.isEmpty() || !x5t.equals(want.certThumb())) {
            throw new Rejected("cnf does not match the presenter certificate");
        }
        if (want.policyRev() != null && !want.policyRev().isEmpty() && olderRev(str(c.get("policy_rev")), want.policyRev())) {
            throw new Rejected("issued under an older policy revision");
        }
        if (num(c.get("rev_gen")) < want.revGen()) {
            throw new Rejected("issued before the newest revocation generation");
        }
        if (want.revoked() != null && want.revoked().test(str(c.get("jti")))) {
            throw new Rejected("revoked");
        }
        if (want.maxAuthAge() != null && !want.maxAuthAge().isZero()
            && (num(c.get("auth_time")) == 0 || n - num(c.get("auth_time")) > want.maxAuthAge().toSeconds() + sk)) {
            throw new Rejected("authentication older than max_age");
        }
        if (c.get("obl") instanceof List<?> obl) {
            for (Object o : obl) {
                if (want.handled() == null || !want.handled().contains(String.valueOf(o))) {
                    throw new Rejected("obligation \"" + o + "\" cannot be carried out here");
                }
            }
        }
        return c;
    }

    private static String str(Object o) {
        return o instanceof String s ? s : "";
    }

    private static long num(Object o) {
        return o instanceof Number x ? x.longValue() : 0;
    }

    /** revision a (tenant:set@n) older than b, or from another set. */
    private static boolean olderRev(String a, String b) {
        int i = a.lastIndexOf('@');
        int j = b.lastIndexOf('@');
        if (i < 0 || j < 0 || !a.substring(0, i).equals(b.substring(0, j))) {
            return true;
        }
        try {
            return Long.parseLong(a.substring(i + 1)) < Long.parseLong(b.substring(j + 1));
        } catch (NumberFormatException e) {
            return true;
        }
    }

    private static void verifyWith(String alg, String kid, byte[] signed, byte[] sig, List<Map<String, Object>> keys) throws Rejected {
        if (!ALLOWED.contains(alg)) {
            throw new Rejected("algorithm \"" + alg + "\" is not allowed");
        }
        Map<String, Object> k = null;
        for (Map<String, Object> x : keys) {
            String xk = str(x.get("kid"));
            String xa = str(x.get("alg"));
            if ((xk.isEmpty() || xk.equals(kid)) && (xa.isEmpty() || xa.equals(alg))) {
                k = x;
                break;
            }
        }
        if (k == null) {
            throw new Rejected("no key with kid \"" + kid + "\"");
        }
        try {
            PublicKey pub = publicKey(alg, k);
            Signature s;
            switch (alg) {
                case "ES256", "ES384" -> {
                    if (sig.length != ("ES256".equals(alg) ? 64 : 96)) {
                        throw new Rejected("bad ECDSA signature length");
                    }
                    s = Signature.getInstance("ES256".equals(alg) ? "SHA256withECDSAinP1363Format" : "SHA384withECDSAinP1363Format");
                }
                case "EdDSA" -> s = Signature.getInstance("Ed25519");
                case "RS256" -> s = Signature.getInstance("SHA256withRSA");
                default -> {
                    s = Signature.getInstance("RSASSA-PSS");
                    s.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
                }
            }
            s.initVerify(pub);
            s.update(signed);
            if (!s.verify(sig)) {
                throw new Rejected("signature does not verify");
            }
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new Rejected("signature: " + e.getMessage());
        }
    }

    private static PublicKey publicKey(String alg, Map<String, Object> k) throws GeneralSecurityException, Rejected {
        String kty = str(k.get("kty"));
        if ("oct".equals(kty) || k.containsKey("k")) {
            throw new Rejected("symmetric key in a JWKS");
        }
        switch (kty) {
            case "EC" -> {
                if (!alg.startsWith("ES")) {
                    throw new Rejected("key type does not match alg");
                }
                String crv = str(k.get("crv"));
                String name = switch (crv) {
                    case "P-256" -> "secp256r1";
                    case "P-384" -> "secp384r1";
                    default -> throw new Rejected("curve " + crv);
                };
                AlgorithmParameters ap = AlgorithmParameters.getInstance("EC");
                ap.init(new ECGenParameterSpec(name));
                ECParameterSpec spec = ap.getParameterSpec(ECParameterSpec.class);
                ECPoint w = new ECPoint(new BigInteger(1, B64U.decode(str(k.get("x")))), new BigInteger(1, B64U.decode(str(k.get("y")))));
                return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(w, spec));
            }
            case "OKP" -> {
                if (!"EdDSA".equals(alg) || !"Ed25519".equals(k.get("crv"))) {
                    throw new Rejected("key type does not match alg");
                }
                byte[] x = B64U.decode(str(k.get("x")));
                if (x.length != 32) {
                    throw new Rejected("bad Ed25519 key");
                }
                byte[] spki = new byte[44];
                byte[] prefix = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
                System.arraycopy(prefix, 0, spki, 0, 12);
                System.arraycopy(x, 0, spki, 12, 32);
                return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
            }
            case "RSA" -> {
                if (!alg.startsWith("RS") && !alg.startsWith("PS")) {
                    throw new Rejected("key type does not match alg");
                }
                RSAPublicKey r = (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(
                    new BigInteger(1, B64U.decode(str(k.get("n")))), new BigInteger(1, B64U.decode(str(k.get("e"))))));
                if (r.getModulus().bitLength() < 2048) {
                    throw new Rejected("short RSA key");
                }
                return r;
            }
            default -> throw new Rejected("kty " + kty);
        }
    }
}
