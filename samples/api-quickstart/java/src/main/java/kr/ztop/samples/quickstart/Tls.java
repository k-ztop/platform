// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Purpose: TLS for the K-ZTOP API quickstart: system CAs plus an extra CA file, and a PEM
// client certificate and key (mTLS) loaded into an in-memory KeyStore.

package kr.ztop.samples.quickstart;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** SSLContext 만들기. 자기 제품에 이미 KeyStore(.p12·.jks)가 있으면 그것을 그대로 써도 된다. */
final class Tls {
    private Tls() {
    }

    // PEM 블록: -----BEGIN <이름>----- base64 -----END <이름>-----
    private static final Pattern PEM = Pattern.compile("-----BEGIN ([A-Z0-9 ]+)-----([^-]+)-----END \\1-----");
    private static final char[] NO_PASSWORD = new char[0];

    /**
     * TLS 설정 하나를 만든다.
     *
     * @param caFile   시스템 CA 에 «더해» 믿을 CA 파일(PEM, 없으면 null). 시스템 CA 를 버리지 않는다.
     * @param certFile 클라이언트 인증서(PEM, mTLS 가 아니면 null)
     * @param keyFile  그 개인 키(PKCS#8 PEM)
     */
    static SSLContext context(Path caFile, Path certFile, Path keyFile) throws IOException, GeneralSecurityException {
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(certFile == null ? null : keyManagers(certFile, keyFile).getKeyManagers(),
            trustManagers(caFile), null);
        return ctx;
    }

    /** 시스템(JDK) 기본 CA 목록 + caFile 의 CA 들을 믿는 TrustManager. */
    static TrustManager[] trustManagers(Path caFile) throws IOException, GeneralSecurityException {
        if (caFile == null) {
            return null; // JDK 기본값
        }
        KeyStore ts = KeyStore.getInstance(KeyStore.getDefaultType());
        ts.load(null, null);
        // 1) 시스템 CA: JDK 기본 TrustManager 가 믿는 CA 를 그대로 옮긴다
        TrustManagerFactory sys = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        sys.init((KeyStore) null);
        int n = 0;
        for (TrustManager tm : sys.getTrustManagers()) {
            if (tm instanceof X509TrustManager x) {
                for (X509Certificate c : x.getAcceptedIssuers()) {
                    ts.setCertificateEntry("system-" + (n++), c);
                }
            }
        }
        // 2) 함께 받은 설치 CA 를 더한다
        List<X509Certificate> extra = readCertificates(caFile);
        if (extra.isEmpty()) {
            throw new GeneralSecurityException("CA 파일에 인증서가 없음: " + caFile);
        }
        for (X509Certificate c : extra) {
            ts.setCertificateEntry("ztop-ca-" + (n++), c);
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(ts);
        return tmf.getTrustManagers();
    }

    /** PEM 인증서(체인 가능)와 PKCS#8 개인 키를 메모리 KeyStore 에 넣는다. */
    static KeyManagerFactory keyManagers(Path certFile, Path keyFile) throws IOException, GeneralSecurityException {
        List<X509Certificate> chain = readCertificates(certFile);
        if (chain.isEmpty()) {
            throw new GeneralSecurityException("인증서 파일에 인증서가 없음: " + certFile);
        }
        PrivateKey key = readPrivateKey(keyFile);
        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(null, null);
        ks.setKeyEntry("pep", key, NO_PASSWORD, chain.toArray(new Certificate[0]));
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, NO_PASSWORD);
        return kmf;
    }

    /** PEM 파일의 CERTIFICATE 블록 모두. */
    static List<X509Certificate> readCertificates(Path file) throws IOException, GeneralSecurityException {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> out = new ArrayList<>();
        Matcher m = PEM.matcher(Files.readString(file, StandardCharsets.US_ASCII));
        while (m.find()) {
            if ("CERTIFICATE".equals(m.group(1))) {
                out.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(decode(m.group(2)))));
            }
        }
        return out;
    }

    /**
     * PKCS#8 PEM 개인 키(EC 또는 RSA). 옛 형식(SEC1 "EC …", PKCS#1 "RSA …")이면
     * {@code openssl pkcs8 -topk8 -nocrypt -in old.key -out new.key} 로 바꿔 쓴다.
     */
    static PrivateKey readPrivateKey(Path file) throws IOException, GeneralSecurityException {
        Matcher m = PEM.matcher(Files.readString(file, StandardCharsets.US_ASCII));
        while (m.find()) {
            String label = m.group(1);
            if (!label.endsWith("PRIVATE KEY")) {
                continue;
            }
            if (!label.equals("PRIVATE KEY")) {
                throw new GeneralSecurityException("개인 키가 PKCS#8 형식이 아님 (" + label
                    + "): openssl pkcs8 -topk8 -nocrypt 로 바꿔 주세요");
            }
            PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(decode(m.group(2)));
            for (String alg : new String[] {"EC", "RSA", "Ed25519"}) {
                try {
                    return KeyFactory.getInstance(alg).generatePrivate(spec);
                } catch (GeneralSecurityException e) {
                    // 다음 알고리즘
                }
            }
            throw new GeneralSecurityException("개인 키 알고리즘을 알 수 없음: " + file);
        }
        throw new GeneralSecurityException("개인 키 파일에 키가 없음: " + file);
    }

    private static byte[] decode(String b64) {
        return Base64.getMimeDecoder().decode(b64.trim());
    }
}
