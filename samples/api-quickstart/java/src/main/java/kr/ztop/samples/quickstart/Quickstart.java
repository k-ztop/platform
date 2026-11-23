// SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
// SPDX-License-Identifier: Apache-2.0
//
// Purpose: K-ZTOP public demo API quickstart in Java (JDK only):
//   1) token  2) apply a policy  3) validate and publish  4) ask for decisions  5) compare
// Secrets come only from environment variables (see ../env.example). Nothing secret is printed.
//
//   java ... Quickstart              run steps 1-5, decisions with the JDK HttpClient
//   java ... Quickstart --sdk        the same, decisions through the K-ZTOP Java PEP SDK
//   java ... Quickstart --cleanup    take the quickstart policy out again (and publish)
//   --dir <path>                     folder with policy/, requests/, expected.tsv (default: ..)

package kr.ztop.samples.quickstart;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import kr.ztop.samples.quickstart.EvalApi.Evaluator;
import kr.ztop.samples.quickstart.EvalApi.Outcome;
import kr.ztop.samples.quickstart.Http.ApiException;

/** ①~⑤ 흐름. 각 단계는 MgmtApi·EvalApi·SdkEval 의 함수 하나씩을 부른다. */
public final class Quickstart {
    static final String POLICY = "quickstart-rules";

    private Quickstart() {
    }

    /** expected.tsv 한 줄: 요청 이름, 기대 허용 여부, 있어야 할 근거 코드. */
    record Expected(String name, boolean decision, String reasonCode) {
    }

    public static void main(String[] args) {
        int rc;
        try {
            rc = run(args);
        } catch (ApiException e) {
            if (e.result() != null) {
                System.err.println("  " + Http.problem(e.result()));
            }
            System.err.println("실패: " + e.getMessage());
            rc = 1;
        } catch (javax.net.ssl.SSLException e) {
            // 서버 인증서를 믿지 못함(ZTOP_CA_FILE), 또는 클라이언트 인증서가 거절됨(ZTOP_PEP_CERT·KEY)
            System.err.println("실패: TLS 연결 - " + e.getMessage());
            System.err.println("  ZTOP_CA_FILE(설치 CA)과 판단 API 의 ZTOP_PEP_CERT·ZTOP_PEP_KEY 를 확인하세요");
            rc = 1;
        } catch (IllegalStateException e) {
            System.err.println(e.getMessage());
            rc = 2;
        } catch (Exception e) {
            System.err.println("실패: " + e);
            rc = 1;
        }
        System.exit(rc);
    }

    static int run(String[] args) throws Exception {
        boolean cleanup = false;
        boolean sdk = false;
        Path dir = Path.of("..");
        for (int k = 0; k < args.length; k++) {
            switch (args[k]) {
                case "--cleanup" -> cleanup = true;
                case "--sdk" -> sdk = true;
                case "--dir" -> dir = Path.of(args[++k]);
                default -> throw new IllegalStateException("알 수 없는 인자: " + args[k] + " (--sdk, --cleanup, --dir <폴더>)");
            }
        }
        if (!Files.isRegularFile(dir.resolve("expected.tsv"))) {
            throw new IllegalStateException(dir.toAbsolutePath().normalize()
                + " 에 expected.tsv 가 없습니다. --dir 로 samples/api-quickstart 폴더를 주세요");
        }

        // 접속 정보에 적힌 값 (env.example)
        String tenant = env("ZTOP_TENANT", null);
        String tokenUrl = env("ZTOP_TOKEN_URL", null);
        String adminUrl = env("ZTOP_ADMIN_URL", null);
        String evalUrl = env("ZTOP_EVAL_URL", null);
        String policySet = env("ZTOP_POLICY_SET", "ztop-base");
        int waitSeconds = Integer.parseInt(env("ZTOP_WAIT_SECONDS", "60"));
        Path ca = optionalPath("ZTOP_CA_FILE");

        // 관리 API·토큰: 서버 인증만. 판단 API: PEP 클라이언트 인증서(mTLS)
        Http mgmtHttp = new Http(Tls.context(ca, null, null));

        step("1) 토큰 발급 (OAuth 2.0 client credentials)");
        String token = MgmtApi.getToken(mgmtHttp, tokenUrl, env("ZTOP_CLIENT_ID", null), env("ZTOP_CLIENT_SECRET", null));
        MgmtApi m = new MgmtApi(mgmtHttp, adminUrl, token);

        if (cleanup) {
            return cleanup(m, tenant, policySet);
        }

        step("2) 기본 정책 등록 (POST /mgmt/v1:apply, Policy + PolicySet)");
        String rego = Files.readString(dir.resolve("policy/quickstart-rules.rego"), StandardCharsets.UTF_8);
        List<Map<String, Object>> resources = List.of(
            MgmtApi.policy(tenant, POLICY, m.versionOf("policies", POLICY), rego),
            m.policySetWith(tenant, policySet, POLICY, true));
        Object setVersion = null;
        for (Map<String, Object> x : m.apply(resources)) {
            System.out.printf("  %s %s 판 %s %s%n", x.get("kind"), x.get("name"), x.get("version"), x.getOrDefault("phase", ""));
            if ("PolicySet".equals(x.get("kind"))) {
                setVersion = x.get("version");
            }
        }

        step("3) 검증 (POST /mgmt/v1:validate) 과 게시 (POST /mgmt/v1:publish)");
        List<String> issues = m.validate(resources);
        if (!issues.isEmpty()) {
            issues.forEach(i -> System.err.println("  " + i));
            throw new ApiException("검증 실패", null);
        }
        System.out.println("  검증 통과");
        System.out.println("  게시됨: " + m.publish(policySet, setVersion));

        step("4) 판단 호출 (POST /access/v1/evaluation" + (sdk ? ", PEP SDK" : ", HttpClient") + ") 과 5) 기대 결과 비교");
        Http evalHttp = new Http(Tls.context(ca, requiredPath("ZTOP_PEP_CERT"), requiredPath("ZTOP_PEP_KEY")));
        Evaluator ev = sdk ? new SdkEval(evalHttp, evalUrl) : new EvalApi.Direct(evalHttp, evalUrl);
        waitForPolicy(ev, dir, waitSeconds);
        return compare(ev, dir, tenant);
    }

    /** 정리: 정책 세트에서 샘플 정책을 빼고 게시한 뒤 정책을 지운다. */
    static int cleanup(MgmtApi m, String tenant, String policySet) throws Exception {
        step("정리: " + POLICY + " 를 " + policySet + " 에서 빼고 게시");
        List<Map<String, Object>> res = m.apply(List.of(m.policySetWith(tenant, policySet, POLICY, false)));
        System.out.println("  게시됨: " + m.publish(policySet, res.get(0).get("version")));
        System.out.printf("  정책 %s 삭제 (HTTP %d)%n", POLICY, m.delete("policies", POLICY));
        return 0;
    }

    /**
     * 게시 뒤 PDP 가 새 번들을 받기까지 몇 초 걸린다. 결재 요청(02)이 허용될 때까지 3초마다
     * 다시 묻는다(최대 waitSeconds).
     */
    static void waitForPolicy(Evaluator ev, Path dir, int waitSeconds) throws Exception {
        String probe = request(dir, "02-approve-by-approver");
        long deadline = System.nanoTime() + waitSeconds * 1_000_000_000L;
        while (true) {
            Outcome o = ev.evaluate("02-approve-by-approver", probe);
            if (Boolean.TRUE.equals(o.decision())) {
                return;
            }
            if (System.nanoTime() > deadline) {
                throw new ApiException(waitSeconds + "초 안에 새 정책이 판단에 반영되지 않았습니다 (" + o.shown() + ")", null);
            }
            Thread.sleep(3000);
        }
    }

    /** ⑤ requests/*.json 을 하나씩 판단 받아 expected.tsv 와 비교. 모두 맞으면 0. */
    static int compare(Evaluator ev, Path dir, String tenant) throws Exception {
        int passed = 0;
        List<Expected> want = expected(dir);
        System.out.printf("  %-24s %-7s %-7s %-16s result%n", "request", "expect", "got", "reason");
        for (Expected e : want) {
            Outcome o = ev.evaluate(e.name(), request(dir, e.name()));
            boolean ok = o.decision() != null && o.decision() == e.decision() && o.reasons().contains(e.reasonCode());
            if (ok) {
                passed++;
            }
            String reasons = o.reasons().isEmpty() ? "-" : String.join(",", o.reasons());
            System.out.printf("  %-24s %-7s %-7s %-16s %s%n", e.name(), e.decision(), o.shown(), reasons, ok ? "PASS" : "FAIL");
        }
        System.out.printf("%n결과: %d/%d 통과 (테넌트 %s)%n", passed, want.size(), tenant);
        return passed == want.size() ? 0 : 1;
    }

    /** expected.tsv 읽기 (# 줄은 주석). */
    static List<Expected> expected(Path dir) throws IOException {
        List<Expected> out = new ArrayList<>();
        for (String line : Files.readAllLines(dir.resolve("expected.tsv"), StandardCharsets.UTF_8)) {
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            String[] f = line.split("\t");
            out.add(new Expected(f[0], "true".equals(f[1]), f[2]));
        }
        return out;
    }

    static String request(Path dir, String name) throws IOException {
        return Files.readString(dir.resolve("requests/" + name + ".json"), StandardCharsets.UTF_8);
    }

    private static void step(String msg) {
        System.out.println("\n== " + msg);
    }

    /** 환경 변수 (없으면 기본값, 기본값도 없으면 안내하고 끝). */
    static String env(String name, String def) {
        String v = System.getenv(name);
        if (v == null || v.isEmpty()) {
            v = def;
        }
        if (v == null) {
            throw new IllegalStateException("환경 변수 " + name + " 를 넣으세요 (env.example 참고)");
        }
        return v;
    }

    private static Path optionalPath(String name) {
        String v = System.getenv(name);
        return v == null || v.isEmpty() ? null : Path.of(v);
    }

    private static Path requiredPath(String name) {
        return Path.of(env(name, null));
    }
}
