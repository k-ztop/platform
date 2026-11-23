/*
 * SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Purpose: K-ZTOP public demo API quickstart in C (libcurl + OpenSSL + cJSON):
 *   1) token  2) apply a policy  3) validate and publish  4) ask for decisions  5) compare
 * Secrets come only from environment variables (see ../env.example). Nothing secret is printed.
 *
 *   ./quickstart              run steps 1-5
 *   ./quickstart --cleanup    take the quickstart policy out again (and publish)
 *   --dir <path>              folder with policy/, requests/, expected.tsv (default: ..)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cJSON.h"
#include "ztop_api.h"
#include "ztop_http.h"

#define POLICY "quickstart-rules"

static const char *g_dir = "..";

/* 환경 변수 (없으면 def, def 도 NULL 이면 안내하고 끝). */
static const char *env(const char *name, const char *def)
{
    const char *v = getenv(name);
    if (v == NULL || v[0] == '\0') {
        v = def;
    }
    if (v == NULL) {
        fprintf(stderr, "환경 변수 %s 를 넣으세요 (env.example 참고)\n", name);
        exit(2);
    }
    return v;
}

static const char *env_opt(const char *name)
{
    const char *v = getenv(name);
    return v != NULL && v[0] != '\0' ? v : NULL;
}

/* g_dir 아래 파일 하나를 통째로 읽는다 (NUL 로 끝남, free 로 푼다). */
static char *read_file(const char *rel)
{
    char path[1024];
    FILE *f;
    char *buf;
    long n;
    snprintf(path, sizeof(path), "%s/%s", g_dir, rel);
    f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "파일을 열 수 없음: %s (--dir 로 samples/api-quickstart 폴더를 주세요)\n", path);
        return NULL;
    }
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = (char *)malloc((size_t)n + 1);
    if (buf != NULL && fread(buf, 1, (size_t)n, f) != (size_t)n) {
        free(buf);
        buf = NULL;
    }
    if (buf != NULL) {
        buf[n] = '\0';
    }
    fclose(f);
    return buf;
}

static void step(const char *msg)
{
    printf("\n== %s\n", msg);
    fflush(stdout);
}

static int fail(const char *msg)
{
    fprintf(stderr, "실패: %s\n", msg);
    return 1;
}

/* requests/<name>.json 을 판단 받는다. */
static int evaluate_named(const ztop_tls *tls, const char *eval_url, const char *name, ztop_outcome *o)
{
    char rel[256];
    char rid[128];
    char *body;
    int rc;
    memset(o, 0, sizeof(*o));
    snprintf(rel, sizeof(rel), "requests/%s.json", name);
    body = read_file(rel);
    if (body == NULL) {
        return -1;
    }
    snprintf(rid, sizeof(rid), "quickstart-%s-%ld", name, (long)time(NULL));
    rc = ztop_evaluate(tls, eval_url, rid, body, o);
    free(body);
    return rc;
}

/* 게시 뒤 PDP 가 새 번들을 받을 때까지: 결재 요청(02)이 허용될 때까지 3초마다 (최대 wait 초). */
static int wait_for_policy(const ztop_tls *tls, const char *eval_url, int wait)
{
    time_t deadline = time(NULL) + wait;
    for (;;) {
        ztop_outcome o;
        if (evaluate_named(tls, eval_url, "02-approve-by-approver", &o) == 0 && o.error[0] == '\0' && o.decision) {
            return 0;
        }
        if (time(NULL) > deadline) {
            fprintf(stderr, "  %d초 안에 새 정책이 판단에 반영되지 않았습니다 (%s)\n", wait,
                    o.error[0] ? o.error : "decision=false");
            return -1;
        }
        ztop_sleep_ms(3000);
    }
}

/* ⑤ expected.tsv 의 요청마다 판단 받아 비교. 모두 맞으면 0. */
static int compare(const ztop_tls *tls, const char *eval_url, const char *tenant)
{
    char *tsv = read_file("expected.tsv");
    char *line;
    char *next;
    int passed = 0;
    int total = 0;
    if (tsv == NULL) {
        return 1;
    }
    printf("  %-24s %-7s %-7s %-16s result\n", "request", "expect", "got", "reason");
    for (line = tsv; line != NULL && *line != '\0'; line = next) {
        char *name;
        char *want;
        char *code;
        ztop_outcome o;
        int ok;
        next = strchr(line, '\n');
        if (next != NULL) {
            *next++ = '\0';
        }
        if (line[0] == '#' || line[0] == '\0' || line[0] == '\r') {
            continue;
        }
        /* 열: request <TAB> decision <TAB> reason_code <TAB> why */
        name = strtok(line, "\t");
        want = strtok(NULL, "\t");
        code = strtok(NULL, "\t\r");
        if (name == NULL || want == NULL || code == NULL) {
            continue;
        }
        total++;
        if (evaluate_named(tls, eval_url, name, &o) != 0 && o.error[0] == '\0') {
            snprintf(o.error, sizeof(o.error), "요청 파일 없음");
        }
        /* 근거 코드는 쉼표로 이은 목록에서 정확히 같은 항목이 있는지 본다 */
        ok = o.error[0] == '\0' && o.decision == (strcmp(want, "true") == 0);
        if (ok) {
            char buf[sizeof(o.reasons)];
            char *tok;
            int found = 0;
            snprintf(buf, sizeof(buf), "%s", o.reasons);
            for (tok = strtok(buf, ","); tok != NULL; tok = strtok(NULL, ",")) {
                found |= strcmp(tok, code) == 0;
            }
            ok = found;
        }
        passed += ok;
        printf("  %-24s %-7s %-7s %-16s %s\n", name, want,
               o.error[0] ? o.error : (o.decision ? "true" : "false"), o.reasons[0] ? o.reasons : "-",
               ok ? "PASS" : "FAIL");
    }
    free(tsv);
    printf("\n결과: %d/%d 통과 (테넌트 %s)\n", passed, total, tenant);
    return passed == total && total > 0 ? 0 : 1;
}

/* 정리: 정책 세트에서 샘플 정책을 빼고 게시한 뒤 정책을 지운다. */
static int cleanup(const ztop_mgmt *m, const char *tenant, const char *policy_set)
{
    cJSON *set = NULL;
    cJSON *list = cJSON_CreateArray();
    cJSON *results = NULL;
    char rev[128];
    long status = 0;
    int rc = 1;
    printf("\n== 정리: %s 를 %s 에서 빼고 게시\n", POLICY, policy_set);
    if (ztop_policy_set_with(m, tenant, policy_set, POLICY, 0, &set) != 0) {
        goto out;
    }
    cJSON_AddItemToArray(list, set);
    if (ztop_apply(m, list, &results) != 0 ||
        ztop_publish(m, policy_set, cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(results, 0), "version"),
                     rev, sizeof(rev)) != 0) {
        goto out;
    }
    printf("  게시됨: %s\n", rev);
    if (ztop_delete(m, "policies", POLICY, &status) != 0) {
        goto out;
    }
    printf("  정책 %s 삭제 (HTTP %ld)\n", POLICY, status);
    rc = 0;
out:
    cJSON_Delete(list);
    cJSON_Delete(results);
    return rc == 0 ? 0 : fail("정리");
}

/* ②·③: 정책 등록, 검증, 게시. */
static int apply_and_publish(const ztop_mgmt *m, const char *tenant, const char *policy_set)
{
    char *rego = read_file("policy/quickstart-rules.rego");
    cJSON *cur = NULL;
    cJSON *set = NULL;
    cJSON *resources = cJSON_CreateArray();
    cJSON *results = NULL;
    const cJSON *x;
    const cJSON *set_version = NULL;
    char rev[128];
    int valid = 0;
    int rc = 1;

    if (rego == NULL) {
        goto out;
    }
    step("2) 기본 정책 등록 (POST /mgmt/v1:apply, Policy + PolicySet)");
    /* 이미 있는 정책이면 지금 판(metadata.version)을 넣는다 */
    if (ztop_get_resource(m, "policies", POLICY, &cur) != 0 ||
        ztop_policy_set_with(m, tenant, policy_set, POLICY, 1, &set) != 0) {
        goto out;
    }
    cJSON_AddItemToArray(resources, ztop_policy_resource(tenant, POLICY,
        cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(cur, "metadata"), "version"), rego));
    cJSON_AddItemToArray(resources, set);
    if (ztop_apply(m, resources, &results) != 0) {
        rc = fail("적용");
        goto out;
    }
    cJSON_ArrayForEach(x, results)
    {
        const cJSON *kind = cJSON_GetObjectItemCaseSensitive(x, "kind");
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(x, "name");
        const cJSON *ver = cJSON_GetObjectItemCaseSensitive(x, "version");
        const cJSON *phase = cJSON_GetObjectItemCaseSensitive(x, "phase");
        printf("  %s %s 판 %d %s\n", cJSON_IsString(kind) ? kind->valuestring : "?",
               cJSON_IsString(name) ? name->valuestring : "?", cJSON_IsNumber(ver) ? ver->valueint : -1,
               cJSON_IsString(phase) ? phase->valuestring : "");
        if (cJSON_IsString(kind) && strcmp(kind->valuestring, "PolicySet") == 0) {
            set_version = ver;
        }
    }

    step("3) 검증 (POST /mgmt/v1:validate) 과 게시 (POST /mgmt/v1:publish)");
    if (ztop_validate(m, resources, &valid) != 0 || !valid) {
        rc = fail("검증");
        goto out;
    }
    printf("  검증 통과\n");
    if (set_version == NULL || ztop_publish(m, policy_set, set_version, rev, sizeof(rev)) != 0) {
        rc = fail("게시");
        goto out;
    }
    printf("  게시됨: %s\n", rev);
    rc = 0;
out:
    free(rego);
    cJSON_Delete(cur);
    cJSON_Delete(resources);
    cJSON_Delete(results);
    return rc;
}

int main(int argc, char **argv)
{
    ztop_mgmt m;
    ztop_tls eval_tls;
    const char *tenant;
    const char *eval_url;
    const char *policy_set;
    int do_cleanup = 0;
    int wait;
    int rc = 1;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--cleanup") == 0) {
            do_cleanup = 1;
        } else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
            g_dir = argv[++i];
        } else {
            fprintf(stderr, "알 수 없는 인자: %s (--cleanup, --dir <폴더>)\n", argv[i]);
            return 2;
        }
    }

    /* 접속 정보에 적힌 값 (env.example) */
    memset(&m, 0, sizeof(m));
    tenant = env("ZTOP_TENANT", NULL);
    m.admin_url = env("ZTOP_ADMIN_URL", NULL);
    eval_url = env("ZTOP_EVAL_URL", NULL);
    policy_set = env("ZTOP_POLICY_SET", "ztop-base");
    wait = atoi(env("ZTOP_WAIT_SECONDS", "60"));
    /* 관리 API·토큰: 서버 인증만. 판단 API: PEP 클라이언트 인증서(mTLS) */
    m.tls.ca_file = env_opt("ZTOP_CA_FILE");
    m.tls.connect_to = env_opt("ZTOP_CONNECT_TO");
    m.tls.timeout_seconds = 20;
    eval_tls = m.tls;

    if (ztop_http_init() != 0) {
        return fail("curl 초기화");
    }
    step("1) 토큰 발급 (OAuth 2.0 client credentials)");
    if (ztop_get_token(&m, env("ZTOP_TOKEN_URL", NULL), env("ZTOP_CLIENT_ID", NULL),
                       env("ZTOP_CLIENT_SECRET", NULL)) != 0) {
        rc = fail("토큰 발급");
        goto out;
    }
    if (do_cleanup) {
        rc = cleanup(&m, tenant, policy_set);
        goto out;
    }
    if (apply_and_publish(&m, tenant, policy_set) != 0) {
        goto out;
    }

    step("4) 판단 호출 (POST /access/v1/evaluation) 과 5) 기대 결과 비교");
    eval_tls.cert_file = env("ZTOP_PEP_CERT", NULL);
    eval_tls.key_file = env("ZTOP_PEP_KEY", NULL);
    if (wait_for_policy(&eval_tls, eval_url, wait) != 0) {
        rc = fail("판단 반영 대기");
        goto out;
    }
    rc = compare(&eval_tls, eval_url, tenant);
out:
    if (m.token != NULL) {
        memset(m.token, 0, strlen(m.token));
        free(m.token);
    }
    ztop_http_cleanup();
    return rc;
}
