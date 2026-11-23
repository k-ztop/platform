/*
 * SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Purpose: K-ZTOP API calls for the C quickstart: token, get, apply, validate, publish,
 * delete (management API) and evaluation (decision API, mTLS).
 */
#include "ztop_api.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* 실패 알림: "실패 내용 HTTP 상태" 와 problem 글. */
static void report(const char *what, const ztop_response *res)
{
    char text[1024];
    ztop_problem_text(res, text, sizeof(text));
    if (res->status == 0) {
        fprintf(stderr, "  %s: 연결 실패 (%s)\n", what, res->error);
    } else {
        fprintf(stderr, "  %s: HTTP %ld\n  %s\n", what, res->status, text);
    }
}

/* Authorization·Content-Type 머리글을 붙여 관리 API 를 부른다. */
static int mgmt_call(const ztop_mgmt *m, const char *method, const char *path, const cJSON *body,
                     ztop_response *res)
{
    char url[1024];
    char *auth;
    char *json = NULL;
    const char *headers[3];
    size_t n = strlen(m->token) + 32;
    int rc;

    snprintf(url, sizeof(url), "%s%s", m->admin_url, path);
    auth = (char *)malloc(n);
    if (auth == NULL) {
        return -1;
    }
    snprintf(auth, n, "Authorization: Bearer %s", m->token);
    headers[0] = auth;
    headers[1] = body != NULL ? "Content-Type: application/json" : NULL;
    headers[2] = NULL;
    if (body != NULL) {
        json = cJSON_PrintUnformatted(body);
    }
    rc = ztop_http_send(&m->tls, method, url, headers, json, res);
    free(json);
    free(auth);
    return rc;
}

int ztop_get_token(ztop_mgmt *m, const char *token_url, const char *client_id,
                   const char *client_secret)
{
    /* ID·비밀 값은 Basic 인증 머리글로만 보낸다 (주소·로그에 남기지 않음) */
    static const char *const headers[] = {"Content-Type: application/x-www-form-urlencoded", NULL};
    ztop_response res;
    cJSON *t = NULL;
    const cJSON *tok;
    const cJSON *exp;
    int ret = -1;

    if (ztop_http_send_basic(&m->tls, token_url, client_id, client_secret, headers,
                             "grant_type=client_credentials", &res) != 0 || res.status != 200) {
        report("토큰 발급", &res);
        goto out;
    }
    t = cJSON_Parse(res.body);
    tok = cJSON_GetObjectItemCaseSensitive(t, "access_token");
    exp = cJSON_GetObjectItemCaseSensitive(t, "expires_in");
    if (!cJSON_IsString(tok)) {
        fprintf(stderr, "  토큰 응답에 access_token 이 없음\n");
        goto out;
    }
    m->token = (char *)malloc(strlen(tok->valuestring) + 1);
    if (m->token == NULL) {
        goto out;
    }
    strcpy(m->token, tok->valuestring);
    printf("  받음: 유효 %d초\n", cJSON_IsNumber(exp) ? exp->valueint : -1);
    ret = 0;
out:
    cJSON_Delete(t);
    if (res.body != NULL) {
        memset(res.body, 0, res.len); /* 토큰이 든 응답 지우기 */
    }
    ztop_response_free(&res);
    return ret;
}

int ztop_get_resource(const ztop_mgmt *m, const char *kind, const char *name, cJSON **out)
{
    char path[512];
    ztop_response res;
    *out = NULL;
    snprintf(path, sizeof(path), "/mgmt/v1/%s/%s", kind, name);
    if (mgmt_call(m, "GET", path, NULL, &res) != 0 || (res.status != 200 && res.status != 404)) {
        report(path, &res);
        ztop_response_free(&res);
        return -1;
    }
    if (res.status == 200) {
        *out = cJSON_Parse(res.body);
    }
    ztop_response_free(&res);
    return 0;
}

int ztop_apply(const ztop_mgmt *m, const cJSON *resources, cJSON **results)
{
    ztop_response res;
    cJSON *body = cJSON_CreateObject();
    cJSON *r;
    int rc;
    *results = NULL;
    cJSON_AddItemReferenceToObject(body, "resources", (cJSON *)resources);
    rc = mgmt_call(m, "POST", "/mgmt/v1:apply", body, &res);
    cJSON_Delete(body);
    if (rc != 0 || res.status != 200) {
        report("적용", &res);
        ztop_response_free(&res);
        return -1;
    }
    r = cJSON_Parse(res.body);
    *results = cJSON_DetachItemFromObjectCaseSensitive(r, "results");
    cJSON_Delete(r);
    ztop_response_free(&res);
    return cJSON_IsArray(*results) ? 0 : -1;
}

int ztop_validate(const ztop_mgmt *m, const cJSON *resources, int *valid)
{
    ztop_response res;
    cJSON *body = cJSON_CreateObject();
    cJSON *v;
    const cJSON *r;
    const cJSON *i;
    int rc;
    cJSON_AddItemReferenceToObject(body, "resources", (cJSON *)resources);
    rc = mgmt_call(m, "POST", "/mgmt/v1:validate", body, &res);
    cJSON_Delete(body);
    if (rc != 0 || res.status != 200) {
        report("검증", &res);
        ztop_response_free(&res);
        return -1;
    }
    v = cJSON_Parse(res.body);
    *valid = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(v, "valid"));
    /* 통과하지 못하면 results[].issues[] 의 path·code·message 를 보여 준다 */
    cJSON_ArrayForEach(r, cJSON_GetObjectItemCaseSensitive(v, "results"))
    {
        cJSON_ArrayForEach(i, cJSON_GetObjectItemCaseSensitive(r, "issues"))
        {
            const cJSON *p = cJSON_GetObjectItemCaseSensitive(i, "path");
            const cJSON *c = cJSON_GetObjectItemCaseSensitive(i, "code");
            const cJSON *msg = cJSON_GetObjectItemCaseSensitive(i, "message");
            fprintf(stderr, "  %s %s: %s\n", cJSON_IsString(p) ? p->valuestring : "",
                    cJSON_IsString(c) ? c->valuestring : "", cJSON_IsString(msg) ? msg->valuestring : "");
        }
    }
    cJSON_Delete(v);
    ztop_response_free(&res);
    return 0;
}

int ztop_publish(const ztop_mgmt *m, const char *policy_set, const cJSON *version, char *revision,
                 size_t rev_len)
{
    ztop_response res;
    cJSON *body = cJSON_CreateObject();
    cJSON *r;
    const cJSON *rev;
    int rc;
    cJSON_AddStringToObject(body, "policy_set", policy_set);
    cJSON_AddItemToObject(body, "version", cJSON_Duplicate(version, 1));
    rc = mgmt_call(m, "POST", "/mgmt/v1:publish", body, &res);
    cJSON_Delete(body);
    if (rc == 0 && res.status == 202) {
        /* 결재가 켜진 설치본: 승인을 기다림 (공개 데모는 결재 꺼짐) */
        fprintf(stderr, "  게시가 결재를 기다립니다(approval_required). 운영 쪽에 문의하세요.\n");
        ztop_response_free(&res);
        return -1;
    }
    if (rc != 0 || res.status != 200) {
        report("게시", &res);
        ztop_response_free(&res);
        return -1;
    }
    r = cJSON_Parse(res.body);
    rev = cJSON_GetObjectItemCaseSensitive(r, "bundle_revision");
    snprintf(revision, rev_len, "%s", cJSON_IsString(rev) ? rev->valuestring : "?");
    cJSON_Delete(r);
    ztop_response_free(&res);
    return 0;
}

int ztop_delete(const ztop_mgmt *m, const char *kind, const char *name, long *status)
{
    char path[512];
    ztop_response res;
    snprintf(path, sizeof(path), "/mgmt/v1/%s/%s", kind, name);
    if (mgmt_call(m, "DELETE", path, NULL, &res) != 0 || (res.status != 204 && res.status != 404)) {
        report(path, &res);
        ztop_response_free(&res);
        return -1;
    }
    *status = res.status;
    ztop_response_free(&res);
    return 0;
}

/* {"apiVersion":"kr.ztop/v1","kind":…,"metadata":…,"spec":…} */
static cJSON *resource(const char *kind, cJSON *meta, cJSON *spec)
{
    cJSON *r = cJSON_CreateObject();
    cJSON_AddStringToObject(r, "apiVersion", "kr.ztop/v1");
    cJSON_AddStringToObject(r, "kind", kind);
    cJSON_AddItemToObject(r, "metadata", meta);
    cJSON_AddItemToObject(r, "spec", spec);
    return r;
}

cJSON *ztop_policy_resource(const char *tenant, const char *name, const cJSON *version, const char *rego)
{
    cJSON *meta = cJSON_CreateObject();
    cJSON *spec = cJSON_CreateObject();
    cJSON *src = cJSON_CreateObject();
    cJSON_AddStringToObject(meta, "tenant_id", tenant);
    cJSON_AddStringToObject(meta, "name", name);
    if (version != NULL) { /* 이미 있는 정책: 지금 판을 넣어야 바꿀 수 있다 (안 넣으면 409) */
        cJSON_AddItemToObject(meta, "version", cJSON_Duplicate(version, 1));
    }
    cJSON_AddStringToObject(spec, "engine", "opa");
    cJSON_AddStringToObject(spec, "language", "rego");
    cJSON_AddStringToObject(src, "inline", rego);
    cJSON_AddItemToObject(spec, "source", src);
    return resource("Policy", meta, spec);
}

int ztop_policy_set_with(const ztop_mgmt *m, const char *tenant, const char *policy_set,
                         const char *policy, int add, cJSON **out)
{
    cJSON *cur = NULL;
    cJSON *spec;
    cJSON *list;
    cJSON *meta;
    const cJSON *cmeta;
    int i;

    *out = NULL;
    if (ztop_get_resource(m, "policy-sets", policy_set, &cur) != 0) {
        return -1;
    }
    if (cur == NULL) {
        fprintf(stderr, "  정책 세트 %s 가 없음\n", policy_set);
        return -1;
    }
    /* spec 은 조회한 그대로 두고 policies 목록만 고친다 */
    spec = cJSON_DetachItemFromObjectCaseSensitive(cur, "spec");
    list = cJSON_GetObjectItemCaseSensitive(spec, "policies");
    if (!cJSON_IsArray(list)) {
        list = cJSON_AddArrayToObject(spec, "policies");
    }
    for (i = cJSON_GetArraySize(list) - 1; i >= 0; i--) {
        const cJSON *p = cJSON_GetArrayItem(list, i);
        if (cJSON_IsString(p) && strcmp(p->valuestring, policy) == 0) {
            cJSON_DeleteItemFromArray(list, i);
        }
    }
    if (add) {
        cJSON_AddItemToArray(list, cJSON_CreateString(policy));
    }
    cmeta = cJSON_GetObjectItemCaseSensitive(cur, "metadata");
    meta = cJSON_CreateObject();
    cJSON_AddStringToObject(meta, "tenant_id", tenant);
    cJSON_AddItemToObject(meta, "name", cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(cmeta, "name"), 1));
    cJSON_AddItemToObject(meta, "version", cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(cmeta, "version"), 1));
    *out = resource("PolicySet", meta, spec);
    cJSON_Delete(cur);
    return 0;
}

int ztop_evaluate(const ztop_tls *tls, const char *eval_url, const char *request_id,
                  const char *request_json, ztop_outcome *out)
{
    ztop_response res;
    char rid[256];
    const char *headers[3];
    cJSON *d;
    const cJSON *dec;
    const cJSON *rc;

    memset(out, 0, sizeof(*out));
    /* 인증은 PEP 클라이언트 인증서(mTLS)로만: Authorization 머리글 없음. X-Request-ID 는 선택. */
    snprintf(rid, sizeof(rid), "X-Request-ID: %s", request_id);
    headers[0] = "Content-Type: application/json";
    headers[1] = rid;
    headers[2] = NULL;
    if (ztop_http_send(tls, "POST", eval_url, headers, request_json, &res) != 0) {
        snprintf(out->error, sizeof(out->error), "연결 실패: %.200s", res.error);
        ztop_response_free(&res);
        return -1;
    }
    if (res.status != 200) {
        char text[200];
        ztop_problem_text(&res, text, sizeof(text));
        snprintf(out->error, sizeof(out->error), "HTTP%ld %s", res.status, text);
        ztop_response_free(&res);
        return 0;
    }
    /* {"decision": true|false, "context": {"reason_codes": [...]}} */
    d = cJSON_Parse(res.body);
    dec = cJSON_GetObjectItemCaseSensitive(d, "decision");
    if (!cJSON_IsBool(dec)) {
        snprintf(out->error, sizeof(out->error), "응답에 decision 없음");
    } else {
        size_t n = 0;
        out->decision = cJSON_IsTrue(dec);
        cJSON_ArrayForEach(rc, cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(d, "context"), "reason_codes"))
        {
            if (cJSON_IsString(rc) && n < sizeof(out->reasons)) {
                n += (size_t)snprintf(out->reasons + n, sizeof(out->reasons) - n, "%s%s", n ? "," : "", rc->valuestring);
            }
        }
    }
    cJSON_Delete(d);
    ztop_response_free(&res);
    return 0;
}
