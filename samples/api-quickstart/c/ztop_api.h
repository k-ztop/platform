/*
 * SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Purpose: K-ZTOP API calls for the C quickstart: token, get, apply, validate, publish,
 * delete (management API) and evaluation (decision API, mTLS).
 */
#ifndef ZTOP_API_H
#define ZTOP_API_H

#include "cJSON.h"
#include "ztop_http.h"

/* 관리 API 접속: 주소(끝의 /mgmt/v1 은 빼고), 액세스 토큰, TLS. */
typedef struct {
    const char *admin_url;
    char *token;       /* ztop_get_token 이 채운다, free 로 푼다 */
    ztop_tls tls;
} ztop_mgmt;

/* 판단 하나: decision 0·1, reason_codes 를 쉼표로 이은 글. error 가 비어 있지 않으면 실패. */
typedef struct {
    int decision;
    char reasons[256];
    char error[256];
} ztop_outcome;

/*
 * 모든 함수: 0 성공, -1 실패. 실패하면 stderr 에 이유(HTTP 상태와 problem 글)를 쓴다.
 */

/* ① 토큰 발급 (OAuth 2.0 client credentials). 성공하면 m->token 을 채운다. */
int ztop_get_token(ztop_mgmt *m, const char *token_url, const char *client_id,
                   const char *client_secret);

/* 리소스 조회 GET /mgmt/v1/{kind}/{name}. *out 에 객체(없으면 NULL, 404 도 성공). */
int ztop_get_resource(const ztop_mgmt *m, const char *kind, const char *name, cJSON **out);

/* ② 적용 POST /mgmt/v1:apply. resources 는 배열. *results 에 응답의 results 배열(복사본). */
int ztop_apply(const ztop_mgmt *m, const cJSON *resources, cJSON **results);

/* ③ 검증 POST /mgmt/v1:validate. 통과면 *valid=1, 아니면 0 이고 문제를 stderr 에 쓴다. */
int ztop_validate(const ztop_mgmt *m, const cJSON *resources, int *valid);

/* ③ 게시 POST /mgmt/v1:publish. revision(길이 rev_len)에 bundle_revision. */
int ztop_publish(const ztop_mgmt *m, const char *policy_set, const cJSON *version,
                 char *revision, size_t rev_len);

/* 삭제 DELETE /mgmt/v1/{kind}/{name}. *status 에 204(삭제) 또는 404(없음). */
int ztop_delete(const ztop_mgmt *m, const char *kind, const char *name, long *status);

/* Policy 리소스 (version 은 이미 있을 때만, 없으면 NULL). */
cJSON *ztop_policy_resource(const char *tenant, const char *name, const cJSON *version,
                            const char *rego);

/* 지금 정책 세트에 policy 를 넣거나(add=1) 뺀(add=0) PolicySet 리소스. */
int ztop_policy_set_with(const ztop_mgmt *m, const char *tenant, const char *policy_set,
                         const char *policy, int add, cJSON **out);

/*
 * ④ 판단 POST /access/v1/evaluation. tls 에 PEP 클라이언트 인증서(mTLS)를 넣는다.
 * 4xx·5xx 응답도 0 을 돌려주고 out->error 에 "HTTP 403 …" 처럼 적는다.
 */
int ztop_evaluate(const ztop_tls *tls, const char *eval_url, const char *request_id,
                  const char *request_json, ztop_outcome *out);

#endif
