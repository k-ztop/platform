/*
 * SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Purpose: HTTP layer of the C K-ZTOP API quickstart (libcurl + OpenSSL): TLS with an extra CA
 * file, PEM client certificate (mTLS), 429 Retry-After and RFC 9457 problem text.
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "ztop_http.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <curl/curl.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "cJSON.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

#define MAX_429_RETRIES 3

void ztop_sleep_ms(long ms)
{
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
#endif
}

int ztop_http_init(void)
{
    return curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK ? 0 : -1;
}

void ztop_http_cleanup(void)
{
    curl_global_cleanup();
}

void ztop_response_free(ztop_response *res)
{
    free(res->body);
    memset(res, 0, sizeof(*res));
}

/* 받은 본문을 늘려 가며 모은다. */
static size_t on_body(char *data, size_t size, size_t n, void *userp)
{
    ztop_response *res = (ztop_response *)userp;
    size_t add = size * n;
    char *p = (char *)realloc(res->body, res->len + add + 1);
    if (p == NULL) {
        return 0; /* curl 이 CURLE_WRITE_ERROR 로 끝낸다 */
    }
    memcpy(p + res->len, data, add);
    res->body = p;
    res->len += add;
    res->body[res->len] = '\0';
    return add;
}

/*
 * CA 파일을 «더해» 믿기: CURLOPT_CAINFO 는 시스템 CA 를 바꿔 버리므로 쓰지 않고, curl 이 시스템
 * CA 를 읽어 둔 OpenSSL 저장소(X509_STORE)에 CA 파일의 인증서를 더한다. OpenSSL 백엔드 전용.
 */
static CURLcode add_ca_file(CURL *curl, void *sslctx, void *userp)
{
    const char *ca_file = (const char *)userp;
    X509_STORE *store = SSL_CTX_get_cert_store((SSL_CTX *)sslctx);
    BIO *bio = BIO_new_file(ca_file, "r");
    X509 *x;
    int added = 0;
    (void)curl;
    if (bio == NULL) {
        return CURLE_SSL_CACERT_BADFILE;
    }
    while ((x = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
        X509_STORE_add_cert(store, x); /* 이미 있으면 그대로 둔다 */
        X509_free(x);
        added++;
    }
    BIO_free(bio);
    ERR_clear_error(); /* 파일 끝에서 남는 "no start line" 오류 지우기 */
    return added > 0 ? CURLE_OK : CURLE_SSL_CACERT_BADFILE;
}

/* 한 번 보내기. 429 면 *retry_after 에 기다릴 초. */
static int send_once(const ztop_tls *tls, const char *method, const char *url,
                     const char *const *headers, const char *body, const char *userpwd,
                     ztop_response *res, long *retry_after)
{
    CURL *curl = curl_easy_init();
    struct curl_slist *hl = NULL;
    struct curl_slist *ct = NULL;
    CURLcode rc;
    int i;

    if (curl == NULL) {
        snprintf(res->error, sizeof(res->error), "curl_easy_init 실패");
        return -1;
    }
    hl = curl_slist_append(hl, "Accept: application/json");
    for (i = 0; headers != NULL && headers[i] != NULL; i++) {
        hl = curl_slist_append(hl, headers[i]);
    }
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, hl);
    if (body != NULL) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long)strlen(body));
    }
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, on_body);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, res);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, tls->timeout_seconds > 0 ? tls->timeout_seconds : 20L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, res->error);
    if (userpwd != NULL) { /* Basic 인증 (curl 이 base64 로 만든다) */
        curl_easy_setopt(curl, CURLOPT_HTTPAUTH, CURLAUTH_BASIC);
        curl_easy_setopt(curl, CURLOPT_USERPWD, userpwd);
    }
    /* 서버 인증서 확인은 기본으로 켜져 있다 (끄지 말 것) */
    if (tls->ca_file != NULL) {
        if (curl_easy_setopt(curl, CURLOPT_SSL_CTX_FUNCTION, add_ca_file) != CURLE_OK) {
            snprintf(res->error, sizeof(res->error),
                     "이 libcurl 은 OpenSSL 백엔드가 아니라 CA 파일을 더할 수 없음 (README 참고)");
            curl_slist_free_all(hl);
            curl_easy_cleanup(curl);
            return -1;
        }
        curl_easy_setopt(curl, CURLOPT_SSL_CTX_DATA, (void *)tls->ca_file);
    }
    if (tls->cert_file != NULL) { /* mTLS: PEP 클라이언트 인증서 */
        curl_easy_setopt(curl, CURLOPT_SSLCERT, tls->cert_file);
        curl_easy_setopt(curl, CURLOPT_SSLCERTTYPE, "PEM");
        curl_easy_setopt(curl, CURLOPT_SSLKEY, tls->key_file);
        curl_easy_setopt(curl, CURLOPT_SSLKEYTYPE, "PEM");
    }
    if (tls->connect_to != NULL && tls->connect_to[0] != '\0') {
        ct = curl_slist_append(ct, tls->connect_to);
        curl_easy_setopt(curl, CURLOPT_CONNECT_TO, ct);
    }

    rc = curl_easy_perform(curl);
    if (rc == CURLE_OK) {
        curl_off_t ra = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &res->status);
        if (res->status == 429 && curl_easy_getinfo(curl, CURLINFO_RETRY_AFTER, &ra) == CURLE_OK) {
            *retry_after = ra < 1 ? 1 : (ra > 30 ? 30 : (long)ra);
        }
    } else if (res->error[0] == '\0') {
        snprintf(res->error, sizeof(res->error), "%s", curl_easy_strerror(rc));
    }
    curl_slist_free_all(hl);
    curl_slist_free_all(ct);
    curl_easy_cleanup(curl);
    if (res->body == NULL) { /* 본문 없는 응답도 빈 문자열로 */
        res->body = (char *)calloc(1, 1);
    }
    return rc == CURLE_OK ? 0 : -1;
}

static int send_retry(const ztop_tls *tls, const char *method, const char *url,
                      const char *const *headers, const char *body, const char *userpwd,
                      ztop_response *res)
{
    int attempt;
    memset(res, 0, sizeof(*res));
    for (attempt = 0;; attempt++) {
        long wait = 1;
        if (send_once(tls, method, url, headers, body, userpwd, res, &wait) != 0) {
            return -1;
        }
        if (res->status != 429 || attempt >= MAX_429_RETRIES) {
            return 0;
        }
        fprintf(stderr, "  요청 한도 초과(429): %ld초 뒤 다시 보냄\n", wait);
        ztop_response_free(res);
        ztop_sleep_ms(wait * 1000);
    }
}

int ztop_http_send(const ztop_tls *tls, const char *method, const char *url,
                   const char *const *headers, const char *body, ztop_response *res)
{
    return send_retry(tls, method, url, headers, body, NULL, res);
}

int ztop_http_send_basic(const ztop_tls *tls, const char *url, const char *user,
                         const char *password, const char *const *headers, const char *body,
                         ztop_response *res)
{
    size_t n = strlen(user) + strlen(password) + 2;
    char *up = (char *)malloc(n);
    int rc;
    if (up == NULL) {
        memset(res, 0, sizeof(*res));
        snprintf(res->error, sizeof(res->error), "메모리 부족");
        return -1;
    }
    snprintf(up, n, "%s:%s", user, password);
    rc = send_retry(tls, "POST", url, headers, body, up, res);
    memset(up, 0, n); /* 비밀 값은 쓰고 바로 지운다 */
    free(up);
    return rc;
}

void ztop_problem_text(const ztop_response *res, char *out, size_t out_len)
{
    cJSON *p = res->body != NULL ? cJSON_Parse(res->body) : NULL;
    const cJSON *title = cJSON_GetObjectItemCaseSensitive(p, "title");
    const cJSON *detail = cJSON_GetObjectItemCaseSensitive(p, "detail");
    const cJSON *errors = cJSON_GetObjectItemCaseSensitive(p, "errors");
    const cJSON *e;
    size_t n;

    if (!cJSON_IsObject(p) || (!cJSON_IsString(title) && !cJSON_IsString(detail))) {
        /* problem 이 아니면 본문 앞 200자 */
        snprintf(out, out_len, "%.200s", res->body != NULL && res->body[0] != '\0' ? res->body : res->error);
        cJSON_Delete(p);
        return;
    }
    n = (size_t)snprintf(out, out_len, "%s: %s", cJSON_IsString(title) ? title->valuestring : "",
                         cJSON_IsString(detail) ? detail->valuestring : "");
    cJSON_ArrayForEach(e, errors)
    {
        const cJSON *path = cJSON_GetObjectItemCaseSensitive(e, "path");
        const cJSON *code = cJSON_GetObjectItemCaseSensitive(e, "code");
        const cJSON *msg = cJSON_GetObjectItemCaseSensitive(e, "message");
        if (n >= out_len) {
            break;
        }
        n += (size_t)snprintf(out + n, out_len - n, "\n  - %s %s: %s",
                              cJSON_IsString(path) ? path->valuestring : "",
                              cJSON_IsString(code) ? code->valuestring : "",
                              cJSON_IsString(msg) ? msg->valuestring : "");
    }
    cJSON_Delete(p);
}
