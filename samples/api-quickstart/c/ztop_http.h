/*
 * SPDX-FileCopyrightText: 2026 SGA Solutions Co., Ltd.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Purpose: HTTP layer of the C K-ZTOP API quickstart (libcurl + OpenSSL): TLS with an extra CA
 * file, PEM client certificate (mTLS), 429 Retry-After and RFC 9457 problem text.
 */
#ifndef ZTOP_HTTP_H
#define ZTOP_HTTP_H

#include <stddef.h>

/* TLS·연결 설정. 문자열은 호출한 쪽이 가진다(복사하지 않음). */
typedef struct {
    const char *ca_file;   /* 시스템 CA 에 «더해» 믿을 CA(PEM), 없으면 NULL */
    const char *cert_file; /* 클라이언트 인증서(PEM), mTLS 가 아니면 NULL */
    const char *key_file;  /* 그 개인 키(PEM) */
    const char *connect_to; /* 운영자용 curl --connect-to 값(예 "::203.0.113.10:"), 보통 NULL */
    long timeout_seconds;  /* 요청 하나의 최대 시간 */
} ztop_tls;

/* 응답. body 는 NUL 로 끝난다. ztop_response_free 로 푼다. */
typedef struct {
    long status;       /* HTTP 상태, 연결 실패면 0 */
    char *body;
    size_t len;
    char error[256];   /* 연결·TLS 오류 글(status 0 일 때) */
} ztop_response;

/* 프로그램 시작·끝에 한 번 (curl_global_init·cleanup). */
int ztop_http_init(void);
void ztop_http_cleanup(void);

/*
 * 요청 하나. headers 는 "Name: value" 문자열 배열(NULL 로 끝), body 는 NULL 가능.
 * 429 를 받으면 Retry-After(초, 최대 30)만큼 기다렸다 최대 3번 다시 보낸다.
 * 돌려주는 값: 0 응답 받음(4xx·5xx 포함), -1 연결·TLS 실패(res->error 에 설명).
 */
int ztop_http_send(const ztop_tls *tls, const char *method, const char *url,
                   const char *const *headers, const char *body, ztop_response *res);

/* POST + Basic 인증 (토큰 발급용). user·password 는 머리글로만 가고 메모리에서 바로 지운다. */
int ztop_http_send_basic(const ztop_tls *tls, const char *url, const char *user,
                         const char *password, const char *const *headers, const char *body,
                         ztop_response *res);

void ztop_response_free(ztop_response *res);

/* problem+json(title·detail·errors[])을 짧은 글로 out 에 (아니면 본문 앞부분). */
void ztop_problem_text(const ztop_response *res, char *out, size_t out_len);

/* 밀리초 쉬기 (POSIX·Windows). */
void ztop_sleep_ms(long ms);

#endif
