/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Header privacy for plain HTTP (rule actions 'header' and 'response'; feature "headers"): the
 * request head is rewritten before it is sent, the response head before the client sees it.
 * One request per connection: both heads get "Connection: close", and the request body is
 * framed (Content-Length or chunked) so that nothing after the first request reaches the
 * server unrewritten. A protocol upgrade (WebSocket) keeps Upgrade and "Connection: upgrade";
 * after a 101 response both directions pass unchanged. Pure functions over bytes, for tests
 * and fuzzing; proxy.c does the I/O.
 *
 *   header anonymous              the preset below
 *   header remove NAME[,NAME...]  request fields; "x-forwarded-*" is a prefix
 *   header set NAME=VALUE         replaces the field; %XX in VALUE is a byte (%20 a space)
 *   response remove NAME[,...]    response fields
 */
#ifndef TITER_HEADERS_H
#define TITER_HEADERS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define HDR_NAMES_MAX  32       /* names per direction in one rule */
#define HDR_SETS_MAX   8        /* 'header set' per rule */
#define HDR_NAME_MAX   64
#define HDR_VALUE_MAX  256
/* what a rewrite may add to a head: the set fields, the preset's User-Agent, Via, Connection: close */
#define HDR_GROW (HDR_SETS_MAX * (HDR_NAME_MAX + HDR_VALUE_MAX + 4) + 64 + 80)

typedef struct {
    char *name;                 /* lower case; for a prefix without the '*' */
    bool  prefix;
} hdr_name;

typedef struct {
    char *name;                 /* as written */
    char *value;                /* decoded */
} hdr_set;

typedef struct hdr_policy {
    bool     anonymous;
    uint8_t  n_rm, n_set, n_resp;
    hdr_name *rm, *resp;        /* request and response fields to remove */
    hdr_set  *set;
} hdr_policy;

/* One action word: response false: 'header SUB [ARG]', true: 'response SUB ARG'. *p is
 * allocated on first use. */
bool hdr_policy_add(hdr_policy **p, bool response, const char *sub, const char *arg, char *err, size_t errlen);
void hdr_policy_free(hdr_policy *p);
/* The actions in rule syntax, each with a leading space (rule_describe_actions). */
void hdr_policy_describe(const hdr_policy *p, char *out, size_t outlen);

/* Where the request ends: its body, by Content-Length or chunked coding (RFC 9112 6, 7.1). */
typedef struct {
    uint8_t  mode;              /* HB_NONE, HB_LENGTH, HB_CHUNKED */
    uint8_t  st;                /* chunked: the parser's state */
    bool     done;
    uint8_t  digits;
    uint64_t left;              /* bytes of the body (length) or of the chunk (chunked) */
} hdr_body;

enum { HB_NONE, HB_LENGTH, HB_CHUNKED };
enum { HDR_OK = 0, HDR_MORE = 1, HDR_BAD = -1, HDR_TOO_BIG = -2 };
enum { HR_INTERIM, HR_FINAL, HR_SWITCHED };     /* a response head: 1xx but 101, final, 101 */

/* The request head b[0..hl), already checked by http_host_parse, rewritten into out: the
 * policy's fields removed and set, hop-by-hop fields (Connection and those it names,
 * Keep-Alive, Proxy-Connection, Upgrade, TE) left out, Connection: close added. HDR_BAD when
 * the body's length is ambiguous (Content-Length and Transfer-Encoding, more than one
 * Content-Length, a coding other than chunked) or out (cap >= hl + HDR_GROW) is too small.
 * *upgrade: the request asks for a protocol upgrade (GET, HTTP/1.1, no body, Upgrade named by
 * Connection, no 'header remove upgrade'); then Upgrade stays and Connection: upgrade is added.
 * via: titer's proxy_name, added as "Via: 1.1 via" unless the policy removes or sets Via (the
 * 'anonymous' preset does), via is NULL or elite is set. elite (the listener's 'elite'): the
 * fields http_trace_field names are left out too ('header set' still adds what it names). */
int hdr_request(const uint8_t *b, size_t hl, const hdr_policy *p, const char *via, bool elite, uint8_t *out, size_t cap,
                size_t *outlen, hdr_body *body, bool *upgrade);

/* A response head at the start of b[0..n): HDR_MORE, HDR_BAD, HDR_TOO_BIG (no end within max)
 * or HDR_OK with its length in *used, its rewrite in out (cap >= *used + HDR_GROW): the policy's
 * fields and hop-by-hop fields removed, Connection: close added to a final response. *kind:
 * HR_INTERIM (another head follows), HR_FINAL, or HR_SWITCHED (101: upgrade is the request's
 * *upgrade, else HDR_BAD; Upgrade must be there and stays, Connection: upgrade is added). */
int hdr_response(const uint8_t *b, size_t n, size_t max, const hdr_policy *p, bool upgrade, uint8_t *out,
                 size_t cap, size_t *used, size_t *outlen, uint8_t *kind);

/* Where the body of the final response head b[0..hl) (checked by hdr_response) ends, as body for
 * hdr_body_feed: none for a HEAD request (head_req), 1xx, 204 and 304, else by chunked coding or
 * Content-Length (RFC 9112 6.3). false: it ends when the server closes (no length, or one that is
 * not sure: Content-Length and Transfer-Encoding, two lengths, another coding). */
bool hdr_response_body(const uint8_t *b, size_t hl, bool head_req, hdr_body *body);

/* How many bytes of d[0..n) belong to the body; the rest comes after the request (pipelined)
 * and is not sent. -1: a malformed chunked body. */
ssize_t hdr_body_feed(hdr_body *s, const uint8_t *d, size_t n);

#endif
