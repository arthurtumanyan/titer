/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Extracts the target host of a plain HTTP/1.x request (RFC 9112) without
 * consuming it. Strict on purpose: inputs that could be read differently by
 * titer and by the origin server (request smuggling) are rejected.
 */
#ifndef TITER_HTTP_HOST_H
#define TITER_HTTP_HOST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hostname.h"

enum http_host_status {
    HTTP_HOST_OK        = 0,
    HTTP_HOST_MORE      = 1,   /* header block not complete yet */
    HTTP_HOST_NOT_HTTP  = -1,
    HTTP_HOST_MALFORMED = -2,
    HTTP_HOST_TOO_BIG   = -3,  /* no end of headers within max bytes */
};

typedef struct {
    char     method[16];
    bool     host_valid;          /* host[] holds a normalized hostname */
    char     host[TITER_HOST_MAX + 1];
    uint16_t port;                /* port from Host/target, 0 if absent */
    bool     host_differs;        /* absolute-form or CONNECT target with a Host naming another
                                   * authority: an explicit proxy replaces Host, any other
                                   * listener refuses the request */
    bool     target_auth;         /* the target names the authority: absolute-form (http://) or CONNECT, a
                                   * request addressed to a proxy; port is then the target's */
    size_t   head_len;            /* bytes up to and including the empty line */
} http_req;

int http_host_parse(const uint8_t *data, size_t len, size_t max, http_req *r);

/* An unparsed first line: YES for a leading line break or an HTTP/1 version after a method,
 * MAYBE for a possible unfinished method or HTTP request target, NO for other protocols. */
enum http_like { HTTP_LIKE_NO, HTTP_LIKE_MAYBE, HTTP_LIKE_YES };
int http_request_like(const uint8_t *d, size_t n);

/* titer's own name in Via (proxy_name, RFC 9110 7.6.3 received-by): a token of 1..63 bytes */
#define HTTP_VIA_NAME_MAX 64

/* NAME is a valid proxy_name: letters, digits, '.', '_', '-'; 1..63 bytes. */
bool http_via_name_ok(const char *name);

/* A Via field of the head b[0..hl) (as checked by http_host_parse) has an entry received by
 * name (compared without case): the request has passed this titer before, it loops. */
bool http_via_has(const uint8_t *b, size_t hl, const char *name);

/* The Via fields of that head joined by ", " into out (NUL-terminated; "" for none): what a
 * CONNECT to the next proxy carries before titer's own entry. -1 when they do not fit in
 * HTTP_VIA_MAX bytes (more proxies than any real chain has). */
#define HTTP_VIA_MAX 1024
int http_via_collect(const uint8_t *b, size_t hl, char out[HTTP_VIA_MAX]);

/* The field name n[0..nl) (any case) tells a server that the request came through a proxy or
 * from which client: Via, Forwarded, X-Forwarded-*, X-Real-IP and the like. An 'elite'
 * listener leaves these out of every request head titer rewrites. */
bool http_trace_field(const uint8_t *n, size_t nl);

#endif
