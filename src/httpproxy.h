/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The explicit HTTP proxy (titer.conf(5) listen ... proxy; feature "httpproxy"): the request a
 * client sends to a proxy, its login, and the request passed on to the server. Pure functions
 * over bytes, for tests and fuzzing; proxy.c does the rest.
 *
 *   CONNECT host:port HTTP/1.1      a tunnel; titer answers 200 and reads the TLS hello inside
 *   GET http://host[:port]/p HTTP/1.1   a plain HTTP request, passed on as GET /p (one per connection)
 */
#ifndef TITER_HTTPPROXY_H
#define TITER_HTTPPROXY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "http_host.h"
#include "users.h"

typedef struct {
    http_req r;                     /* method, host (when a valid name), head_len */
    bool     connect;               /* CONNECT; else an absolute-form request */
    char     target[TITER_HOST_MAX + 1];   /* the host as written: a name, an IPv4 or IPv6 address (no brackets) */
    uint16_t port;                  /* the target's port (80 for http:// without one) */
    size_t   path_off, path_len;    /* absolute form: the path and query in the request line ("" = "/") */
    bool     has_auth;              /* a Proxy-Authorization: Basic header was there and decoded */
    char     user[PX_USER_MAX], pass[PX_PASS_MAX];
} px_req;

enum { PX_OK = 0, PX_MORE = 1, PX_BAD = -1, PX_TOO_BIG = -2, PX_NOT_PROXY = -3 };

/* The request head at b[0..n): PX_OK, PX_MORE, PX_BAD (malformed, or not CONNECT and not an
 * absolute http:// target: PX_NOT_PROXY), PX_TOO_BIG (no end of the head within max). */
int px_parse(const uint8_t *b, size_t n, size_t max, px_req *q);

/* The head to send to the server for an absolute-form request: origin-form request line; Host
 * from the target (the client's Host is replaced, RFC 9112 7.2); Proxy-Authorization,
 * Proxy-Connection, Connection and Keep-Alive left out; "Via: 1.1 via" (titer's proxy_name; none
 * when via is NULL) and Connection: close added. elite (the listener's 'elite'): no Via, and
 * the fields http_trace_field names left out. Returns its length, 0 if cap is too small. */
size_t px_rewrite(const uint8_t *b, const px_req *q, const char *via, bool elite, uint8_t *out, size_t cap);

#endif
