/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The router's own pages (titer.conf(5) pages_host; build feature pages): the answers titer writes itself for the
 * host pages_host names, before any rule (src/inthost.h says which requests name it). GET and HEAD of a fixed table of
 * paths: / and /index.html (a neutral page), /denied (deny_page, 403), /sign-in (auth_page, informative, 200); the
 * further paths through a callback; every other path 404, another
 * method 405. Nothing of the request is written into an answer: the facts of a page are the
 * visitor's own address and the time, and fixed words. No file is read here: the templates were read at the load.
 */
#ifndef TITER_PAGES_H
#define TITER_PAGES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "denypage.h"
#include "sbuf.h"

#define PAGES_PATH_MAX 255

/* what an answer was: the label of titer_internal_pages_total{page} */
enum {
    PG_INDEX, PG_DENIED, PG_SIGNIN,
    PG_NOTFOUND, PG_METHOD, PG_MISDIRECTED, PG_N
};
extern const char *const PAGES_NAME[PG_N];

typedef struct {
    const denypage *deny, *auth;        /* the templates of deny_page and auth_page (NULL: the built-in pages) */
    const char *client, *time;          /* the visitor's address as client_address writes it, UTC */
    bool tls;                           /* the request came over TLS */
    const void *arg;
} pages_ctx;

/* The answer to the request head req[0..len) (its request line is read; a body is never read), appended to out with
 * Connection: close: its PG_*. */
int pages_answer(const pages_ctx *x, const uint8_t *req, size_t len, sbuf *out);

/* The head of every answer of the pages host: status, type, length, no-store (or, for an asset, no-cache and etag), the
 * Content-Security-Policy of the pages (inline styles, images of the same origin, no framing, no forms), nosniff,
 * Referrer-Policy no-referrer, Cross-Origin-Resource-Policy same-origin, extra (whole fields with CRLF) and
 * Connection: close. */
void pages_head(sbuf *out, const char *status, const char *type, size_t len, const char *etag, const char *extra);

/* The path of a request line's target (its query and fragment cut; an absolute-form target's scheme and authority
 * taken off) into path, the method into method: false when the line cannot be read or the path is longer than
 * PAGES_PATH_MAX. */
bool pages_request_line(const uint8_t *req, size_t len, char *method, size_t mcap, char path[PAGES_PATH_MAX + 1]);

#endif
