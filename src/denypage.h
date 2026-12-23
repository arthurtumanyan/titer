/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The pages titer answers HTTP clients with itself (titer.conf(5) deny_page, error_page): 403 Forbidden for a
 * denied request, 502/504/508 for a connection that failed before anything was relayed; HTML for a client that
 * accepts text/html, else a line of text. A page is the built-in one or a template read from a file with every
 * configuration version; its placeholders {{host}}, {{rule}}, {{client}}, {{time}}, {{id}},
 * {{status}}, {{reason}} and {{detail}} are replaced by the facts of the answer, HTML-escaped. The same for
 * the pages of auth_page (407) and limit_page (429, 503).
 */
#ifndef TITER_DENYPAGE_H
#define TITER_DENYPAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define DP_FILE_MAX   (64u * 1024)      /* bytes of a template */
#define DP_PLACES_MAX 256               /* placeholders in one template */
#define DP_EXTRA_MAX  512               /* bytes of the extra head fields of an answer (Proxy-Status) */

typedef struct denypage denypage;

/* The template of path: a regular file (no link, no FIFO) of 1..DP_FILE_MAX bytes without a NUL,
 * owned by root, owner or the user titer runs as, not writable by group or others, whose {{name}}
 * placeholders all have a known name and number at most DP_PLACES_MAX. NULL with a message in err. */
denypage *dp_load(const char *path, uid_t owner, char *err, size_t errlen);
/* The same for the directive key (its name starts the messages: "error_page PATH: why"). */
denypage *dp_load_as(const char *key, const char *path, uid_t owner, char *err, size_t errlen);
/* The same checks on text (the built-in page, tests): NULL with a message in err. */
denypage *dp_parse(const char *text, size_t len, char *err, size_t errlen);
void dp_free(denypage *p);

/* The facts of a denial; NULL or "" values are written as nothing. */
typedef struct {
    const char *host;                   /* the name asked for */
    const char *rule;                   /* the rule's position ("3"), "default" for the default verdict */
    const char *client;                 /* as client_address writes it */
    const char *time;                   /* UTC, "2026-11-19T10:00:00Z" */
    const char *id;                     /* the connection's number (titerctl conns) */
    const char *status;                 /* the status line's code and phrase, "502 Bad Gateway" */
    const char *reason;                 /* a stable word: the access-log result ("resolve-failed") */
    const char *detail;                 /* one sentence of titer's own on the cause */
} dp_facts;

/* The kinds of page: a denial (deny_page, 403), a failure before anything was relayed (error_page, 502), a proxy
 * login asked for (auth_page, 407), a connection over a limit (limit_page, 429) */
enum { DP_DENY, DP_ERROR, DP_AUTH, DP_LIMIT, DP_KINDS };

/* The answer: a 403 head with Content-Type, Content-Length, Cache-Control: no-store and
 * Connection: close, then the body (none when head_only, a HEAD request): the page of p (NULL: the
 * built-in one) when html, else "Forbidden\n". malloc'd, its length in *n; NULL: out of memory. */
char *dp_answer(const denypage *p, const dp_facts *f, bool html, bool head_only, size_t *n);

/* The general answer: the status line f->status (3 digits, a space, a phrase of letters, digits, spaces and
 * '-'; else 502 Bad Gateway for an error, 403 Forbidden for a denial), the head of dp_answer plus extra (complete
 * head fields, each ending in CRLF, at most DP_EXTRA_MAX bytes; longer: left out), then the page of p (NULL: the
 * built-in error page when error, else the built-in deny page) or a line of text: the phrase, and for an error
 * ": " and f->detail. malloc'd, its length in *n; NULL: out of memory. */
char *dp_answer_ex(const denypage *p, bool error, const dp_facts *f, const char *extra, bool html, bool head_only,
                   size_t *n);

/* The answer of a kind (DP_*): as dp_answer_ex, with the status line f->status (its default by kind: 403, 502, 407,
 * 429), the page of p (NULL: the built-in page of the kind) or a line of text: the phrase, and for any kind but a
 * denial ": " and f->detail.
 */
char *dp_answer_kind(const denypage *p, int kind, const dp_facts *f, const char *extra, bool html, bool head_only,
                     size_t *n);

/* The Proxy-Status field of RFC 9209 with its CRLF: "Proxy-Status: PROXY; error=ERROR; details=\"...\"\r\n", the
 * proxy name as a token when it is one, else as a string ("titer" when empty); error must be a token; details
 * (none when NULL or "") is written as a string of printable ASCII. Its length (without the NUL written after
 * it), 0 when it does not fit in cap or DP_EXTRA_MAX. */
size_t dp_proxy_status(char *out, size_t cap, const char *proxy, const char *error, const char *details);

/* The answers to a connection that failed before anything was relayed, by its access-log result (and, for
 * connect-failed, the errno of the attempt; via_loop: the 'via' proxy answered 508): the HTTP status, the
 * Proxy-Status error type (RFC 9209), a sentence for the page, the SOCKS5 reply code (RFC 1928) and the fatal
 * TLS alert (RFC 8446 6.2) a client whose ClientHello was read gets. */
typedef struct {
    const char *status, *error, *detail;
    uint8_t     socks5, alert;
} dp_failure;
void dp_failure_of(const char *result, int err, bool via_loop, dp_failure *f);

/* The request head b[0..len) (as http_host_parse checked it) accepts text/html: an Accept field
 * names text/html with a q other than 0. Without an Accept field: false. */
bool dp_wants_html(const uint8_t *b, size_t len);

/* The value of an Accept field v[0..vl) names text/html with a q other than 0. */
bool dp_accepts_html(const uint8_t *v, size_t vl);

/* The request head starts with the method HEAD. */
bool dp_head_only(const uint8_t *b, size_t len);

#endif
