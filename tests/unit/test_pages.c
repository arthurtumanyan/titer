/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The router's own pages (src/pages.c, pages_host): the table of paths, the methods, the heads, the templates with
 * the facts of the visit only, and nothing of the request in an answer.
 * proves: F-PAGES-HOST
 */
#include <stdio.h>
#include <string.h>
#include "t.h"
#include "../../src/pages.h"

static sbuf g;
static int pg;

static const char *ask(const pages_ctx *x, const char *req)
{
    sbuf_free(&g);
    sbuf_init(&g, 1 << 20);
    pg = pages_answer(x, (const uint8_t *)req, strlen(req), &g);
    return g.p ? g.p : "";
}

int main(void)
{
    if (!FEAT_pages)
        return T_DONE();
    char e[200];
    static const char DT[] = "<p>D host=[{{host}}] client=[{{client}}] rule=[{{rule}}] id=[{{id}}] t=[{{time}}]</p>\n";
    static const char AT[] = "<p>A status=[{{status}}] reason=[{{reason}}] host=[{{host}}]</p>\n";
    denypage *dp = dp_parse(DT, sizeof DT - 1, e, sizeof e), *ap = dp_parse(AT, sizeof AT - 1, e, sizeof e);
    CHECK(dp && ap);
    pages_ctx x = { .deny = dp, .auth = ap, .client = "192.0.2.7", .time = "2026-12-22T10:00:00Z" };
    const char *a = ask(&x, "GET / HTTP/1.1\r\nHost: pg.lab.test\r\n\r\n");
    CHECK_EQ(pg, PG_INDEX);
    CHECK(!strncmp(a, "HTTP/1.1 200 OK\r\n", 17) && strstr(a, "This network's router") && !strstr(a, "pg.lab.test"));
    static const char *const H[] = { "Cache-Control: no-store\r\n", "X-Content-Type-Options: nosniff\r\n",
        ("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'; "
         "base-uri 'none'; form-action 'none'\r\n"), "Referrer-Policy: no-referrer\r\n",
        "Cross-Origin-Resource-Policy: same-origin\r\n", "Connection: close\r\n" };
    for (size_t i = 0; i < sizeof H / sizeof H[0]; i++)
        CHECK(strstr(a, H[i]) != NULL);
    a = ask(&x, "GET /index.html HTTP/1.0\r\n\r\n");
    CHECK_EQ(pg, PG_INDEX);
    a = ask(&x, "GET /denied?h=<script>MARK HTTP/1.1\r\nHost: pg.lab.test\r\nCookie: MARK2\r\n\r\n");
    CHECK_EQ(pg, PG_DENIED);
    CHECK(!strncmp(a, "HTTP/1.1 403 Forbidden\r\n", 24) && strstr(a, "D host=[] client=[192.0.2.7] rule=[] id=[] "
                                                                     "t=[2026-12-22T10:00:00Z]") && !strstr(a, "MARK"));
    a = ask(&x, "GET /sign-in HTTP/1.1\r\n\r\n");
    CHECK_EQ(pg, PG_SIGNIN);
    CHECK(!strncmp(a, "HTTP/1.1 200 OK\r\n", 17) &&
          strstr(a, "A status=[407 Proxy Authentication Required] reason=[auth-required] host=[]"));
    /* the built-in pages: a fixed phrase for the site, the statement that the router asks for no password on a page */
    pages_ctx b = { .client = "192.0.2.7", .time = "t" };
    a = ask(&b, "GET /sign-in HTTP/1.1\r\n\r\n");
    CHECK(strstr(a, "the router never asks for a password on a web page") && strstr(a, "the requested site"));
    a = ask(&b, "GET /denied HTTP/1.1\r\n\r\n");
    CHECK(!strncmp(a, "HTTP/1.1 403 ", 13) && strstr(a, "Access denied"));
    /* HEAD: the head and its length, no body */
    a = ask(&x, "HEAD /denied HTTP/1.1\r\n\r\n");
    const char *end = strstr(a, "\r\n\r\n");
    CHECK(end && !end[4] && !strstr(a, "Content-Length: 0\r\n"));
    /* other methods 405, other paths 404 without the path */
    static const char *const M[] = { "POST", "PUT", "OPTIONS", "DELETE", "CONNECT", "TRACE", "get" };
    for (size_t i = 0; i < sizeof M / sizeof M[0]; i++) {
        char r[80];
        snprintf(r, sizeof r, "%s / HTTP/1.1\r\n\r\n", M[i]);
        a = ask(&x, r);
        CHECK(pg == PG_METHOD && !strncmp(a, "HTTP/1.1 405 ", 13) && strstr(a, "Allow: GET, HEAD\r\n"));
    }
    static const char *const NF[] = {
        "/%2e%2e/x", "//denied", "/denied/", "/DENIED", "/./denied", "/denied%00", "/a\\b", "/x", "/sign-in.html",
        "/denied;x", "/den<i>ed", "/a/../denied",
    };
    for (size_t i = 0; i < sizeof NF / sizeof NF[0]; i++) {
        char r[400];
        snprintf(r, sizeof r, "GET %s HTTP/1.1\r\n\r\n", NF[i]);
        a = ask(&x, r);
        if (pg != PG_NOTFOUND)
            fprintf(stderr, "%s: %d\n", NF[i], pg);
        const char *body = strstr(a, "\r\n\r\n");                  /* the body: nothing of the path */
        CHECK(pg == PG_NOTFOUND && !strncmp(a, "HTTP/1.1 404 ", 13) && body && !strcmp(body + 4, "Not Found\n"));
    }
    char longp[400] = "GET /";
    memset(longp + 5, 'a', 300);
    strcpy(longp + 305, " HTTP/1.1\r\n\r\n");
    a = ask(&x, longp);
    CHECK_EQ(pg, PG_NOTFOUND);
    a = ask(&x, "GARBAGE");
    CHECK_EQ(pg, PG_NOTFOUND);
    a = ask(&x, "GET http://pg.lab.test/denied HTTP/1.1\r\n\r\n");     /* an absolute target: its path */
    CHECK_EQ(pg, PG_DENIED);
    sbuf_free(&g);
    dp_free(dp);
    dp_free(ap);
    return T_DONE();
}
