/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The router's own pages (titer.conf(5) pages_host); see pages.h.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pages.h"

const char *const PAGES_NAME[PG_N] = {
    "index", "denied", "sign-in",
    "not-found", "method", "misdirected"
};

/* the look of the CA page and the built-in pages: a card, light or dark, nothing loaded from elsewhere */
static const char INDEX[] =
    "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>This network's router</title>\n"
    "<style>:root{color-scheme:light dark;--fg:#1f2328;--bg:#f2f3f5;--card:#fff;--line:#d8dee4;--acc:#0969da}"
    "@media(prefers-color-scheme:dark){:root{--fg:#e6edf3;--bg:#0f1115;--card:#1a1d24;--line:#353b45;--acc:#4493f8}}"
    "*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;"
    "padding:1.5rem 1rem;font:16px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;color:var(--fg);"
    "background:var(--bg)}main{width:100%;max-width:36rem;background:var(--card);border:1px solid var(--line);"
    "border-top:4px solid var(--acc);border-radius:12px;padding:1.5rem}h1{margin:0 0 .5rem;font-size:1.4rem}"
    "p{margin:0}</style>\n</head>\n<body><main><h1>This network's router</h1>\n"
    "<p>This address belongs to the router of this network. It shows the network's notices and the pages of "
    "refused requests and sign-ins.</p>\n</main></body></html>\n";

void pages_head(sbuf *out, const char *status, const char *type, size_t len, const char *etag, const char *extra)
{
    sbuf_printf(out, "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n", status, type, len);
    if (etag)
        sbuf_printf(out, "Cache-Control: no-cache\r\nETag: \"%s\"\r\n", etag);
    else
        sbuf_printf(out, "Cache-Control: no-store\r\n");
    sbuf_printf(out, "X-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; style-src "
                     "'unsafe-inline'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n"
                     "Referrer-Policy: no-referrer\r\nCross-Origin-Resource-Policy: same-origin\r\n%s"
                     "Connection: close\r\n\r\n", extra ? extra : "");
}

static void text(sbuf *out, const char *status, const char *extra, const char *body, bool head_only)
{
    pages_head(out, status, "text/plain; charset=utf-8", strlen(body), NULL, extra);
    if (!head_only)
        sbuf_add(out, body, strlen(body));
}

bool pages_request_line(const uint8_t *req, size_t len, char *method, size_t mcap, char path[PAGES_PATH_MAX + 1])
{
    const uint8_t *e = memchr(req, '\n', len), *sp = memchr(req, ' ', len);
    if (!e || !sp || sp > e || sp == req || (size_t)(sp - req) >= mcap)
        return false;
    memcpy(method, req, (size_t)(sp - req));
    method[sp - req] = '\0';
    const uint8_t *t = sp + 1, *te = memchr(t, ' ', (size_t)(e - t));
    if (!te)
        return false;
    size_t tl = (size_t)(te - t);
    /* an absolute-form target (a request inside a tunnel to the host): its path only; the host was compared before */
    if (tl > 7 && (!memcmp(t, "http://", 7) || (tl > 8 && !memcmp(t, "https://", 8)))) {
        size_t skip = t[4] == 's' ? 8 : 7;
        const uint8_t *slash = memchr(t + skip, '/', tl - skip);
        if (!slash)
            return false;
        tl -= (size_t)(slash - t);
        t = slash;
    }
    size_t k = 0;
    while (k < tl && t[k] != '?' && t[k] != '#')
        k++;
    if (!k || k > PAGES_PATH_MAX)
        return false;
    memcpy(path, t, k);
    path[k] = '\0';
    return true;
}

/* only letters, digits and / . _ - in the path, no empty, . or .. segment: anything else is no page of the table */
static bool path_ok(const char *p)
{
    if (p[0] != '/')
        return false;
    for (const char *s = p; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') || *s == '/' ||
              *s == '.' || *s == '_' || *s == '-'))
            return false;
    for (const char *s = p + 1; *s;) {
        size_t l = strcspn(s, "/");
        if ((l == 1 && s[0] == '.') || (l == 2 && s[0] == '.' && s[1] == '.') || (!l && s[l] == '/'))
            return false;
        s += l + (s[l] == '/');
    }
    return true;
}

/* the page of a template kind (deny_page or auth_page) with the facts of this visit only, under the head of the
 * pages; status: the answer's */
static int kind_page(const pages_ctx *x, int kind, const char *status, bool head_only, sbuf *out)
{
    const bool deny = kind == DP_DENY;
    const denypage *p = deny ? x->deny : x->auth;
    dp_facts f;
    memset(&f, 0, sizeof f);
    f.host = p ? "" : "the requested site";       /* the visit names no site: a template gets nothing */
    f.client = x->client;
    f.time = x->time;
    f.status = deny ? "403 Forbidden" : "407 Proxy Authentication Required";
    f.reason = deny ? "denied" : "auth-required";
    f.detail = deny ? "The network policy does not allow it."
                    : "A browser asks for the proxy's user name and password in a window of its own; the router never "
                      "asks for a password on a web page.";
    size_t n = 0;
    char *a = dp_answer_kind(p, kind, &f, "", true, false, &n);
    const char *body = a ? memmem(a, n, "\r\n\r\n", 4) : NULL;    /* a is n bytes, not a string */
    if (!body) {
        free(a);
        text(out, "500 Internal Server Error", NULL, "Internal Server Error\n", head_only);
        return PG_NOTFOUND;
    }
    body += 4;
    size_t bl = n - (size_t)(body - a);
    pages_head(out, status, "text/html; charset=utf-8", bl, NULL, NULL);
    if (!head_only)
        sbuf_add(out, body, bl);
    free(a);
    return deny ? PG_DENIED : PG_SIGNIN;
}

int pages_answer(const pages_ctx *x, const uint8_t *req, size_t len, sbuf *out)
{
    char method[16], path[PAGES_PATH_MAX + 1];
    if (!pages_request_line(req, len, method, sizeof method, path)) {
        text(out, "404 Not Found", NULL, "Not Found\n", false);
        return PG_NOTFOUND;
    }
    bool head_only = !strcmp(method, "HEAD");
    if (strcmp(method, "GET") && !head_only) {
        text(out, "405 Method Not Allowed", "Allow: GET, HEAD\r\n", "Method Not Allowed\n", false);
        return PG_METHOD;
    }
    if (!path_ok(path)) {
        text(out, "404 Not Found", NULL, "Not Found\n", head_only);
        return PG_NOTFOUND;
    }
    if (!strcmp(path, "/") || !strcmp(path, "/index.html")) {
        pages_head(out, "200 OK", "text/html; charset=utf-8", sizeof INDEX - 1, NULL, NULL);
        if (!head_only)
            sbuf_add(out, INDEX, sizeof INDEX - 1);
        return PG_INDEX;
    }
    if (!strcmp(path, "/denied"))
        return kind_page(x, DP_DENY, "403 Forbidden", head_only, out);
    if (!strcmp(path, "/sign-in"))
        return kind_page(x, DP_AUTH, "200 OK", head_only, out);
    text(out, "404 Not Found", NULL, "Not Found\n", head_only);
    return PG_NOTFOUND;
}
