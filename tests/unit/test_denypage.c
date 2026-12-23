/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * src/denypage.c: the 403 page of denied HTTP requests: placeholders, HTML escaping, the template
 * checks (size, NUL, unknown names, count, file kind, mode), the head (Content-Length, HEAD), the
 * reading of Accept; the error page (error_page): its placeholders, the built-in one, the status line, the
 * extra head fields; Proxy-Status (RFC 9209); the answers of each failure (dp_failure_of); the sign-in and limit pages
 * (auth_page, limit_page).
 * proves: F-DENY-PAGE F-ERROR-PAGE F-ANSWERS F-AUTH-PAGE F-LIMIT-PAGE
 */
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "denypage.h"
#include "t.h"

static char err[256];
static const dp_facts F = { "example.com", "3", "192.0.2.7", "2026-11-19T10:00:00Z", "42", NULL, NULL, NULL };

/* the body of an answer (after the empty line), NUL-terminated in a static buffer */
static const char *body_of(const char *a, size_t n)
{
    static char b[1 << 20];
    const char *e = memmem(a, n, "\r\n\r\n", 4);
    if (!e)
        return NULL;
    size_t k = n - (size_t)(e + 4 - a);
    memcpy(b, e + 4, k);
    b[k] = '\0';
    return b;
}

static long content_length(const char *a, size_t n)
{
    const char *p = memmem(a, n, "Content-Length: ", 16);
    return p ? strtol(p + 16, NULL, 10) : -1;
}

static void placeholders(void)
{
    const char t[] = "<p>{{host}}|{{rule}}|{{client}}|{{time}}|{{id}}|{{host}}</p>";
    denypage *p = dp_parse(t, sizeof t - 1, err, sizeof err);
    CHECK(p != NULL);
    size_t n;
    char *a = dp_answer(p, &F, true, false, &n);
    CHECK(a && !strncmp(a, "HTTP/1.1 403 Forbidden\r\n", 24));
    CHECK_STR(body_of(a, n), "<p>example.com|3|192.0.2.7|2026-11-19T10:00:00Z|42|example.com</p>");
    CHECK_EQ(content_length(a, n), (long)strlen(body_of(a, n)));
    CHECK(memmem(a, n, "Content-Type: text/html; charset=utf-8\r\n", 40) != NULL);
    CHECK(memmem(a, n, "Cache-Control: no-store\r\n", 25) != NULL);
    CHECK(memmem(a, n, "Connection: close\r\n", 19) != NULL);
    CHECK(memmem(a, n, "Content-Security-Policy", 23) == NULL);    /* only the built-in page has one */
    free(a);
    /* NULL and "" facts are written as nothing; braces that are no placeholder stay */
    dp_facts g = { NULL, "", NULL, NULL, NULL, NULL, NULL, NULL };
    const char t2[] = "{{host}}{{rule}}{x}{{ id}}{{ID}}{{}}{{a-b}}{{host";
    denypage *q = dp_parse(t2, sizeof t2 - 1, err, sizeof err);
    CHECK(q != NULL);
    a = dp_answer(q, &g, true, false, &n);
    CHECK_STR(body_of(a, n), "{x}{{ id}}{{ID}}{{}}{{a-b}}{{host");
    free(a);
    dp_free(p);
    dp_free(q);
}

static void escaping(void)
{
    const char t[] = "<a title=\"{{rule}}\">{{host}}</a>";
    denypage *p = dp_parse(t, sizeof t - 1, err, sizeof err);
    dp_facts f = F;
    f.rule = "\"><script>alert('x')</script>&\x01\x7f";
    f.host = "a<b>";
    size_t n;
    char *a = dp_answer(p, &f, true, false, &n);
    CHECK_STR(body_of(a, n), "<a title=\"&quot;&gt;&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;??\">a&lt;b&gt;</a>");
    CHECK_EQ(content_length(a, n), (long)strlen(body_of(a, n)));
    free(a);
    /* a value never makes a placeholder: "{{id}}" in a fact is written as it is */
    f.host = "{{id}}";
    a = dp_answer(p, &f, true, false, &n);
    CHECK(strstr(body_of(a, n), ">{{id}}</a>") != NULL);
    free(a);
    dp_free(p);
}

/* a built-in page: titer's mark as inline SVG (the tile, both colours of the butterfly) and nothing that a browser
 * would load from outside (no URL, no src, no url(), no @import, no xmlns that names one) */
static bool branded(const char *b)
{
    const char *svg = strstr(b, "<svg viewBox=\"0 0 32 32\"");
    return svg && strstr(svg, "fill=\"#15171d\"") && strstr(svg, "fill=\"#ff8a5b\"") && strstr(svg, "fill=\"#3fd2be\"") &&
           strstr(svg, "</svg>titer</header>") && !strstr(b, "http:") && !strstr(b, "https:") && !strstr(b, "//") &&
           !strstr(b, "src=") && !strstr(b, "href") && !strstr(b, "url(") && !strstr(b, "@import");
}

static void builtin(void)
{
    size_t n;
    char *a = dp_answer(NULL, &F, true, false, &n);
    const char *b = body_of(a, n);
    CHECK(b && !strncmp(b, "<!doctype html>", 15));
    CHECK(strstr(b, "<code>example.com</code>") && strstr(b, "<dd>3</dd>") && strstr(b, "<dd>192.0.2.7</dd>") &&
          strstr(b, "<dd>2026-11-19T10:00:00Z</dd>") && strstr(b, "<dd>42</dd>"));
    CHECK(!strstr(b, "{{"));
    CHECK(branded(b));
    CHECK(memmem(a, n, "Content-Security-Policy: default-src 'none'", 43) != NULL);
    CHECK_EQ(content_length(a, n), (long)strlen(b));
    free(a);
    /* text for a client that does not accept HTML */
    a = dp_answer(NULL, &F, false, false, &n);
    CHECK_STR(body_of(a, n), "Forbidden\n");
    CHECK(memmem(a, n, "Content-Type: text/plain; charset=utf-8\r\n", 41) != NULL);
    CHECK_EQ(content_length(a, n), 10);
    free(a);
    /* HEAD: the head with the body's length, no body */
    a = dp_answer(NULL, &F, true, true, &n);
    CHECK(n >= 4 && !memcmp(a + n - 4, "\r\n\r\n", 4));
    CHECK(content_length(a, n) > 500);
    free(a);
}

static void refusals(void)
{
    CHECK(!dp_parse("", 0, err, sizeof err) && strstr(err, "empty"));
    CHECK(!dp_parse("a\0b", 3, err, sizeof err) && strstr(err, "NUL"));
    CHECK(!dp_parse("{{hots}}", 8, err, sizeof err) && strstr(err, "unknown placeholder {{hots}}"));
    CHECK(!dp_parse("x{{idd}}", 8, err, sizeof err));
    static char big[DP_FILE_MAX + 1];
    memset(big, 'x', sizeof big);
    CHECK(!dp_parse(big, sizeof big, err, sizeof err) && strstr(err, "64 KiB"));
    denypage *atbound = dp_parse(big, DP_FILE_MAX, err, sizeof err);
    CHECK(atbound != NULL);                                         /* the bound itself */
    dp_free(atbound);
    /* DP_PLACES_MAX placeholders, not one more */
    char t[(DP_PLACES_MAX + 1) * 6 + 1];
    for (int i = 0; i <= DP_PLACES_MAX; i++)
        memcpy(t + i * 6, "{{id}}", 6);
    denypage *p = dp_parse(t, DP_PLACES_MAX * 6, err, sizeof err);
    CHECK(p != NULL);
    dp_free(p);
    CHECK(!dp_parse(t, (DP_PLACES_MAX + 1) * 6, err, sizeof err) && strstr(err, "placeholders"));
}

static void files(void)
{
    char dir[] = "/tmp/titer-dp-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char f[128], l[128], fifo[128];
    snprintf(f, sizeof f, "%s/page.html", dir);
    snprintf(l, sizeof l, "%s/link.html", dir);
    snprintf(fifo, sizeof fifo, "%s/fifo", dir);
    FILE *o = fopen(f, "w");
    fputs("<h1>{{host}}</h1>", o);
    fclose(o);
    chmod(f, 0644);
    denypage *p = dp_load(f, getuid(), err, sizeof err);
    CHECK(p != NULL);
    size_t n;
    char *a = dp_answer(p, &F, true, false, &n);
    CHECK_STR(body_of(a, n), "<h1>example.com</h1>");
    free(a);
    dp_free(p);
    chmod(f, 0664);
    CHECK(!dp_load(f, getuid(), err, sizeof err) && strstr(err, "writable by group or others"));
    chmod(f, 0646);
    CHECK(!dp_load(f, getuid(), err, sizeof err) && strstr(err, "writable by group or others"));
    chmod(f, 0644);
    CHECK(symlink(f, l) == 0);
    CHECK(!dp_load(l, getuid(), err, sizeof err) && strstr(err, "deny_page"));
    CHECK(!dp_load_as("error_page", l, getuid(), err, sizeof err) && !strncmp(err, "error_page ", 11));
    CHECK(mkfifo(fifo, 0600) == 0);
    CHECK(!dp_load(fifo, getuid(), err, sizeof err) && strstr(err, "not a regular file"));
    CHECK(!dp_load(dir, getuid(), err, sizeof err) && strstr(err, "not a regular file"));
    o = fopen(f, "w");
    fputs("{{nope}}", o);
    fclose(o);
    CHECK(!dp_load(f, getuid(), err, sizeof err) && strstr(err, "unknown placeholder"));
    o = fopen(f, "w");
    for (unsigned i = 0; i <= DP_FILE_MAX; i++)
        fputc('x', o);
    fclose(o);
    CHECK(!dp_load(f, getuid(), err, sizeof err) && strstr(err, "64 KiB"));
    CHECK(!dp_load("/nonexistent/x", getuid(), err, sizeof err) && strstr(err, "No such file"));
    unlink(f);
    unlink(l);
    unlink(fifo);
    rmdir(dir);
}

static bool wants(const char *head) { return dp_wants_html((const uint8_t *)head, strlen(head)); }

static void accept(void)
{
    CHECK(wants("GET / HTTP/1.1\r\nHost: a\r\nAccept: text/html,application/xhtml+xml,*/*;q=0.8\r\n\r\n"));
    CHECK(wants("GET / HTTP/1.1\r\nAccept: TEXT/HTML\r\n\r\n"));
    CHECK(wants("GET / HTTP/1.1\r\naccept:  image/png , text/html;level=1 ; q=0.5\r\n\r\n"));
    CHECK(wants("GET / HTTP/1.1\nAccept: text/html\n\n"));
    CHECK(wants("GET / HTTP/1.1\r\nAccept: image/png\r\nAccept: text/html\r\n\r\n"));   /* the second field */
    CHECK(wants("GET / HTTP/1.1\r\nAccept: text/html;q=0.001\r\n\r\n"));
    CHECK(wants("GET / HTTP/1.1\r\nAccept: text/html;q=1\r\n\r\n"));
    CHECK(!wants("GET / HTTP/1.1\r\nHost: a\r\nAccept: */*\r\n\r\n"));               /* curl */
    CHECK(!wants("GET / HTTP/1.1\r\nHost: a\r\n\r\n"));
    CHECK(!wants("GET / HTTP/1.1\r\nAccept: text/html;q=0\r\n\r\n"));
    CHECK(!wants("GET / HTTP/1.1\r\nAccept: text/html; Q=0.000\r\n\r\n"));
    CHECK(!wants("GET / HTTP/1.1\r\nAccept: text/html;q=0.\r\n\r\n"));
    CHECK(!wants("GET / HTTP/1.1\r\nAccept: text/htmlx, text/*\r\n\r\n"));
    CHECK(!wants("GET / HTTP/1.1\r\nX-Accept: text/html\r\nAccepts: text/html\r\n\r\n"));
    CHECK(!wants("GET / HTTP/1.1\r\nHost: a\r\n\r\nAccept: text/html\r\n"));         /* in the body */
    CHECK(!wants("GET /?Accept: text/html HTTP/1.1\r\n\r\n"));                      /* in the request line */
    CHECK(dp_head_only((const uint8_t *)"HEAD / HTTP/1.1\r\n", 17));
    CHECK(!dp_head_only((const uint8_t *)"HEADX / HTTP/1.1\r\n", 18));
    CHECK(!dp_head_only((const uint8_t *)"GET /HEAD ", 10));
}

static void errors(void)
{
    /* every placeholder in an error template, the status line from the facts */
    const char t[] = "{{status}}|{{reason}}|{{detail}}|{{host}}|{{id}}";
    denypage *p = dp_parse(t, sizeof t - 1, err, sizeof err);
    CHECK(p != NULL);
    dp_facts f = F;
    f.status = "504 Gateway Timeout";
    f.reason = "connect-timeout";
    f.detail = "It <timed> out.";
    size_t n;
    char *a = dp_answer_ex(p, true, &f, "Proxy-Status: px; error=connection_timeout\r\n", true, false, &n);
    CHECK(a && !strncmp(a, "HTTP/1.1 504 Gateway Timeout\r\n", 30));
    CHECK_STR(body_of(a, n), "504 Gateway Timeout|connect-timeout|It &lt;timed&gt; out.|example.com|42");
    CHECK(memmem(a, n, "\r\nProxy-Status: px; error=connection_timeout\r\nConnection: close\r\n\r\n", 66) != NULL);
    CHECK_EQ(content_length(a, n), (long)strlen(body_of(a, n)));
    free(a);
    /* a status line that is not one (CR LF, no code): the default of an error, never written as given */
    f.status = "200 OK\r\nSet-Cookie: x";
    a = dp_answer_ex(p, true, &f, NULL, true, false, &n);
    CHECK(a && !strncmp(a, "HTTP/1.1 502 Bad Gateway\r\n", 26) && !memmem(a, n, "Set-Cookie", 10));
    free(a);
    f.status = "50x Bad";
    a = dp_answer_ex(p, false, &f, NULL, true, false, &n);
    CHECK(a && !strncmp(a, "HTTP/1.1 403 Forbidden\r\n", 24));
    free(a);
    /* extra fields longer than DP_EXTRA_MAX are left out */
    static char longx[DP_EXTRA_MAX + 2];
    memset(longx, 'x', sizeof longx - 1);
    f.status = "502 Bad Gateway";
    a = dp_answer_ex(p, true, &f, longx, true, false, &n);
    CHECK(a && !memmem(a, n, "xxxx", 4));
    free(a);
    dp_free(p);
    /* the built-in error page: its own look and CSP, the facts and the cause */
    f = F;
    f.status = "502 Bad Gateway";
    f.reason = "resolve-failed";
    f.detail = "The name of the destination could not be resolved.";
    a = dp_answer_ex(NULL, true, &f, NULL, true, false, &n);
    const char *b = body_of(a, n);
    CHECK(b && strstr(b, "<title>Connection failed</title>") && strstr(b, "<code>example.com</code>") &&
          strstr(b, "<dd>502 Bad Gateway</dd>") && strstr(b, "<dd>resolve-failed</dd>") &&
          strstr(b, "could not be resolved.</p>") && strstr(b, "<dd>192.0.2.7</dd>") && !strstr(b, "{{"));
    CHECK(strstr(b, "prefers-color-scheme:dark") && strstr(b, "width=device-width"));   /* dark, phone width */
    CHECK(branded(b));
    CHECK(memmem(a, n, "Content-Security-Policy: default-src 'none'", 43) != NULL);
    CHECK(n < 2800);                                            /* still small: 2366 bytes of page with the mark */
    free(a);
    /* text: the phrase and the detail */
    a = dp_answer_ex(NULL, true, &f, NULL, false, false, &n);
    CHECK_STR(body_of(a, n), "Bad Gateway: The name of the destination could not be resolved.\n");
    free(a);
    /* a deny answer through dp_answer_ex: Forbidden, and the facts of the denial */
    f.status = "403 Forbidden";
    a = dp_answer_ex(NULL, false, &f, NULL, false, false, &n);
    CHECK_STR(body_of(a, n), "Forbidden\n");
    free(a);
    /* a deny template may name the new placeholders too; dp_answer writes 403 Forbidden for them */
    const char t2[] = "{{status}}/{{reason}}";
    p = dp_parse(t2, sizeof t2 - 1, err, sizeof err);
    f = F;
    f.reason = "denied";
    a = dp_answer(p, &f, true, false, &n);
    CHECK_STR(body_of(a, n), "403 Forbidden/denied");
    free(a);
    dp_free(p);
    CHECK(!dp_parse("{{statuss}}", 11, err, sizeof err) && strstr(err, "{{status}} {{reason}} {{detail}}"));
}

static void proxy_status(void)
{
    char o[DP_EXTRA_MAX + 1];
    CHECK_EQ(dp_proxy_status(o, sizeof o, "gw.example", "dns_error", NULL), 43);
    CHECK_STR(o, "Proxy-Status: gw.example; error=dns_error\r\n");
    /* a name that is no token is a string; details are a string, quotes and backslashes escaped */
    dp_proxy_status(o, sizeof o, "9 \"x\\", "connection_refused", "a \"b\" \\c\x01");
    CHECK_STR(o, "Proxy-Status: \"9 \\\"x\\\\\"; error=connection_refused; details=\"a \\\"b\\\" \\\\c?\"\r\n");
    dp_proxy_status(o, sizeof o, "", "proxy_loop_detected", "");
    CHECK_STR(o, "Proxy-Status: \"titer\"; error=proxy_loop_detected\r\n");
    /* an error that is no token, or no room: nothing */
    CHECK_EQ(dp_proxy_status(o, sizeof o, "gw", "dns error", NULL), 0);
    CHECK_EQ(dp_proxy_status(o, sizeof o, "gw", NULL, NULL), 0);
    CHECK_EQ(dp_proxy_status(o, 16, "gw", "dns_error", NULL), 0);
    /* a header field CRLF can never come from a value */
    dp_proxy_status(o, sizeof o, "gw\r\nX: y", "dns_error", "z\r\nX: y");
    CHECK(!strstr(o, "\r\nX"));
}

static void failures(void)
{
    static const struct { const char *result; int err; const char *status, *error; int socks5, alert; } T[] = {
        { "resolve-failed", 0, "502 Bad Gateway", "dns_error", 4, 112 },
        { "resolve-timeout", 0, "504 Gateway Timeout", "dns_timeout", 4, 112 },
        { "no-destination", 0, "502 Bad Gateway", "destination_ip_prohibited", 2, 112 },
        { "connect-timeout", 0, "504 Gateway Timeout", "connection_timeout", 6, 80 },
        { "connect-failed", ECONNREFUSED, "502 Bad Gateway", "connection_refused", 5, 80 },
        { "connect-failed", ENETUNREACH, "502 Bad Gateway", "destination_ip_unroutable", 3, 80 },
        { "connect-failed", EHOSTUNREACH, "502 Bad Gateway", "destination_ip_unroutable", 4, 80 },
        { "connect-failed", ETIMEDOUT, "504 Gateway Timeout", "connection_timeout", 6, 80 },
        { "connect-failed", EACCES, "502 Bad Gateway", "destination_unavailable", 1, 80 },
        { "loop", 0, "502 Bad Gateway", "proxy_loop_detected", 2, 80 },
        { "via-failed", 0, "502 Bad Gateway", "destination_unavailable", 1, 80 },
        { "error", 0, "502 Bad Gateway", "proxy_internal_error", 1, 80 },
    };
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++) {
        dp_failure fl;
        dp_failure_of(T[i].result, T[i].err, false, &fl);
        CHECK_STR(fl.status, T[i].status);
        CHECK_STR(fl.error, T[i].error);
        CHECK_EQ(fl.socks5, T[i].socks5);
        CHECK_EQ(fl.alert, T[i].alert);
        CHECK(fl.detail && fl.detail[0] >= 'A' && fl.detail[0] <= 'Z' && fl.detail[strlen(fl.detail) - 1] == '.');
    }
    dp_failure fl;
    dp_failure_of("via-failed", 0, true, &fl);                 /* the next proxy answered 508 */
    CHECK_STR(fl.status, "508 Loop Detected");
    CHECK_STR(fl.error, "proxy_loop_detected");
    dp_failure_of(NULL, 0, false, &fl);
    CHECK_STR(fl.status, "502 Bad Gateway");
    CHECK_EQ(fl.alert, 80);
}

/* the pages of auth_page (407) and limit_page (429, 503): their built-in pages in the same look, their status, their
 * line of text, a template of each kind; dp_accepts_html on a field value */
static void kinds(void)
{
    size_t n;
    dp_facts f = F;
    f.detail = "A sentence of titer's own.";
    char *a = dp_answer_kind(NULL, DP_AUTH, &f, "Proxy-Authenticate: Basic realm=\"titer\"\r\n", true, false, &n);
    const char *b = body_of(a, n);
    CHECK(a && !strncmp(a, "HTTP/1.1 407 Proxy Authentication Required\r\n", 44));
    CHECK(memmem(a, n, "\r\nProxy-Authenticate: Basic realm=\"titer\"\r\n", 43) != NULL);
    CHECK(b && strstr(b, "<h1>Sign-in required</h1>") && strstr(b, "<code>example.com</code>") &&
          strstr(b, "A sentence of titer&#39;s own.") && strstr(b, "<dd>192.0.2.7</dd>") && !strstr(b, "{{"));
    CHECK(branded(b));
    CHECK(memmem(a, n, "Content-Security-Policy: default-src 'none'", 43) != NULL);
    CHECK_EQ(content_length(a, n), (long)strlen(b));
    free(a);
    a = dp_answer_kind(NULL, DP_AUTH, &f, NULL, false, false, &n);
    CHECK_STR(body_of(a, n), "Proxy Authentication Required: A sentence of titer's own.\n");
    free(a);
    f.status = "503 Service Unavailable";
    f.reason = "limit";
    a = dp_answer_kind(NULL, DP_LIMIT, &f, "Retry-After: 1\r\n", true, false, &n);
    b = body_of(a, n);
    CHECK(a && !strncmp(a, "HTTP/1.1 503 Service Unavailable\r\n", 34));
    CHECK(b && strstr(b, "<h1>Too many connections</h1>") && strstr(b, "<dd>limit</dd>") && branded(b) &&
          !strstr(b, "{{"));
    free(a);
    f.status = NULL;                    /* the kind's own status */
    a = dp_answer_kind(NULL, DP_LIMIT, &f, NULL, false, true, &n);
    CHECK(a && !strncmp(a, "HTTP/1.1 429 Too Many Requests\r\n", 32) && !memcmp(a + n - 4, "\r\n\r\n", 4));
    free(a);
    /* a template of its own: no Content-Security-Policy of titer's (the page is the operator's) */
    const char t[] = "<p>{{status}} {{reason}} {{detail}}</p>";
    denypage *p = dp_parse(t, sizeof t - 1, err, sizeof err);
    f.status = "407 Proxy Authentication Required";
    f.reason = "auth-required";
    a = dp_answer_kind(p, DP_AUTH, &f, NULL, true, false, &n);
    CHECK_STR(body_of(a, n), "<p>407 Proxy Authentication Required auth-required A sentence of titer&#39;s own.</p>");
    CHECK(!memmem(a, n, "Content-Security-Policy", 23));
    free(a);
    dp_free(p);
    /* an unknown kind is a denial */
    a = dp_answer_kind(NULL, 99, &F, NULL, false, false, &n);
    CHECK(a && !strncmp(a, "HTTP/1.1 403 Forbidden\r\n", 24));
    free(a);
    const uint8_t v1[] = "application/json", v2[] = "text/html;q=0, */*", v3[] = " TEXT/HTML ;q=0.5";
    CHECK(!dp_accepts_html(v1, sizeof v1 - 1) && !dp_accepts_html(v2, sizeof v2 - 1) &&
          dp_accepts_html(v3, sizeof v3 - 1) && !dp_accepts_html(NULL, 0));
}

int main(void)
{
    errors();
    proxy_status();
    failures();
    placeholders();
    escaping();
    builtin();
    refusals();
    files();
    accept();
    kinds();
    return T_DONE();
}
