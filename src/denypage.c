/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "util.h"
#include "denypage.h"

struct denypage {
    char  *text;
    size_t len;
};

static const char *const PLACE[] = { "host", "rule", "client", "time", "id", "status", "reason", "detail" };
#define N_PLACE (sizeof PLACE / sizeof PLACE[0])

/* The built-in pages: one look, titer's mark as inline SVG, no outside resources, readable in light and dark and
 * from 320 px phone width to desktop. */
#define STYLE(acc, accd)                                                                                          \
    "<style>:root{color-scheme:light dark;--fg:#1f2328;--mut:#59636e;--bg:#f2f3f5;--card:#fff;--line:#d8dee4;"    \
    "--acc:" acc "}@media(prefers-color-scheme:dark){:root{--fg:#e6edf3;--mut:#9ba3ad;--bg:#0f1115;"              \
    "--card:#1a1d24;--line:#353b45;--acc:" accd "}}*{box-sizing:border-box}body{margin:0;min-height:100vh;"        \
    "display:flex;flex-direction:column;align-items:center;justify-content:center;gap:1rem;padding:1.5rem 1rem;" \
    "font:16px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;color:var(--fg);background:var(--bg)}"    \
    "header{display:flex;align-items:center;gap:.6rem;font-size:1.5rem;font-weight:700;letter-spacing:-.02em}"    \
    "main{width:100%;max-width:34rem;background:var(--card);border:1px solid var(--line);"                       \
    "border-top:4px solid var(--acc);border-radius:12px;padding:1.5rem;box-shadow:0 2px 8px #0000000d}"           \
    "h1{margin:0 0 .5rem;font-size:1.5rem;line-height:1.25}p{margin:0 0 1.25rem}"                                \
    "code{font:.95em ui-monospace,Menlo,Consolas,monospace;word-break:break-all;background:var(--bg);"           \
    "padding:.1em .3em;border-radius:4px}dl{display:grid;grid-template-columns:max-content 1fr;gap:.35rem 1rem;"   \
    "margin:0;padding-top:1rem;border-top:1px solid var(--line);font-size:.9rem}dt{color:var(--mut)}"             \
    "dd{margin:0;word-break:break-all}@media(max-width:24rem){main{padding:1.25rem 1rem}"                         \
    "dl{grid-template-columns:1fr;gap:0}dd{margin-bottom:.5rem}}</style>"
#define HEAD(title)                                                                                               \
    "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"                                           \
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>" title "</title>\n"
/* the butterfly mark of the site's favicon, the two paths of one colour joined */
#define LOGO                                                                                                      \
    "<header><svg viewBox=\"0 0 32 32\" width=\"40\" height=\"40\" aria-hidden=\"true\">"                       \
    "<rect width=\"32\" height=\"32\" rx=\"7\" fill=\"#15171d\"/><g transform=\"translate(3 3) scale(.8125)\">"     \
    "<path fill=\"#ff8a5b\" d=\"M15 15C11 6 6 3 3.5 4.5 1.5 6 2.5 12 6 14.5c2.6 1.8 6 1.4 9 .5ZM17 15c4-9 9-12 "   \
    "11.5-10.5 2 1.5 1 7.5-2.5 10-2.6 1.8-6 1.4-9 .5Z\"/><path fill=\"#3fd2be\" d=\"M15 17.5c-3.5.2-7 1.3-8.3 4"  \
    "-1.2 2.6.6 5.4 3 5 2.6-.4 4.4-4.6 5.3-9ZM17 17.5c3.5.2 7 1.3 8.3 4 1.2 2.6-.6 5.4-3 5-2.6-.4-4.4-4.6-5.3-9Z"  \
    "\"/></g></svg>titer</header>\n"

#define FACTS_END "<dt>Client</dt><dd>{{client}}</dd><dt>Time</dt><dd>{{time}}</dd><dt>Request</dt><dd>{{id}}</dd></dl>\n"

static const char BUILTIN[] =
    HEAD("Access denied") STYLE("#cf222e", "#f85149")
    "</head>\n<body>" LOGO "<main><h1>Access denied</h1>\n"
    "<p>The connection to <code>{{host}}</code> is not allowed by the network policy.</p>\n"
    "<dl><dt>Rule</dt><dd>{{rule}}</dd>" FACTS_END "</main></body></html>\n";

static const char BUILTIN_ERR[] =
    HEAD("Connection failed") STYLE("#9a6700", "#d29922")
    "</head>\n<body>" LOGO "<main><h1>Connection failed</h1>\n"
    "<p>The connection to <code>{{host}}</code> could not be made. {{detail}}</p>\n"
    "<dl><dt>Status</dt><dd>{{status}}</dd><dt>Reason</dt><dd>{{reason}}</dd>" FACTS_END "</main></body></html>\n";

static const char BUILTIN_AUTH[] =
    HEAD("Sign-in required") STYLE("#0969da", "#4493f8")
    "</head>\n<body>" LOGO "<main><h1>Sign-in required</h1>\n"
    "<p>The proxy connects to <code>{{host}}</code> only after a sign-in. {{detail}}</p>\n"
    "<dl><dt>Status</dt><dd>{{status}}</dd>" FACTS_END "</main></body></html>\n";

static const char BUILTIN_LIMIT[] =
    HEAD("Too many connections") STYLE("#8250df", "#ab7df8")
    "</head>\n<body>" LOGO "<main><h1>Too many connections</h1>\n"
    "<p>{{detail}} A new attempt may succeed once other connections have ended.</p>\n"
    "<dl><dt>Status</dt><dd>{{status}}</dd><dt>Reason</dt><dd>{{reason}}</dd><dt>Client</dt><dd>{{client}}</dd>"
    "<dt>Time</dt><dd>{{time}}</dd></dl>\n</main></body></html>\n";

/* At t a placeholder "{{name}}" (name: a-z, 1..15 letters): its length, the index of its name in
 * *idx (-1: not a known one). 0: not a placeholder (the bytes stay as they are). */
static size_t place_at(const char *t, size_t left, int *idx)
{
    if (left < 5 || t[0] != '{' || t[1] != '{')
        return 0;
    size_t k = 2;
    while (k < left && k < 18 && t[k] >= 'a' && t[k] <= 'z')
        k++;
    if (k == 2 || k + 1 >= left || t[k] != '}' || t[k + 1] != '}')
        return 0;
    *idx = -1;
    for (size_t i = 0; i < N_PLACE; i++)
        if (strlen(PLACE[i]) == k - 2 && !memcmp(t + 2, PLACE[i], k - 2))
            *idx = (int)i;
    return k + 2;
}

denypage *dp_parse(const char *text, size_t len, char *err, size_t errlen)
{
    if (!len || len > DP_FILE_MAX) {
        snprintf(err, errlen, "%s", len ? "larger than 64 KiB" : "empty");
        return NULL;
    }
    if (memchr(text, '\0', len)) {
        snprintf(err, errlen, "a NUL byte");
        return NULL;
    }
    unsigned places = 0;
    for (size_t i = 0; i < len; i++) {
        int idx;
        size_t k = place_at(text + i, len - i, &idx);
        if (!k)
            continue;
        if (idx < 0) {
            snprintf(err, errlen, "unknown placeholder %.*s (known: {{host}} {{rule}} {{client}} {{time}} {{id}} "
                     "{{status}} {{reason}} {{detail}})", (int)k, text + i);
            return NULL;
        }
        if (++places > DP_PLACES_MAX) {
            snprintf(err, errlen, "more than %d placeholders", DP_PLACES_MAX);
            return NULL;
        }
        i += k - 1;
    }
    denypage *p = malloc(sizeof *p);
    if (!p || !(p->text = malloc(len))) {
        free(p);
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    memcpy(p->text, text, len);
    p->len = len;
    return p;
}

denypage *dp_load_as(const char *key, const char *path, uid_t owner, char *err, size_t errlen)
{
    /* one descriptor: checked (not a link, not a FIFO, the mode, the owner) and read */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) {
        snprintf(err, errlen, "%s %s: %s", key, path, strerror(errno));
        if (fd >= 0)
            close(fd);
        return NULL;
    }
    const char *bad = !S_ISREG(st.st_mode) ? "not a regular file" :
                      (st.st_mode & (S_IWGRP | S_IWOTH)) ? "writable by group or others" :
                      st.st_uid != 0 && st.st_uid != owner && st.st_uid != geteuid() ?
                      "owned by another user than root or titer's" :
                      st.st_size > (off_t)DP_FILE_MAX ? "larger than 64 KiB" : NULL;
    if (bad) {
        snprintf(err, errlen, "%s %s: %s%s", key, path, bad,
                 st.st_uid != 0 && st.st_uid != owner && st.st_uid != geteuid() ? owner_hint(st.st_uid, owner) : "");
        close(fd);
        return NULL;
    }
    size_t cap = (size_t)st.st_size + 1, len = 0;
    char *text = malloc(cap);
    while (text && len < cap) {
        ssize_t k = read(fd, text + len, cap - len);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            break;
        len += (size_t)k;
    }
    close(fd);
    if (!text || len >= cap) {                  /* grew while read: tried again at the next reload */
        snprintf(err, errlen, "%s %s: %s", key, path, text ? "changed while read" : "out of memory");
        free(text);
        return NULL;
    }
    char e[160];
    denypage *p = dp_parse(text, len, e, sizeof e);
    free(text);
    if (!p)
        snprintf(err, errlen, "%s %s: %s", key, path, e);
    return p;
}

denypage *dp_load(const char *path, uid_t owner, char *err, size_t errlen)
{
    return dp_load_as("deny_page", path, owner, err, errlen);
}

void dp_free(denypage *p)
{
    if (p) {
        free(p->text);
        free(p);
    }
}

/* v HTML-escaped into out (NULL: only counted); control bytes become '?'. Its length. */
static size_t esc(const char *v, char *out)
{
    size_t n = 0;
    for (; v && *v; v++) {
        const char *r = NULL;
        char one = *v;
        switch (*v) {
        case '&': r = "&amp;"; break;
        case '<': r = "&lt;"; break;
        case '>': r = "&gt;"; break;
        case '"': r = "&quot;"; break;
        case '\'': r = "&#39;"; break;
        default:
            if ((unsigned char)*v < 0x20 || *v == 0x7f)
                one = '?';
        }
        size_t k = r ? strlen(r) : 1;
        if (out)
            memcpy(out + n, r ? r : &one, k);
        n += k;
    }
    return n;
}

/* The page with the facts written in (out NULL: only counted). Its length. */
static size_t render(const char *t, size_t len, const dp_facts *f, char *out)
{
    const char *val[N_PLACE] = { f->host, f->rule, f->client, f->time, f->id, f->status, f->reason, f->detail };
    size_t n = 0;
    for (size_t i = 0; i < len; i++) {
        int idx;
        size_t k = place_at(t + i, len - i, &idx);
        if (k && idx >= 0) {
            n += esc(val[idx], out ? out + n : NULL);
            i += k - 1;
        } else {
            if (out)
                out[n] = t[i];
            n++;
        }
    }
    return n;
}

/* the status line's code and phrase: 3 digits, a space, then letters, digits, spaces and '-' only */
static bool status_ok(const char *s)
{
    if (!s || strlen(s) < 5 || strlen(s) > 64 || s[0] < '1' || s[0] > '5' || s[1] < '0' || s[1] > '9' ||
        s[2] < '0' || s[2] > '9' || s[3] != ' ')
        return false;
    for (const char *p = s + 4; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == ' ' ||
              *p == '-'))
            return false;
    return true;
}

char *dp_answer_kind(const denypage *p, int kind, const dp_facts *f, const char *extra, bool html, bool head_only,
                     size_t *n)
{
    static const char *const DEF[DP_KINDS] = { "403 Forbidden", "502 Bad Gateway", "407 Proxy Authentication Required",
                                               "429 Too Many Requests" };
    if (kind < 0 || kind >= DP_KINDS)
        kind = DP_DENY;
    const char *status = f->status && status_ok(f->status) ? f->status : DEF[kind];
    dp_facts g = *f;
    g.status = status;
    const char *t = p ? p->text : kind == DP_ERROR ? BUILTIN_ERR : kind == DP_AUTH ? BUILTIN_AUTH :
                    kind == DP_LIMIT ? BUILTIN_LIMIT : BUILTIN;
    size_t tl = p ? p->len : kind == DP_ERROR ? sizeof BUILTIN_ERR - 1 : kind == DP_AUTH ? sizeof BUILTIN_AUTH - 1 :
                kind == DP_LIMIT ? sizeof BUILTIN_LIMIT - 1 : sizeof BUILTIN - 1;
    /* text: the phrase of the status line, and the detail of anything but a denial */
    bool det = kind != DP_DENY && f->detail && f->detail[0];
    char plain[320];
    int pl = snprintf(plain, sizeof plain, "%s%s%s\n", status + 4, det ? ": " : "", det ? f->detail : "");
    if (pl < 0 || (size_t)pl >= sizeof plain)
        pl = snprintf(plain, sizeof plain, "%s\n", status + 4);
    for (int i = 0; i < pl - 1; i++)            /* a detail is text of titer's own; control bytes all the same */
        if ((unsigned char)plain[i] < 0x20 || plain[i] == 0x7f)
            plain[i] = '?';
    if (extra && strlen(extra) > DP_EXTRA_MAX)
        extra = NULL;
    size_t body = html ? render(t, tl, &g, NULL) : (size_t)pl;
    char head[192 + 64 + DP_EXTRA_MAX];
    int hl = snprintf(head, sizeof head, "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                      "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n%s%sConnection: close\r\n\r\n",
                      status, html ? "text/html; charset=utf-8" : "text/plain; charset=utf-8", body,
                      html && !p ? "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n" : "",
                      extra ? extra : "");
    if (hl < 0 || (size_t)hl >= sizeof head)
        return NULL;
    size_t total = (size_t)hl + (head_only ? 0 : body);
    char *out = malloc(total);
    if (!out)
        return NULL;
    memcpy(out, head, (size_t)hl);
    if (!head_only) {
        if (html)
            render(t, tl, &g, out + hl);
        else
            memcpy(out + hl, plain, body);
    }
    *n = total;
    return out;
}

char *dp_answer_ex(const denypage *p, bool error, const dp_facts *f, const char *extra, bool html, bool head_only,
                   size_t *n)
{
    return dp_answer_kind(p, error ? DP_ERROR : DP_DENY, f, extra, html, head_only, n);
}

char *dp_answer(const denypage *p, const dp_facts *f, bool html, bool head_only, size_t *n)
{
    dp_facts g = *f;
    g.status = "403 Forbidden";
    return dp_answer_ex(p, false, &g, NULL, html, head_only, n);
}

/* an RFC 8941 token: ALPHA or '*' first, then tchar, ':' or '/' */
static bool sf_token(const char *s)
{
    if (!s[0] || !((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z') || s[0] == '*'))
        return false;
    for (const char *p = s; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
              strchr("!#$%&'*+-.^_`|~:/", *p)))
            return false;
    return true;
}

/* an RFC 8941 string: printable ASCII, '"' and '\\' escaped, anything else '?' */
static size_t sf_string(char *out, size_t cap, const char *s)
{
    size_t n = 0;
    if (n < cap)
        out[n++] = '"';
    for (; *s && n + 3 < cap; s++) {
        char ch = *s >= 0x20 && *s < 0x7f ? *s : '?';
        if (ch == '"' || ch == '\\')
            out[n++] = '\\';
        out[n++] = ch;
    }
    if (n < cap)
        out[n++] = '"';
    return n;
}

size_t dp_proxy_status(char *out, size_t cap, const char *proxy, const char *error, const char *details)
{
    if (cap < 64 || !error || !sf_token(error))
        return 0;
    char buf[DP_EXTRA_MAX + 1];
    size_t n = (size_t)snprintf(buf, sizeof buf, "Proxy-Status: ");
    if (proxy && proxy[0] && sf_token(proxy) && strlen(proxy) < 128)
        n += (size_t)snprintf(buf + n, sizeof buf - n, "%s", proxy);
    else
        n += sf_string(buf + n, 130, proxy && proxy[0] ? proxy : "titer");
    n += (size_t)snprintf(buf + n, sizeof buf - n, "; error=%s", error);
    if (details && details[0]) {
        n += (size_t)snprintf(buf + n, sizeof buf - n, "; details=");
        n += sf_string(buf + n, sizeof buf - n - 3, details);
    }
    n += (size_t)snprintf(buf + n, sizeof buf - n, "\r\n");
    if (n >= cap || n > DP_EXTRA_MAX)
        return 0;
    memcpy(out, buf, n + 1);
    return n;
}

static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

static bool ieq(const uint8_t *a, size_t al, const char *b)
{
    if (al != strlen(b))
        return false;
    for (size_t i = 0; i < al; i++)
        if (lower(a[i]) != b[i])
            return false;
    return true;
}

/* One element of an Accept list v[0..l): text/html with a q other than 0 */
static bool html_range(const uint8_t *v, size_t l)
{
    size_t i = 0;
    while (i < l && (v[i] == ' ' || v[i] == '\t'))
        i++;
    size_t s = i;
    while (i < l && v[i] != ';' && v[i] != ' ' && v[i] != '\t')
        i++;
    if (!ieq(v + s, i - s, "text/html"))
        return false;
    while (i < l) {                             /* parameters: ";q=0" (0, 0., 0.0 ...) refuses it */
        while (i < l && (v[i] == ' ' || v[i] == '\t' || v[i] == ';'))
            i++;
        size_t ps = i;
        while (i < l && v[i] != ';')
            i++;
        size_t pe = i;
        while (pe > ps && (v[pe - 1] == ' ' || v[pe - 1] == '\t'))
            pe--;
        if (pe - ps >= 3 && lower(v[ps]) == 'q' && v[ps + 1] == '=') {
            bool zero = v[ps + 2] == '0';
            for (size_t j = ps + 3; zero && j < pe; j++)
                zero = (j == ps + 3 && v[j] == '.') || (j > ps + 3 && v[j] == '0');
            if (zero)
                return false;
        }
    }
    return true;
}

bool dp_accepts_html(const uint8_t *v, size_t vl)
{
    if (!v)                                     /* no Accept field: NULL + 0 is undefined in C */
        return false;
    const uint8_t *e = v + vl;
    while (v < e) {
        const uint8_t *c = memchr(v, ',', (size_t)(e - v));
        const uint8_t *ve = c ? c : e;
        if (html_range(v, (size_t)(ve - v)))
            return true;
        v = ve + 1;
    }
    return false;
}

bool dp_wants_html(const uint8_t *b, size_t len)
{
    const uint8_t *e = b + len, *p = memchr(b, '\n', len);   /* past the request line */
    while (p && ++p < e) {
        const uint8_t *nl = memchr(p, '\n', (size_t)(e - p));
        const uint8_t *le = nl ? nl : e;
        if (le > p && le[-1] == '\r')
            le--;
        if (le == p)
            break;                              /* the empty line: the end of the head */
        const uint8_t *colon = memchr(p, ':', (size_t)(le - p));
        if (colon && ieq(p, (size_t)(colon - p), "accept")) {
            const uint8_t *v = colon + 1;
            while (v < le) {
                const uint8_t *c = memchr(v, ',', (size_t)(le - v));
                const uint8_t *ve = c ? c : le;
                if (html_range(v, (size_t)(ve - v)))
                    return true;
                v = ve + 1;
            }
        }
        p = nl;
    }
    return false;
}

bool dp_head_only(const uint8_t *b, size_t len)
{
    return len >= 5 && !memcmp(b, "HEAD ", 5);
}

void dp_failure_of(const char *result, int err, bool via_loop, dp_failure *f)
{
    /* RFC 9209 section 2.3 for the error types, RFC 1928 section 6 for the replies, RFC 8446 6.2 for the alerts:
     * unrecognized_name (112) where the name leads nowhere, internal_error (80) for the rest */
    static const struct {
        const char *result, *status, *error, *detail;
        uint8_t socks5, alert;
    } T[] = {
        { "resolve-failed", "502 Bad Gateway", "dns_error", "The name of the destination could not be resolved.",
          4, 112 },
        { "resolve-timeout", "504 Gateway Timeout", "dns_timeout",
          "The name of the destination was not resolved within the connect timeout.", 4, 112 },
        { "no-destination", "502 Bad Gateway", "destination_ip_prohibited",
          "The name resolves to the unspecified address (0.0.0.0 or ::), which is no destination.", 2, 112 },
        { "connect-timeout", "504 Gateway Timeout", "connection_timeout",
          "The destination did not answer within the connect timeout.", 6, 80 },
        { "loop", "502 Bad Gateway", "proxy_loop_detected",
          "The destination is this proxy itself: the connection would loop.", 2, 80 },
        { "via-failed", "502 Bad Gateway", "destination_unavailable",
          "The next proxy did not make the connection to the destination.", 1, 80 },
    };
    f->status = "502 Bad Gateway";
    f->error = "proxy_internal_error";
    f->detail = "The proxy could not make the connection.";
    f->socks5 = 1;
    f->alert = 80;
    if (!result)
        return;
    if (via_loop) {
        f->status = "508 Loop Detected";
        f->error = "proxy_loop_detected";
        f->detail = "The request passed this proxy before: the next proxy found a loop.";
        f->socks5 = 2;
        return;
    }
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++)
        if (!strcmp(result, T[i].result)) {
            f->status = T[i].status;
            f->error = T[i].error;
            f->detail = T[i].detail;
            f->socks5 = T[i].socks5;
            f->alert = T[i].alert;
            return;
        }
    if (strcmp(result, "connect-failed"))
        return;
    switch (err) {
    case ECONNREFUSED:
        f->error = "connection_refused";
        f->detail = "The destination refused the connection.";
        f->socks5 = 5;
        break;
    case ENETUNREACH:
        f->error = "destination_ip_unroutable";
        f->detail = "The network of the destination cannot be reached.";
        f->socks5 = 3;
        break;
    case EHOSTUNREACH:
        f->error = "destination_ip_unroutable";
        f->detail = "The destination cannot be reached.";
        f->socks5 = 4;
        break;
    case ETIMEDOUT:
        f->status = "504 Gateway Timeout";
        f->error = "connection_timeout";
        f->detail = "The destination did not answer.";
        f->socks5 = 6;
        break;
    default:
        f->error = "destination_unavailable";
        f->detail = "The connection to the destination failed.";
        f->socks5 = 1;
    }
}
