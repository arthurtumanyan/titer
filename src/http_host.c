/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <string.h>
#include <strings.h>

#include "http_host.h"

static bool is_tchar(uint8_t c)
{
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
        return true;
    return c && strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

static bool is_vchar(uint8_t c) { return c > 0x20 && c < 0x7f; }

static const uint8_t *find_crlf(const uint8_t *p, const uint8_t *end)
{
    for (; p + 1 < end; p++)
        if (p[0] == '\r' && p[1] == '\n')
            return p;
    return NULL;
}

/* host[:port] (authority without userinfo). IP literals in brackets leave host_valid false. */
static int parse_authority(const uint8_t *p, size_t n, http_req *r)
{
    const uint8_t *end = p + n, *colon = NULL;
    if (n == 0)
        return HTTP_HOST_MALFORMED;
    if (p[0] == '[') {
        const uint8_t *rb = memchr(p, ']', n);
        if (!rb)
            return HTTP_HOST_MALFORMED;
        colon = rb + 1 < end ? rb + 1 : NULL;
        if (colon && *colon != ':')
            return HTTP_HOST_MALFORMED;
    } else {
        if (memchr(p, '@', n))
            return HTTP_HOST_MALFORMED;
        colon = memchr(p, ':', n);
        char tmp[TITER_HOST_MAX + 1];
        int hl = hostname_normalize(p, (size_t)((colon ? colon : end) - p), tmp);
        memset(r->host, 0, sizeof r->host);
        r->host_valid = hl > 0;
        if (r->host_valid)
            memcpy(r->host, tmp, (size_t)hl + 1);
    }
    r->port = 0;
    if (colon) {
        unsigned long port = 0;
        const uint8_t *d = colon + 1;          /* an empty port ends as 0, rejected below */
        for (; d < end; d++) {
            if (*d < '0' || *d > '9')
                return HTTP_HOST_MALFORMED;
            port = port * 10 + (unsigned long)(*d - '0');
            if (port > 65535)
                return HTTP_HOST_MALFORMED;
        }
        if (port == 0)
            return HTTP_HOST_MALFORMED;
        r->port = (uint16_t)port;
    }
    return HTTP_HOST_OK;
}

static bool ieq(const uint8_t *a, size_t n, const char *b)
{
    if (strlen(b) != n)
        return false;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = a[i];
        if (c >= 'A' && c <= 'Z')
            c = (uint8_t)(c + 32);
        if (c != (uint8_t)b[i])
            return false;
    }
    return true;
}

static uint8_t lower_c(uint8_t c) { return c >= 'A' && c <= 'Z' ? (uint8_t)(c + 32) : c; }

static size_t host_part(const uint8_t *p, size_t n)    /* n > 0: an authority that parsed */
{
    if (p[0] == '[') {
        const uint8_t *rb = memchr(p, ']', n);
        return rb ? (size_t)(rb + 1 - p) : n;
    }
    const uint8_t *colon = memchr(p, ':', n);
    return colon ? (size_t)(colon - p) : n;
}

/* The Host value v[0..n) names the same authority as the absolute-form or CONNECT target
 * t[0..tn) (already parsed into r): the same name (an IPv6 literal compared as written,
 * ignoring case) and the same port, a missing port counting as 80 for http:// targets and as
 * the target's for CONNECT. */
static bool same_authority(const uint8_t *v, size_t n, const uint8_t *t, size_t tn, const http_req *r, bool connect)
{
    http_req h;
    memset(&h, 0, sizeof h);
    if (parse_authority(v, n, &h) != HTTP_HOST_OK || h.host_valid != r->host_valid)
        return false;
    if (r->host_valid && strcmp(h.host, r->host) != 0)
        return false;
    if (!r->host_valid) {
        size_t a = host_part(v, n), b = host_part(t, tn);
        if (a != b)
            return false;
        for (size_t i = 0; i < a; i++)
            if (lower_c(v[i]) != lower_c(t[i]))
                return false;
    }
    uint16_t want = r->port ? r->port : 80, got = h.port ? h.port : (connect ? want : 80);
    return got == want;
}

/* A byte that servers splitting the request line on any whitespace take as a separator: Python's
 * str.split() over the latin-1 line (SP, HTAB, VT, FF, CR, 0x1c-0x1f, NEL 0x85, NBSP 0xa0) */
static bool is_line_ws(uint8_t c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == 0x0b || c == 0x0c || (c >= 0x1c && c <= 0x1f) ||
           c == 0x85 || c == 0xa0;
}

/* "HTTP/" in any case at d[0..avail): 1 whole, 0 a prefix of it, -1 neither */
static int http_slash(const uint8_t *d, size_t avail)
{
    for (size_t k = 0; k < 5; k++) {
        if (k == avail)
            return 0;
        if (lower_c(d[k]) != (uint8_t)"http/"[k])
            return -1;
    }
    return 1;
}

static int request_like(const uint8_t *d, size_t n)
{
    /* the HTTP/2 connection preface (prior knowledge) is another protocol for this reader */
    static const char h2[] = "PRI * HTTP/2.0\r\n";
    size_t m = n < sizeof h2 - 1 ? n : sizeof h2 - 1;
    if (m >= 4 && memcmp(d, h2, m) == 0)
        return m == sizeof h2 - 1 ? HTTP_LIKE_NO : HTTP_LIKE_MAYBE;
    size_t i = 0;
    bool upper = true;                                      /* no lower-case letter in the method */
    while (i < n && is_tchar(d[i])) {
        if (d[i] >= 'a' && d[i] <= 'z')
            upper = false;
        i++;
    }
    if (i == 0 || (i < n && !is_line_ws(d[i])))
        return HTTP_LIKE_NO;
    const uint8_t *lf = memchr(d + i, '\n', n - i);
    size_t ll = lf ? (size_t)(lf - d) : n;
    /* any word starting with "HTTP/" after the method: servers take it as the version whatever its
     * digits (Python's http.server reads HTTP/01.1, HTTP/0.9 and HTTP/001.0000 and then the headers) */
    for (size_t k = i; k + 1 < ll; k++)
        if (is_line_ws(d[k]) && http_slash(d + k + 1, ll - k - 1) == 1)
            return HTTP_LIKE_YES;
    if (lf) {
        /* an HTTP/0.9 line, GET and one target: Python's http.server still reads the headers after it */
        size_t j = i;
        while (j < ll && is_line_ws(d[j]))
            j++;
        size_t t = j;
        while (j < ll && !is_line_ws(d[j]))
            j++;
        bool one = j > t;
        while (j < ll && is_line_ws(d[j]))
            j++;
        return i == 3 && memcmp(d, "GET", 3) == 0 && one && j == ll ? HTTP_LIKE_YES : HTTP_LIKE_NO;
    }
    /* A method may arrive alone. Once a target begins, ordinary text such as
     * "hello there" can be distinguished from an origin, asterisk or HTTP proxy target. */
    if (i == n && !(d[0] >= 'A' && d[0] <= 'Z')) {
        static const char *const methods[] = { "get", "head", "post", "put", "delete", "connect", "options", "trace", "patch" };
        for (size_t mm = 0; mm < sizeof methods / sizeof methods[0]; mm++)
            if (n <= strlen(methods[mm]) && strncasecmp((const char *)d, methods[mm], n) == 0)
                return HTTP_LIKE_MAYBE;
        return HTTP_LIKE_NO;
    }
    /* any run of separators may stand before the target; a method without a lower-case letter may
     * be followed by any target (Python's http.server takes "POST foo HTTP/1.1"), so its line is
     * read to its end */
    size_t j = i;
    while (j < n && is_line_ws(d[j]))
        j++;
    if (j >= n || upper || d[j] == '/' || d[j] == '*' || ieq(d, i, "connect"))
        return HTTP_LIKE_MAYBE;
    const uint8_t *target = d + j;
    size_t tlen = n - j;
    for (size_t k = 0; k < tlen && k < 4; k++)
        if (lower_c(target[k]) != (uint8_t)"http"[k])
            return HTTP_LIKE_NO;
    return HTTP_LIKE_MAYBE;
}

int http_request_like(const uint8_t *d, size_t n)
{
    if (n && (d[0] == '\r' || d[0] == '\n'))
        return HTTP_LIKE_YES;
    /* whitespace before the method is dropped by servers that split the line on any whitespace:
     * the rest is judged as a line of its own, and whitespace alone may still become one */
    size_t s = 0;
    while (s < n && is_line_ws(d[s]))
        s++;
    if (s == 0)
        return request_like(d, n);
    if (s == n)
        return HTTP_LIKE_MAYBE;
    if (d[s] == '\n')
        return HTTP_LIKE_YES;
    return request_like(d + s, n - s);
}

int http_host_parse(const uint8_t *data, size_t len, size_t max, http_req *r)
{
    memset(r, 0, sizeof *r);
    if (len > max)
        len = max;

    /* method: decide early whether this can be HTTP at all */
    size_t m = 0;
    while (m < len && m < sizeof r->method - 1 && data[m] >= 'A' && data[m] <= 'Z')
        m++;
    if (m < len && (m == 0 || data[m] != ' '))
        return HTTP_HOST_NOT_HTTP;
    if (m == len)
        return len >= sizeof r->method - 1 ? HTTP_HOST_NOT_HTTP : HTTP_HOST_MORE;
    memcpy(r->method, data, m);

    const uint8_t *end = data + len;
    const uint8_t *eol = find_crlf(data, end);
    if (!eol) {
        if (memchr(data, '\n', len))
            return HTTP_HOST_MALFORMED;         /* bare LF */
        return len >= max ? HTTP_HOST_TOO_BIG : HTTP_HOST_MORE;
    }

    /* request line: METHOD SP target SP HTTP/1.x */
    const uint8_t *t = data + m + 1, *te = t;
    while (te < eol && is_vchar(*te))
        te++;
    if (te == t || te >= eol || *te != ' ')
        return HTTP_HOST_MALFORMED;
    const uint8_t *ver = te + 1;
    /* RFC 9112 section 2.3: a higher 1.x minor version is answered as 1.1, as servers do */
    if (eol - ver != 8 || memcmp(ver, "HTTP/1.", 7) != 0 || ver[7] < '0' || ver[7] > '9')
        return HTTP_HOST_NOT_HTTP;

    bool have_target_auth = false, connect = strcmp(r->method, "CONNECT") == 0;
    const uint8_t *ta = NULL;                    /* the target's authority, when it has one */
    size_t tal = 0;
    size_t tlen = (size_t)(te - t);
    if (tlen > 7 && ieq(t, 7, "http://")) {
        const uint8_t *a = t + 7, *ae = a;
        while (ae < te && *ae != '/' && *ae != '?' && *ae != '#')
            ae++;
        if (parse_authority(a, (size_t)(ae - a), r) != HTTP_HOST_OK)
            return HTTP_HOST_MALFORMED;
        ta = a;
        tal = (size_t)(ae - a);
        have_target_auth = true;
    } else if (connect) {
        if (parse_authority(t, tlen, r) != HTTP_HOST_OK || r->port == 0)
            return HTTP_HOST_MALFORMED;
        ta = t;
        tal = tlen;
        have_target_auth = true;
    } else if (t[0] != '/' && !(tlen == 1 && t[0] == '*')) {
        return HTTP_HOST_MALFORMED;
    }

    r->target_auth = have_target_auth;
    /* header fields */
    bool seen_host = false;
    const uint8_t *p = eol + 2;
    for (;;) {
        eol = find_crlf(p, end);
        if (!eol) {
            if (memchr(p, '\n', (size_t)(end - p)))
                return HTTP_HOST_MALFORMED;
            return len >= max ? HTTP_HOST_TOO_BIG : HTTP_HOST_MORE;
        }
        if (eol == p)
            break;                               /* empty line: end of headers */
        /* control bytes other than HTAB (CR, LF, NUL, ...): RFC 9110 section 5.5 lets a
         * recipient reject them, and a server or a C string could read the field differently */
        for (const uint8_t *q = p; q < eol; q++)
            if ((*q < 0x20 && *q != '\t') || *q == 0x7f)
                return HTTP_HOST_MALFORMED;
        /* A line starting with SP or HTAB (obsolete folding) has an empty field
         * name and is rejected by the tchar check below. */
        const uint8_t *c = p;
        while (c < eol && is_tchar(*c))
            c++;
        if (c == p || c == eol || *c != ':')
            return HTTP_HOST_MALFORMED;          /* includes whitespace before ':' */
        if (ieq(p, (size_t)(c - p), "host")) {
            if (seen_host)
                return HTTP_HOST_MALFORMED;
            seen_host = true;
            const uint8_t *v = c + 1, *ve = eol;
            while (v < ve && (*v == ' ' || *v == '\t')) v++;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
            if (!have_target_auth) {
                if (parse_authority(v, (size_t)(ve - v), r) != HTTP_HOST_OK)
                    return HTTP_HOST_MALFORMED;
            } else if (!same_authority(v, (size_t)(ve - v), ta, tal, r, connect)) {
                r->host_differs = true;
            }
        }
        p = eol + 2;
    }
    r->head_len = (size_t)(eol + 2 - data);
    return HTTP_HOST_OK;
}

static const char *const trace_fields[] = {
    "via", "forwarded", "forwarded-for", "forwarded-for-ip", "x-forwarded", "x-real-ip", "client-ip",
    "true-client-ip", "x-client-ip", "x-cluster-client-ip", "x-originating-ip", "cf-connecting-ip",
    "proxy-connection", "x-proxy-id", "x-proxy-connection", "xroxy-connection",
};

bool http_trace_field(const uint8_t *n, size_t nl)
{
    for (size_t i = 0; i < sizeof trace_fields / sizeof trace_fields[0]; i++)
        if (ieq(n, nl, trace_fields[i]))
            return true;
    static const char pre[] = "x-forwarded-";
    if (nl < sizeof pre - 1)
        return false;
    for (size_t i = 0; i < sizeof pre - 1; i++)
        if (lower_c(n[i]) != (uint8_t)pre[i])
            return false;
    return true;
}

bool http_via_name_ok(const char *name)
{
    size_t n = strlen(name);
    if (n == 0 || n >= HTTP_VIA_NAME_MAX)
        return false;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = (uint8_t)name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
            return false;
    }
    return true;
}

/* Via = #( received-protocol RWS received-by [ RWS comment ] ); a comment may hold commas */
static bool via_value_has(const uint8_t *p, const uint8_t *end, const char *name, size_t nl)
{
    while (p < end) {
        while (p < end && (*p == ' ' || *p == '\t' || *p == ','))
            p++;
        while (p < end && *p != ' ' && *p != '\t' && *p != ',')     /* received-protocol */
            p++;
        while (p < end && (*p == ' ' || *p == '\t'))
            p++;
        const uint8_t *by = p;
        while (p < end && *p != ' ' && *p != '\t' && *p != ',' && *p != '(')
            p++;
        if ((size_t)(p - by) == nl) {
            size_t i = 0;
            while (i < nl && lower_c(by[i]) == lower_c((uint8_t)name[i]))
                i++;
            if (i == nl)
                return true;
        }
        int depth = 0;                                          /* the rest of the entry */
        while (p < end && (depth || *p != ',')) {
            if (*p == '\\' && depth && p + 1 < end)
                p++;
            else if (*p == '(')
                depth++;
            else if (*p == ')' && depth)
                depth--;
            p++;
        }
    }
    return false;
}

bool http_via_has(const uint8_t *b, size_t hl, const char *name)
{
    size_t nl = strlen(name);
    if (!nl || hl < 4)
        return false;
    const uint8_t *end = b + hl - 2, *p = find_crlf(b, end);
    if (!p)
        return false;
    for (p += 2; p < end;) {
        const uint8_t *eol = find_crlf(p, end + 2);
        if (!eol)
            return false;
        const uint8_t *c = memchr(p, ':', (size_t)(eol - p));
        if (c && ieq(p, (size_t)(c - p), "via") && via_value_has(c + 1, eol, name, nl))
            return true;
        p = eol + 2;
    }
    return false;
}

int http_via_collect(const uint8_t *b, size_t hl, char out[HTTP_VIA_MAX])
{
    size_t o = 0;
    out[0] = '\0';
    if (hl < 4)
        return 0;
    const uint8_t *end = b + hl - 2, *p = find_crlf(b, end);
    for (p = p ? p + 2 : end; p < end;) {
        const uint8_t *eol = find_crlf(p, end + 2), *c = eol ? memchr(p, ':', (size_t)(eol - p)) : NULL;
        if (!eol)
            break;
        if (c && ieq(p, (size_t)(c - p), "via")) {
            const uint8_t *v = c + 1, *ve = eol;
            while (v < ve && (*v == ' ' || *v == '\t'))
                v++;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t'))
                ve--;
            size_t l = (size_t)(ve - v);
            if (l) {
                if (o + (o ? 2 : 0) + l >= HTTP_VIA_MAX)
                    return -1;
                if (o) {
                    memcpy(out + o, ", ", 2);
                    o += 2;
                }
                memcpy(out + o, v, l);
                out[o += l] = '\0';
            }
        }
        p = eol + 2;
    }
    return 0;
}
