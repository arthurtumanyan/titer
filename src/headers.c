/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "headers.h"
#include "http_host.h"

/* 'header anonymous': fields that name the client, the way it came, or what it did before */
static const char *const anon_rm[] = {
    "from", "referer", "cookie", "via", "forwarded", "x-real-ip", "client-ip", "true-client-ip", "x-client-ip",
    "x-cluster-client-ip", "x-originating-ip", "cf-connecting-ip", "user-agent",
};
static const char anon_prefix[] = "x-forwarded-";
static const char anon_ua[] = "Mozilla/5.0";
static const char *const anon_resp[] = { "set-cookie" };

__attribute__((format(printf, 3, 4)))
static bool fail(char *err, size_t errlen, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
    return false;
}

static bool is_tchar(uint8_t c)
{
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
        return true;
    return c && strchr("!#$%&'*+-.^_`|~", c) != NULL;
}

static uint8_t lower(uint8_t c) { return c >= 'A' && c <= 'Z' ? (uint8_t)(c + 32) : c; }

static bool ieq(const uint8_t *a, size_t n, const char *b)
{
    if (strlen(b) != n)
        return false;
    for (size_t i = 0; i < n; i++)
        if (lower(a[i]) != (uint8_t)b[i])
            return false;
    return true;
}

static bool istarts(const uint8_t *a, size_t n, const char *b, size_t bl)
{
    if (n < bl)
        return false;
    for (size_t i = 0; i < bl; i++)
        if (lower(a[i]) != (uint8_t)b[i])
            return false;
    return true;
}

/* fields that frame the message or route it: never removed or set by a policy */
static bool protected_name(const char *n)
{
    return !strcmp(n, "host") || !strcmp(n, "content-length") || !strcmp(n, "transfer-encoding");
}

static bool hop_by_hop(const char *n)
{
    return !strcmp(n, "connection") || !strcmp(n, "keep-alive") || !strcmp(n, "proxy-connection") ||
           !strcmp(n, "upgrade") || !strcmp(n, "te");
}

/* a field name, lower-cased into out; a trailing '*' (when allowed) makes it a prefix */
static bool name_arg(const char *s, size_t n, bool star_ok, char *out, bool *prefix, char *err, size_t errlen)
{
    *prefix = star_ok && n && s[n - 1] == '*';
    size_t k = n - *prefix;
    if ((!k && !*prefix) || n >= HDR_NAME_MAX)
        return fail(err, errlen, "header name '%.*s': 1 to %d characters", (int)(n > 64 ? 64 : n), s, HDR_NAME_MAX - 1);
    for (size_t i = 0; i < k; i++) {
        if (!is_tchar((uint8_t)s[i]) || s[i] == '*')
            return fail(err, errlen, "header name '%.*s': not a field name", (int)n, s);
        out[i] = (char)lower((uint8_t)s[i]);
    }
    out[k] = '\0';
    if (!*prefix && protected_name(out))
        return fail(err, errlen, "header '%s' frames or routes the request and cannot be changed", out);
    return true;
}

static int hexv(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool add_names(hdr_name **list, uint8_t *count, const char *arg, char *err, size_t errlen)
{
    for (const char *s = arg;;) {
        const char *e = strchr(s, ',');
        size_t n = e ? (size_t)(e - s) : strlen(s);
        char nm[HDR_NAME_MAX];
        bool prefix;
        if (!name_arg(s, n, true, nm, &prefix, err, errlen))
            return false;
        if (*count == HDR_NAMES_MAX)
            return fail(err, errlen, "more than %d header names", HDR_NAMES_MAX);
        hdr_name *nl = realloc(*list, (*count + 1u) * sizeof **list);
        if (!nl)
            return fail(err, errlen, "out of memory");
        *list = nl;
        if (!(nl[*count].name = strdup(nm)))
            return fail(err, errlen, "out of memory");
        nl[(*count)++].prefix = prefix;
        if (!e)
            return true;
        s = e + 1;
    }
}

static bool add_set(hdr_policy *p, const char *arg, char *err, size_t errlen)
{
    const char *eq = strchr(arg, '=');
    if (!eq)
        return fail(err, errlen, "header set: expected NAME=VALUE");
    char nm[HDR_NAME_MAX], val[HDR_VALUE_MAX];
    bool prefix;
    if (!name_arg(arg, (size_t)(eq - arg), false, nm, &prefix, err, errlen))
        return false;
    if (hop_by_hop(nm))
        return fail(err, errlen, "header set: '%s' is a hop-by-hop field", nm);
    size_t o = 0;
    for (const char *s = eq + 1; *s; s++) {
        int c = (uint8_t)*s;
        if (c == '%') {
            int h = hexv(s[1]), l = h < 0 ? -1 : hexv(s[2]);
            if (l < 0)
                return fail(err, errlen, "header set %s: '%%' needs two hex digits", nm);
            c = h * 16 + l;
            s += 2;
        }
        if (c < 0x20 || c > 0x7e)
            return fail(err, errlen, "header set %s: value byte 0x%02x is not printable", nm, c);
        if (o == sizeof val - 1)
            return fail(err, errlen, "header set %s: value longer than %d bytes", nm, HDR_VALUE_MAX - 1);
        val[o++] = (char)c;
    }
    val[o] = '\0';
    if (!o || val[0] == ' ' || val[o - 1] == ' ')
        return fail(err, errlen, "header set %s: empty value, or spaces around it", nm);
    for (int i = 0; i < p->n_set; i++)
        if (!strcasecmp(p->set[i].name, nm))
            return fail(err, errlen, "header set %s given twice", nm);
    if (p->n_set == HDR_SETS_MAX)
        return fail(err, errlen, "more than %d 'header set'", HDR_SETS_MAX);
    hdr_set *ns = realloc(p->set, (p->n_set + 1u) * sizeof *ns);
    if (!ns)
        return fail(err, errlen, "out of memory");
    p->set = ns;
    ns[p->n_set].name = strndup(arg, (size_t)(eq - arg));
    ns[p->n_set].value = strdup(val);
    if (!ns[p->n_set].name || !ns[p->n_set].value) {
        free(ns[p->n_set].name);
        free(ns[p->n_set].value);
        return fail(err, errlen, "out of memory");
    }
    p->n_set++;
    return true;
}

bool hdr_policy_add(hdr_policy **pp, bool response, const char *sub, const char *arg, char *err, size_t errlen)
{
    if (!*pp && !(*pp = calloc(1, sizeof **pp)))
        return fail(err, errlen, "out of memory");
    hdr_policy *p = *pp;
    if (!response && !strcmp(sub, "anonymous")) {
        if (p->anonymous)
            return fail(err, errlen, "'header anonymous' given twice");
        p->anonymous = true;
        return true;
    }
    if (!arg)
        return fail(err, errlen, "'%s %s' needs a value", response ? "response" : "header", sub);
    if (!strcmp(sub, "remove"))
        return response ? add_names(&p->resp, &p->n_resp, arg, err, errlen) : add_names(&p->rm, &p->n_rm, arg, err, errlen);
    if (!response && !strcmp(sub, "set"))
        return add_set(p, arg, err, errlen);
    return fail(err, errlen, response ? "response: expected 'remove NAMES'"
                                      : "header: expected anonymous, 'remove NAMES' or 'set NAME=VALUE'");
}

void hdr_policy_free(hdr_policy *p)
{
    if (!p)
        return;
    for (int i = 0; i < p->n_rm; i++)
        free(p->rm[i].name);
    for (int i = 0; i < p->n_resp; i++)
        free(p->resp[i].name);
    for (int i = 0; i < p->n_set; i++) {
        free(p->set[i].name);
        free(p->set[i].value);
    }
    free(p->rm);
    free(p->resp);
    free(p->set);
    free(p);
}

__attribute__((format(printf, 3, 4)))
static void app(char *out, size_t outlen, const char *fmt, ...)
{
    size_t l = strlen(out);
    if (l + 1 >= outlen)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(out + l, outlen - l, fmt, ap);
    va_end(ap);
}

static void app_names(char *out, size_t outlen, const char *what, const hdr_name *n, int count)
{
    for (int i = 0; i < count; i++)
        app(out, outlen, "%s%s%s", i ? "," : what, n[i].name, n[i].prefix ? "*" : "");
}

void hdr_policy_describe(const hdr_policy *p, char *out, size_t outlen)
{
    if (!p)
        return;
    if (p->anonymous)
        app(out, outlen, " header anonymous");
    app_names(out, outlen, " header remove ", p->rm, p->n_rm);
    for (int i = 0; i < p->n_set; i++) {
        app(out, outlen, " header set %s=", p->set[i].name);
        for (const char *v = p->set[i].value; *v; v++)
            app(out, outlen, *v == ' ' || *v == '%' || *v == '#' ? "%%%02X" : "%c", (unsigned char)*v);
    }
    app_names(out, outlen, " response remove ", p->resp, p->n_resp);
}

/* ---- rewriting ------------------------------------------------------------------------ */
static bool in_names(const hdr_name *l, int n, const uint8_t *nm, size_t nl)
{
    for (int i = 0; i < n; i++) {
        size_t k = strlen(l[i].name);
        if (l[i].prefix ? istarts(nm, nl, l[i].name, k) : ieq(nm, nl, l[i].name))
            return true;
    }
    return false;
}

#define CONN_TOKENS 16
typedef struct {
    const uint8_t *tok[CONN_TOKENS];
    size_t len[CONN_TOKENS];
    int n;
} conn_tokens;

static bool ws(uint8_t c) { return c == ' ' || c == '\t'; }

static void trim(const uint8_t **v, const uint8_t **ve)
{
    while (*v < *ve && ws(**v))
        (*v)++;
    while (*ve > *v && ws((*ve)[-1]))
        (*ve)--;
}

/* the field names a Connection field lists (RFC 9110 7.6.1); false when there are too many */
static bool add_tokens(conn_tokens *t, const uint8_t *v, const uint8_t *ve)
{
    while (v < ve) {
        const uint8_t *e = memchr(v, ',', (size_t)(ve - v));
        const uint8_t *s = v, *se = e ? e : ve;
        trim(&s, &se);
        if (se > s) {
            if (t->n == CONN_TOKENS)
                return false;
            t->tok[t->n] = s;
            t->len[t->n++] = (size_t)(se - s);
        }
        v = e ? e + 1 : ve;
    }
    return true;
}

static bool named_by(const conn_tokens *t, const uint8_t *nm, size_t nl)
{
    for (int i = 0; i < t->n; i++)
        if (t->len[i] == nl) {
            size_t j = 0;
            while (j < nl && lower(t->tok[i][j]) == lower(nm[j]))
                j++;
            if (j == nl)
                return true;
        }
    return false;
}

static bool is_hop(const uint8_t *nm, size_t nl, const conn_tokens *t)
{
    return ieq(nm, nl, "connection") || ieq(nm, nl, "keep-alive") || ieq(nm, nl, "proxy-connection") ||
           ieq(nm, nl, "upgrade") || ieq(nm, nl, "te") || named_by(t, nm, nl);
}

/* framing and routing fields stay, also when a prefix or Connection would remove them */
static bool kept(const uint8_t *nm, size_t nl)
{
    return ieq(nm, nl, "host") || ieq(nm, nl, "content-length") || ieq(nm, nl, "transfer-encoding");
}

static bool req_removed(const hdr_policy *p, const uint8_t *nm, size_t nl)
{
    if (in_names(p->rm, p->n_rm, nm, nl))
        return true;
    for (int i = 0; i < p->n_set; i++)
        if (strlen(p->set[i].name) == nl && !strncasecmp((const char *)nm, p->set[i].name, nl))
            return true;
    if (p->anonymous) {
        for (size_t i = 0; i < sizeof anon_rm / sizeof anon_rm[0]; i++)
            if (ieq(nm, nl, anon_rm[i]))
                return true;
        if (istarts(nm, nl, anon_prefix, sizeof anon_prefix - 1))
            return true;
    }
    return false;
}

static bool resp_removed(const hdr_policy *p, const uint8_t *nm, size_t nl)
{
    if (in_names(p->resp, p->n_resp, nm, nl))
        return true;
    if (p->anonymous)
        for (size_t i = 0; i < sizeof anon_resp / sizeof anon_resp[0]; i++)
            if (ieq(nm, nl, anon_resp[i]))
                return true;
    return false;
}

/* One field line of a checked head: name [p, colon), value trimmed [v, ve), next line at *next. */
typedef struct {
    const uint8_t *p, *colon, *v, *ve, *next;
} field;

static bool next_field(const uint8_t **cur, const uint8_t *end, field *f)
{
    const uint8_t *eol = *cur;
    while (eol + 1 < end && !(eol[0] == '\r' && eol[1] == '\n'))
        eol++;
    if (eol == *cur)
        return false;                           /* the empty line */
    f->p = *cur;
    f->colon = memchr(f->p, ':', (size_t)(eol - f->p));
    f->v = f->colon + 1;
    f->ve = eol;
    trim(&f->v, &f->ve);
    f->next = eol + 2;
    *cur = f->next;
    return true;
}

#define ADD(s, l) do { if ((size_t)(l) > cap - o) return HDR_BAD; memcpy(out + o, (s), (l)); o += (l); } while (0)

/* keep: the connection stays open (hdr_stream): no Connection: close unless the client sent close; *last: the
 * request is the connection's last one (close sent, or HTTP/1.0 without keep-alive) */
static int request_head(const uint8_t *b, size_t hl, const hdr_policy *p, const char *via, bool elite, bool keep,
                        uint8_t *out, size_t cap, size_t *outlen, hdr_body *body, bool *upgrade, bool *last)
{
    memset(body, 0, sizeof *body);
    *upgrade = false;
    const uint8_t *end = b + hl, *first = (const uint8_t *)memchr(b, '\n', hl) + 1, *cur = first;
    conn_tokens t = { .n = 0 };
    int n_cl = 0, n_te = 0;
    uint64_t cl = 0;
    bool has_upg = false;
    field f;
    while (next_field(&cur, end, &f)) {
        size_t nl = (size_t)(f.colon - f.p);
        if (ieq(f.p, nl, "connection") && !add_tokens(&t, f.v, f.ve))
            return HDR_BAD;
        has_upg |= ieq(f.p, nl, "upgrade") && f.v < f.ve;
        if (ieq(f.p, nl, "content-length")) {
            if (++n_cl > 1 || f.v == f.ve || f.ve - f.v > 18)
                return HDR_BAD;
            for (const uint8_t *d = f.v; d < f.ve; d++) {
                if (*d < '0' || *d > '9')
                    return HDR_BAD;
                cl = cl * 10 + (uint64_t)(*d - '0');
            }
        }
        if (ieq(f.p, nl, "transfer-encoding") && (++n_te > 1 || !ieq(f.v, (size_t)(f.ve - f.v), "chunked")))
            return HDR_BAD;
    }
    if (n_cl && n_te)
        return HDR_BAD;
    bool v10 = !memcmp(first - 10, "HTTP/1.0\r\n", 10);
    /* a kept connection: Transfer-Encoding only in HTTP/1.1 (RFC 9112 6.1: an HTTP/1.0 request with it has faulty
     * framing), so that no server reads the body another way and takes the bytes after it for a request of its own */
    if (keep && n_te && memcmp(first - 10, "HTTP/1.1\r\n", 10))
        return HDR_BAD;
    body->mode = n_te ? HB_CHUNKED : n_cl && cl ? HB_LENGTH : HB_NONE;
    body->left = cl;
    body->done = body->mode == HB_NONE;
    /* a protocol upgrade (WebSocket): GET over HTTP/1.1 without a body, Upgrade named by
     * Connection, and not refused by 'header remove upgrade' */
    size_t ll = (size_t)(first - b);
    bool up = has_upg && body->done && ll >= 16 && !memcmp(b, "GET ", 4) && !memcmp(first - 10, "HTTP/1.1\r\n", 10) &&
              named_by(&t, (const uint8_t *)"upgrade", 7) && !req_removed(p, (const uint8_t *)"upgrade", 7);
    size_t o = 0;
    ADD(b, (size_t)(first - b));                /* the request line */
    cur = first;
    while (next_field(&cur, end, &f)) {
        size_t nl = (size_t)(f.colon - f.p);
        if (kept(f.p, nl) || (up && ieq(f.p, nl, "upgrade")) || (!is_hop(f.p, nl, &t) && !req_removed(p, f.p, nl) && !(elite && http_trace_field(f.p, nl))))
            ADD(f.p, (size_t)(f.next - f.p));
    }
    for (int i = 0; i < p->n_set; i++) {
        ADD(p->set[i].name, strlen(p->set[i].name));
        ADD(": ", 2);
        ADD(p->set[i].value, strlen(p->set[i].value));
        ADD("\r\n", 2);
    }
    if (p->anonymous) {
        bool own = false;
        for (int i = 0; i < p->n_set; i++)
            own |= !strcasecmp(p->set[i].name, "user-agent");
        if (!own) {
            ADD("User-Agent: ", 12);
            ADD(anon_ua, sizeof anon_ua - 1);
            ADD("\r\n", 2);
        }
    }
    if (via && !elite && !req_removed(p, (const uint8_t *)"via", 3)) {
        ADD("Via: 1.1 ", 9);
        ADD(via, strlen(via));
        ADD("\r\n", 2);
    }
    bool close = !keep || named_by(&t, (const uint8_t *)"close", 5);
    bool ka10 = !close && v10 && named_by(&t, (const uint8_t *)"keep-alive", 10);
    if (up)
        ADD("Connection: upgrade\r\n", 21);
    else if (close)
        ADD("Connection: close\r\n", 19);
    else if (ka10)
        ADD("Connection: keep-alive\r\n", 24);
    ADD("\r\n", 2);
    *outlen = o;
    *upgrade = up;
    if (last)
        *last = !up && (close || (v10 && !ka10));
    return HDR_OK;
}

int hdr_request(const uint8_t *b, size_t hl, const hdr_policy *p, const char *via, bool elite, uint8_t *out, size_t cap,
                size_t *outlen, hdr_body *body, bool *upgrade)
{
    return request_head(b, hl, p, via, elite, false, out, cap, outlen, body, upgrade, NULL);
}

int hdr_response(const uint8_t *b, size_t n, size_t max, const hdr_policy *p, bool upgrade, uint8_t *out,
                 size_t cap, size_t *used, size_t *outlen, uint8_t *kind)
{
    if (n > max)
        n = max;
    /* status line: HTTP/1.x SP 3DIGIT [SP reason] CRLF */
    static const char ver[] = "HTTP/1.";
    for (size_t i = 0; i < n && i < 7; i++)
        if (b[i] != (uint8_t)ver[i])
            return HDR_BAD;
    const uint8_t *end = b + n, *eol = b;
    while (eol < end && *eol != '\r' && *eol != '\n')
        eol++;
    if (eol + 1 >= end)
        return n >= max ? HDR_TOO_BIG : HDR_MORE;
    if (eol[0] != '\r' || eol[1] != '\n' || eol - b < 12 || (b[7] != '0' && b[7] != '1') || b[8] != ' ' ||
        (eol - b > 12 && b[12] != ' '))
        return HDR_BAD;
    int status = 0;
    for (int i = 9; i < 12; i++) {
        if (b[i] < '0' || b[i] > '9')
            return HDR_BAD;
        status = status * 10 + b[i] - '0';
    }
    for (const uint8_t *r = b + 12; r < eol; r++)
        if ((*r < 0x20 && *r != '\t') || *r == 0x7f)
            return HDR_BAD;
    const uint8_t *first = eol + 2, *cur = first;
    /* the fields: as strict as for requests (no folding, no bare CR or LF, a token before ':') */
    for (;;) {
        const uint8_t *e = cur;
        while (e < end && *e != '\r' && *e != '\n')
            e++;
        if (e + 1 >= end)
            return n >= max ? HDR_TOO_BIG : HDR_MORE;
        if (e[0] != '\r' || e[1] != '\n')
            return HDR_BAD;
        if (e == cur)
            break;
        const uint8_t *c = cur;
        while (c < e && is_tchar(*c))
            c++;
        if (c == cur || c == e || *c != ':')
            return HDR_BAD;
        for (const uint8_t *v = c + 1; v < e; v++)
            if ((*v < 0x20 && *v != '\t') || *v == 0x7f)
                return HDR_BAD;
        cur = e + 2;
    }
    *used = (size_t)(cur + 2 - b);
    *kind = status == 101 ? HR_SWITCHED : status >= 100 && status <= 199 ? HR_INTERIM : HR_FINAL;
    end = cur + 2;
    conn_tokens t = { .n = 0 };
    bool has_upg = false;
    field f;
    for (cur = first; next_field(&cur, end, &f);) {
        size_t nl = (size_t)(f.colon - f.p);
        if (ieq(f.p, nl, "connection") && !add_tokens(&t, f.v, f.ve))
            return HDR_BAD;
        has_upg |= ieq(f.p, nl, "upgrade") && f.v < f.ve;
    }
    bool sw = *kind == HR_SWITCHED;
    if (sw && (!upgrade || !has_upg))           /* not asked for, or not saying to what */
        return HDR_BAD;
    size_t o = 0;
    ADD(b, (size_t)(first - b));
    for (cur = first; next_field(&cur, end, &f);) {
        size_t nl = (size_t)(f.colon - f.p);
        if (kept(f.p, nl) || (sw && ieq(f.p, nl, "upgrade")) || (!is_hop(f.p, nl, &t) && !resp_removed(p, f.p, nl)))
            ADD(f.p, (size_t)(f.next - f.p));
    }
    if (sw)
        ADD("Connection: upgrade\r\n", 21);
    else if (*kind == HR_FINAL)
        ADD("Connection: close\r\n", 19);
    ADD("\r\n", 2);
    *outlen = o;
    return HDR_OK;
}
#undef ADD

bool hdr_response_body(const uint8_t *b, size_t hl, bool head_req, hdr_body *body)
{
    memset(body, 0, sizeof *body);
    int status = hl >= 12 ? (b[9] - '0') * 100 + (b[10] - '0') * 10 + (b[11] - '0') : 0;
    if (head_req || (status >= 100 && status <= 199) || status == 204 || status == 304) {
        body->done = true;
        return true;
    }
    const uint8_t *first = memchr(b, '\n', hl), *end = b + hl, *cur;
    if (!first)
        return false;
    cur = first + 1;
    int n_cl = 0, n_te = 0;
    uint64_t cl = 0;
    bool chunked = false;
    field f;
    while (next_field(&cur, end, &f)) {
        size_t nl = (size_t)(f.colon - f.p);
        if (ieq(f.p, nl, "content-length")) {
            if (++n_cl > 1 || f.v == f.ve || f.ve - f.v > 18)
                return false;
            for (const uint8_t *d = f.v; d < f.ve; d++) {
                if (*d < '0' || *d > '9')
                    return false;
                cl = cl * 10 + (uint64_t)(*d - '0');
            }
        }
        if (ieq(f.p, nl, "transfer-encoding")) {
            n_te++;
            chunked = ieq(f.v, (size_t)(f.ve - f.v), "chunked");
        }
    }
    if ((n_cl && n_te) || n_te > 1 || (n_te && !chunked) || (!n_cl && !n_te))
        return false;
    body->mode = n_te ? HB_CHUNKED : cl ? HB_LENGTH : HB_NONE;
    body->left = cl;
    body->done = body->mode == HB_NONE;
    return true;
}

/* ---- the request body ----------------------------------------------------------------- */
enum { CK_SIZE0, CK_SIZE, CK_SIZE_WS, CK_EXT, CK_SIZE_LF, CK_DATA, CK_DATA_CR, CK_DATA_LF, CK_TRAILER0,
       CK_TRAILER, CK_TRAILER_LF, CK_END_LF };

ssize_t hdr_body_feed(hdr_body *s, const uint8_t *d, size_t n)
{
    if (s->done)
        return 0;
    if (s->mode == HB_LENGTH) {
        size_t k = s->left < n ? (size_t)s->left : n;
        s->left -= k;
        s->done = !s->left;
        return (ssize_t)k;
    }
    size_t i = 0;
    while (i < n && !s->done) {
        uint8_t c = d[i];
        int h = hexv((char)c);
        switch (s->st) {
        case CK_SIZE0:
            if (h < 0)
                return -1;
            s->left = (uint64_t)h;
            s->digits = 1;
            s->st = CK_SIZE;
            break;
        case CK_SIZE:
            if (h >= 0) {
                if (++s->digits > 15)
                    return -1;
                s->left = s->left * 16 + (uint64_t)h;
            } else if (c == ';') {
                s->st = CK_EXT;
            } else if (ws(c)) {
                s->st = CK_SIZE_WS;
            } else if (c == '\r') {
                s->st = CK_SIZE_LF;
            } else {
                return -1;
            }
            break;
        case CK_SIZE_WS:
            if (c == ';')
                s->st = CK_EXT;
            else if (c == '\r')
                s->st = CK_SIZE_LF;
            else if (!ws(c))
                return -1;
            break;
        case CK_EXT:
            if (c == '\r')
                s->st = CK_SIZE_LF;
            else if (c == '\n')
                return -1;
            break;
        case CK_SIZE_LF:
            if (c != '\n')
                return -1;
            s->st = s->left ? CK_DATA : CK_TRAILER0;
            break;
        case CK_DATA: {
            size_t k = s->left < n - i ? (size_t)s->left : n - i;
            s->left -= k;
            i += k;
            if (!s->left)
                s->st = CK_DATA_CR;
            continue;
        }
        case CK_DATA_CR:
            if (c != '\r')
                return -1;
            s->st = CK_DATA_LF;
            break;
        case CK_DATA_LF:
            if (c != '\n')
                return -1;
            s->st = CK_SIZE0;
            break;
        case CK_TRAILER0:
            if (c == '\r')
                s->st = CK_END_LF;
            else if (c == '\n')
                return -1;
            else
                s->st = CK_TRAILER;
            break;
        case CK_TRAILER:
            if (c == '\r')
                s->st = CK_TRAILER_LF;
            else if (c == '\n')
                return -1;
            break;
        case CK_TRAILER_LF:
            if (c != '\n')
                return -1;
            s->st = CK_TRAILER0;
            break;
        case CK_END_LF:
            if (c != '\n')
                return -1;
            s->done = true;
            break;
        }
        i++;
    }
    return (ssize_t)i;
}
