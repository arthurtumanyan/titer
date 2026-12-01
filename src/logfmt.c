/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Connection record formats; see logfmt.h.
 */
#include <stdio.h>
#include <string.h>
#include "logfmt.h"

/* name, and whether the text line writes the bare value (the positional fields of the line titer
 * always wrote) or name=value */
static const struct { const char *name; bool bare; } F[LF_N] = {
    [LF_TIME] = { "time", true },          [LF_CONN] = { "conn", false },
    [LF_LISTENER] = { "listener", true },  [LF_CLIENT] = { "client", true },
    [LF_CLIENT_IP] = { "client_ip", false }, [LF_CLIENT_PORT] = { "client_port", false },
    [LF_DST] = { "dst", true },            [LF_HOST] = { "host", true },
    [LF_PROTO] = { "proto", true },        [LF_RULE] = { "rule", false },
    [LF_RESULT] = { "result", true },      [LF_UP] = { "up", false },
    [LF_DOWN] = { "down", false },         [LF_MS] = { "ms", false },
    [LF_USER] = { "user", false },         [LF_ALPN] = { "alpn", false },
    [LF_JA4] = { "ja4", false },           [LF_TLS] = { "tls", false },
    [LF_ECH] = { "ech", false },
    [LF_SOCKS] = { "socks", false },
};

int logfmt_lookup(const char *name)
{
    for (int i = 0; i < LF_N; i++)
        if (!strcmp(name, F[i].name))
            return i;
    return -1;
}

void logfmt_access_default(logfmt *f)
{
    static const uint8_t d[] = { LF_TIME, LF_LISTENER, LF_CLIENT, LF_DST, LF_HOST, LF_PROTO, LF_RULE, LF_RESULT,
                                 LF_UP, LF_DOWN, LF_MS, LF_USER };
    memcpy(f->f, d, sizeof d);
    f->n = sizeof d;
}

void logfmt_all(logfmt *f)
{
    static const uint8_t d[] = { LF_TIME, LF_LISTENER, LF_CLIENT, LF_DST, LF_HOST, LF_PROTO, LF_RULE, LF_RESULT,
                                 LF_UP, LF_DOWN, LF_MS, LF_CONN, LF_USER, LF_ALPN, LF_JA4, LF_TLS, LF_ECH,
                                 LF_SOCKS };
    _Static_assert(sizeof d == LF_N - 2, "every field but client_ip and client_port (client has both)");
    memcpy(f->f, d, sizeof d);
    f->n = sizeof d;
}

bool logfmt_parse(char *const *words, size_t n, logfmt *out, char *err, size_t errlen)
{
    bool seen[LF_N] = { false };
    if (!n) {
        snprintf(err, errlen, "expected one or more fields: %s", "time conn listener client client_ip "
                 "client_port dst host proto rule result up down ms user alpn ja4 tls ech socks");
        return false;
    }
    if (n > LF_N) {
        snprintf(err, errlen, "at most %d fields", LF_N);
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        int k = logfmt_lookup(words[i]);
        if (k < 0) {
            snprintf(err, errlen, "unknown field '%.64s' (time conn listener client client_ip client_port dst "
                     "host proto rule result up down ms user alpn ja4 tls ech socks)", words[i]);
            return false;
        }
        if (seen[k]) {
            snprintf(err, errlen, "field '%s' given twice", F[k].name);
            return false;
        }
        seen[k] = true;
        out->f[i] = (uint8_t)k;
    }
    out->n = (uint8_t)n;
    return true;
}

size_t logfmt_text(const logfmt *f, char *out, size_t cap)
{
    size_t n = 0;
    if (cap)
        out[0] = 0;
    for (unsigned i = 0; i < f->n; i++) {
        int k = snprintf(out + n, cap - n, "%s%s", i ? " " : "", F[f->f[i]].name);
        if (k < 0 || (size_t)k >= cap - n)
            return n;
        n += (size_t)k;
    }
    return n;
}

typedef struct { char *b; size_t cap, n; bool json, first, full; } buf;

static void put(buf *o, const char *s, size_t len)
{
    if (o->full || len >= o->cap - o->n) {
        o->full = true;
        return;
    }
    memcpy(o->b + o->n, s, len);
    o->n += len;
    o->b[o->n] = 0;
}

static void puts_(buf *o, const char *s) { put(o, s, strlen(s)); }

/* the separator and the name of a field */
static void key(buf *o, int field)
{
    if (o->json) {
        puts_(o, o->first ? "\"" : ",\"");
        puts_(o, F[field].name);
        puts_(o, "\":");
    } else {
        if (!o->first)
            puts_(o, " ");
        if (!F[field].bare) {
            puts_(o, F[field].name);
            puts_(o, "=");
        }
    }
    o->first = false;
}

/* a string value: JSON escaped, or in text every byte outside '!'..'~' and '%' itself as %XX (a value
 * never breaks the line into other fields) */
static void str(buf *o, const char *s)
{
    char e[8];
    if (o->json)
        puts_(o, "\"");
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned c = *p;
        if (o->json) {
            if (c == '"' || c == '\\') {
                e[0] = '\\', e[1] = (char)c;
                put(o, e, 2);
            } else if (c < 0x20 || c == 0x7f) {
                snprintf(e, sizeof e, "\\u%04x", c);
                puts_(o, e);
            } else
                put(o, (const char *)p, 1);
        } else if (c < '!' || c > '~' || c == '%') {
            snprintf(e, sizeof e, "%%%02X", c);
            puts_(o, e);
        } else
            put(o, (const char *)p, 1);
    }
    if (o->json)
        puts_(o, "\"");
}

static void num(buf *o, uint64_t v)
{
    char d[24];
    snprintf(d, sizeof d, "%llu", (unsigned long long)v);
    puts_(o, d);
}

/* a positional field of the text line that has no value: "-" (JSON: "") */
static void sval(buf *o, int field, const char *s, bool always)
{
    if ((!s || !*s) && !always)
        return;
    key(o, field);
    if (!s || !*s)
        puts_(o, o->json ? "\"\"" : "-");
    else
        str(o, s);
}

size_t logfmt_render(const logfmt *f, const logrec *r, bool json, bool nl, char *out, size_t cap)
{
    buf o = { out, cap, 0, json, true, false };
    if (!cap)
        return 0;
    out[0] = 0;
    if (json)
        puts_(&o, "{");
    for (unsigned i = 0; i < f->n; i++) {
        int k = f->f[i];
        switch (k) {
        case LF_TIME: sval(&o, k, r->time, true); break;
        case LF_LISTENER: sval(&o, k, r->listener, true); break;
        case LF_CLIENT: sval(&o, k, r->client, true); break;
        case LF_DST: sval(&o, k, r->dst, true); break;
        case LF_HOST: sval(&o, k, r->host, true); break;
        case LF_PROTO: sval(&o, k, r->proto, true); break;
        case LF_RESULT: sval(&o, k, r->result, true); break;
        case LF_CLIENT_IP: sval(&o, k, r->client_ip, false); break;
        case LF_USER: sval(&o, k, r->user, false); break;
        case LF_ALPN: sval(&o, k, r->alpn, false); break;
        case LF_JA4: sval(&o, k, r->ja4, false); break;
        case LF_TLS: sval(&o, k, r->tls, false); break;
        case LF_SOCKS: sval(&o, k, r->socks, false); break;
        case LF_ECH:
            if (r->ech >= 0) {
                key(&o, k);
                puts_(&o, json ? (r->ech ? "true" : "false") : (r->ech ? "yes" : "no"));
            }
            break;
        case LF_CLIENT_PORT:
            if (r->client_port) {
                key(&o, k);
                num(&o, r->client_port);
            }
            break;
        case LF_CONN: key(&o, k); num(&o, r->conn); break;
        case LF_RULE: key(&o, k); num(&o, r->rule); break;
        case LF_UP: key(&o, k); num(&o, r->up); break;
        case LF_DOWN: key(&o, k); num(&o, r->down); break;
        case LF_MS: key(&o, k); num(&o, r->ms); break;
        }
    }
    puts_(&o, json ? (nl ? "}\n" : "}") : "\n");
    return o.full ? 0 : o.n;
}
