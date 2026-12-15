/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "config.h"
#include "httpproxy.h"
#include "util.h"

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

/* The target, from what http_host_parse found in the request line: it checked the form (host[:port]
 * or [v6][:port]) and the port (1-65535), and normalized a name (or an IPv4 address). Here only
 * what is inside brackets is checked: an IPv6 address. */
static bool authority(const uint8_t *p, size_t n, uint16_t def, px_req *q)
{
    q->port = q->r.port ? q->r.port : def;
    if (p[0] != '[') {
        if (!q->r.host_valid)               /* neither a host name nor an IPv4 address */
            return false;
        str_copy(q->target, q->r.host);
        return true;
    }
    const uint8_t *rb = memchr(p, ']', n);
    char h[INET6_ADDRSTRLEN];
    size_t hl = (size_t)(rb - p - 1);
    struct sockaddr_storage ss;
    socklen_t sl;
    if (hl >= sizeof h)
        return false;
    memcpy(h, p + 1, hl);
    h[hl] = '\0';
    if (!parse_ip(h, &ss, &sl) || ss.ss_family != AF_INET6)
        return false;
    str_copy(q->target, h);
    return true;
}

int px_parse(const uint8_t *b, size_t n, size_t max, px_req *q)
{
    memset(q, 0, sizeof *q);
    int rc = http_host_parse(b, n, max, &q->r);
    if (rc == HTTP_HOST_MORE)
        return PX_MORE;
    if (rc == HTTP_HOST_TOO_BIG)
        return PX_TOO_BIG;
    if (rc != HTTP_HOST_OK)
        return PX_BAD;
    /* the request line is known to be well formed: METHOD SP target SP HTTP/1.x CRLF */
    const uint8_t *t = (const uint8_t *)memchr(b, ' ', q->r.head_len) + 1;
    const uint8_t *te = memchr(t, ' ', q->r.head_len - (size_t)(t - b));
    size_t tl = (size_t)(te - t);
    q->connect = !strcmp(q->r.method, "CONNECT");
    if (q->connect) {
        if (!authority(t, tl, 0, q))
            return PX_BAD;
    } else if (tl > 7 && ieq(t, 7, "http://")) {
        const uint8_t *a = t + 7, *ae = a;
        while (ae < te && *ae != '/' && *ae != '?' && *ae != '#')
            ae++;
        if (!authority(a, (size_t)(ae - a), 80, q))
            return PX_BAD;
        q->path_off = (size_t)(ae - b);
        q->path_len = (size_t)(te - ae);
    } else {
        return PX_NOT_PROXY;
    }
    /* Proxy-Authorization: Basic BASE64(user:password) */
    const uint8_t *p = (const uint8_t *)memchr(b, '\n', q->r.head_len) + 1, *end = b + q->r.head_len - 2;
    while (p < end) {
        const uint8_t *eol = memchr(p, '\r', (size_t)(end - p) + 1), *c = memchr(p, ':', (size_t)(eol - p));
        if (c && ieq(p, (size_t)(c - p), "proxy-authorization")) {
            const uint8_t *v = c + 1, *ve = eol;
            while (v < ve && (*v == ' ' || *v == '\t'))
                v++;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t'))
                ve--;
            char cred[PX_USER_MAX + PX_PASS_MAX + 2];
            const uint8_t *tok = v + 6;           /* "Basic" 1*SP token68 (RFC 7235) */
            while (tok < ve && *tok == ' ')
                tok++;
            if ((size_t)(ve - v) > 6 && ieq(v, 6, "basic ") &&
                px_base64_decode((const char *)tok, (size_t)(ve - tok), cred, sizeof cred)) {
                char *colon = strchr(cred, ':');
                if (colon && (size_t)(colon - cred) < sizeof q->user && strlen(colon + 1) < sizeof q->pass) {
                    memcpy(q->user, cred, (size_t)(colon - cred));
                    q->user[colon - cred] = '\0';
                    str_copy(q->pass, colon + 1);
                    q->has_auth = true;
                }
            }
            explicit_bzero(cred, sizeof cred);
        }
        p = eol + 2;
    }
    return PX_OK;
}

size_t px_rewrite(const uint8_t *b, const px_req *q, const char *via, bool elite, uint8_t *out, size_t cap)
{
    size_t n = 0;
#define ADD(s, l) do { if ((size_t)(l) > cap - n) return 0; memcpy(out + n, (s), (l)); n += (l); } while (0)
    const uint8_t *line_end = memchr(b, '\r', q->r.head_len);
    ADD(q->r.method, strlen(q->r.method));
    ADD(" ", 1);
    if (q->path_len && b[q->path_off] == '/')
        ADD(b + q->path_off, q->path_len);
    else {
        ADD("/", 1);
        if (q->path_len)                    /* only a query: "http://h?x" -> "/?x" */
            ADD(b + q->path_off, q->path_len);
    }
    ADD(line_end - 9, 9);                   /* " HTTP/1.x" */
    ADD("\r\n", 2);
    /* Host comes from the target (RFC 9112 7.2: a proxy replaces it), first, as clients send it */
    {
        char h[TITER_HOST_MAX + 32];
        bool v6 = strchr(q->target, ':') != NULL;
        int k = q->port == 80 ? snprintf(h, sizeof h, "Host: %s%s%s\r\n", v6 ? "[" : "", q->target, v6 ? "]" : "")
                              : snprintf(h, sizeof h, "Host: %s%s%s:%u\r\n", v6 ? "[" : "", q->target, v6 ? "]" : "", q->port);
        ADD(h, (size_t)k);
    }
    const uint8_t *p = line_end + 2, *end = b + q->r.head_len - 2;
    while (p < end) {
        const uint8_t *eol = memchr(p, '\r', (size_t)(end - p) + 1), *c = memchr(p, ':', (size_t)(eol - p));
        size_t nl = (size_t)(c - p);
        if (!ieq(p, nl, "proxy-authorization") && !ieq(p, nl, "proxy-connection") && !ieq(p, nl, "connection") &&
            !ieq(p, nl, "keep-alive") && !ieq(p, nl, "host") && !(elite && http_trace_field(p, nl)))
            ADD(p, (size_t)(eol + 2 - p));
        p = eol + 2;
    }
    if (via && !elite) {
        ADD("Via: 1.1 ", 9);
        ADD(via, strlen(via));
        ADD("\r\n", 2);
    }
    ADD("Connection: close\r\n\r\n", 21);
#undef ADD
    return n;
}
