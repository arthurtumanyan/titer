/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "feature.h"
#include "fetch.h"
#include "log.h"
#include "util.h"

#define FETCH_MAX (CFG_FILE_MAX + 65536)   /* the largest reply read */
#define RESP_LINE_MAX 4096                 /* a status, error or length line */
#define HTTP_HEAD_MAX 16384

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* How long a wait may take: timeout_ms, cut to what is left before deadline (a CLOCK_MONOTONIC
 * time in ms; 0: none). -1 when the deadline has passed. */
static int wait_ms(uint64_t timeout_ms, uint64_t deadline)
{
    if (!deadline)
        return (int)timeout_ms;
    uint64_t now = now_ms();
    if (now >= deadline)
        return -1;
    return (int)(deadline - now < timeout_ms ? deadline - now : timeout_ms);
}

#define LATE "not complete within %u times source_timeout (the deadline of a whole fetch)"

__attribute__((format(printf, 3, 4)))
static bool fail(char *err, size_t errlen, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
    return false;
}

/* ---- URLs ------------------------------------------------------------------ */
static bool url_chars(const char *s, const char *extra)
{
    for (; *s; s++)
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') || strchr(extra, *s)))
            return false;
    return true;
}

/* HOST[:PORT] or [V6][:PORT] at s, up to the first '/'; returns the rest or NULL. */
static const char *host_port(const char *s, src_url *u, uint16_t defport, char *err, size_t errlen)
{
    const char *slash = strchr(s, '/');
    if (!slash) {
        fail(err, errlen, "expected a path after the host");
        return NULL;
    }
    char hp[300];
    size_t l = (size_t)(slash - s);
    if (l == 0 || l >= sizeof hp) {
        fail(err, errlen, "missing or too long host");
        return NULL;
    }
    memcpy(hp, s, l);
    hp[l] = '\0';
    char *host = hp, *port = NULL;
    if (hp[0] == '[') {
        char *rb = strchr(hp, ']');
        if (!rb || (rb[1] && rb[1] != ':')) {
            fail(err, errlen, "malformed [IPv6] host");
            return NULL;
        }
        *rb = '\0';
        host = hp + 1;
        port = rb[1] ? rb + 2 : NULL;
        struct sockaddr_storage ss;
        socklen_t sl;
        if (!parse_ip(host, &ss, &sl)) {
            fail(err, errlen, "'%.64s' is not an IPv6 address", host);
            return NULL;
        }
    } else {
        char *c = strchr(hp, ':');
        if (c) {
            *c = '\0';
            port = c + 1;
        }
        if (!*host || !url_chars(host, ".-_")) {
            fail(err, errlen, "host '%.64s': letters, digits, '.', '-', '_' only", host);
            return NULL;
        }
    }
    if (strlen(host) >= sizeof u->host) {
        fail(err, errlen, "host longer than %zu characters", sizeof u->host - 1);
        return NULL;
    }
    uint64_t p = defport;
    if (port && (!parse_uint(port, 65535, &p) || p == 0)) {
        fail(err, errlen, "port '%.16s': expected 1-65535", port);
        return NULL;
    }
    strcpy(u->host, host);
    u->port = (uint16_t)p;
    return slash;
}

bool src_url_parse(const char *s, src_url *u, char *err, size_t errlen)
{
    memset(u, 0, sizeof *u);
    if (!strncmp(s, "redis://", 8)) {
        u->kind = SRC_REDIS;
        s += 8;
        const char *at = strchr(s, '@'), *slash = strchr(s, '/');
        if (at && (!slash || at < slash)) {
            const char *colon = memchr(s, ':', (size_t)(at - s));
            if (!colon)
                return fail(err, errlen, "redis URL: credentials are [USER]:PASSWORD@");
            size_t ul = (size_t)(colon - s), pl = (size_t)(at - colon - 1);
            if (ul >= sizeof u->user || pl >= sizeof u->pass || pl == 0)
                return fail(err, errlen, "redis URL: empty or too long password, or too long user");
            memcpy(u->user, s, ul);
            memcpy(u->pass, colon + 1, pl);
            s = at + 1;
        }
        const char *path = host_port(s, u, 6379, err, errlen);
        if (!path)
            return false;
        path++;
        const char *sl = strchr(path, '/');
        if (sl) {                                    /* DB/KEY */
            char db[16];
            uint64_t v;
            size_t dl = (size_t)(sl - path);
            if (dl == 0 || dl >= sizeof db)
                return fail(err, errlen, "redis URL: expected /DB/KEY or /KEY");
            memcpy(db, path, dl);
            db[dl] = '\0';
            if (!parse_uint(db, 1000000, &v))
                return fail(err, errlen, "redis URL: database '%s' is not a number", db);
            u->db = (uint32_t)v;
            path = sl + 1;
        }
        if (!*path || strlen(path) >= sizeof u->key || !url_chars(path, ":._-/{}"))
            return fail(err, errlen, "redis URL: key: letters, digits and : . _ - / { } only, 1-511 characters");
        strcpy(u->key, path);
        return true;
    }
    if (!strncmp(s, "riak://", 7)) {
        u->kind = SRC_RIAK;
        const char *path = host_port(s + 7, u, 8098, err, errlen);
        if (!path)
            return false;
        char seg[6][128];
        int n = 0;
        for (const char *p = path + 1; *p && n < 6;) {
            const char *e = strchr(p, '/');
            size_t l = e ? (size_t)(e - p) : strlen(p);
            if (l == 0 || l >= sizeof seg[0])
                return fail(err, errlen, "riak URL: empty or too long path segment");
            memcpy(seg[n], p, l);
            seg[n][l] = '\0';
            if (!url_chars(seg[n], "._-~"))
                return fail(err, errlen, "riak URL: bucket and key: letters, digits and . _ - ~ only");
            n++;
            p = e ? e + 1 : p + l;
            if (e && !e[1])
                return fail(err, errlen, "riak URL: trailing '/'");
        }
        if (n == 2)
            snprintf(u->key, sizeof u->key, "/buckets/%s/keys/%s", seg[0], seg[1]);
        else if (n == 6 && !strcmp(seg[0], "types") && !strcmp(seg[2], "buckets") && !strcmp(seg[4], "keys"))
            snprintf(u->key, sizeof u->key, "/types/%s/buckets/%s/keys/%s", seg[1], seg[3], seg[5]);
        else
            return fail(err, errlen, "riak URL: expected /BUCKET/KEY or /types/TYPE/buckets/BUCKET/keys/KEY");
        return true;
    }
    u->kind = SRC_FILE;
    return true;
}

bool http_url_parse(const char *s, src_url *u, char *err, size_t errlen)
{
    memset(u, 0, sizeof *u);
    if (strncmp(s, "http://", 7))
        return fail(err, errlen, "expected http://HOST[:PORT]/PATH");
    u->kind = SRC_HTTP;
    const char *path = host_port(s + 7, u, 80, err, errlen);
    if (!path)
        return false;
    if (strlen(path) >= sizeof u->key || !url_chars(path, "/._-~?=&%+:,"))
        return fail(err, errlen, "http URL: path: letters, digits and / . _ - ~ ? = & %% + : , only, up to 511 characters");
    strcpy(u->key, path);
    return true;
}

void src_url_name(const src_url *u, char *out, size_t cap)
{
    const char *open = strchr(u->host, ':') ? "[" : "", *close = *open ? "]" : "";
    const char *rs = "redis";
    if (u->kind == SRC_REDIS && u->db)
        snprintf(out, cap, "%s://%s%s%s:%u/%u/%s", rs, open, u->host, close, u->port, u->db, u->key);
    else if (u->kind == SRC_REDIS)
        snprintf(out, cap, "%s://%s%s%s:%u/%s", rs, open, u->host, close, u->port, u->key);
    else
        snprintf(out, cap, "%s://%s%s%s:%u%s", u->kind == SRC_HTTP ? "http" : "riak", open, u->host, close, u->port,
                 u->key);
}

/* ---- RESP -------------------------------------------------------------------- */
size_t resp_command(char *out, size_t cap, int argc, const char *const *argv)
{
    size_t n = 0;
    int k = snprintf(out, cap, "*%d\r\n", argc);
    if (k < 0 || (size_t)k >= cap)
        return 0;
    n = (size_t)k;
    for (int i = 0; i < argc; i++) {
        size_t al = strlen(argv[i]);
        k = snprintf(out + n, cap - n, "$%zu\r\n", al);
        if (k < 0 || n + (size_t)k + al + 2 > cap)    /* also when snprintf was cut short */
            return 0;
        n += (size_t)k;
        memcpy(out + n, argv[i], al);
        n += al;
        out[n++] = '\r';
        out[n++] = '\n';
    }
    return n;
}

#define LINE_MORE (-2)
/* The line at b[0..n) without its CRLF: its length (0 for an empty line), LINE_MORE when its
 * end is not there yet, RESP_BAD when malformed or longer than RESP_LINE_MAX. */
static long line_len(const uint8_t *b, size_t n)
{
    size_t lim = n < RESP_LINE_MAX ? n : RESP_LINE_MAX;
    for (size_t i = 0; i < lim; i++)
        if (b[i] == '\r') {
            if (i + 1 == n)
                return LINE_MORE;
            return b[i + 1] == '\n' ? (long)i : RESP_BAD;
        }
    return n >= RESP_LINE_MAX ? RESP_BAD : LINE_MORE;
}

static bool line_int(const uint8_t *b, long len, long long *v)
{
    long i = 0;
    bool neg = false;
    if (len > 0 && b[0] == '-') {
        neg = true;
        i = 1;
    }
    if (i >= len || len - i > 18)
        return false;
    long long x = 0;
    for (; i < len; i++) {
        if (b[i] < '0' || b[i] > '9')
            return false;
        x = x * 10 + (b[i] - '0');
    }
    *v = neg ? -x : x;
    return true;
}

long resp_scan_feed(resp_scan *s, const uint8_t *b, size_t n, size_t max_bulk)
{
    for (;;) {
        if (s->off >= n)
            return RESP_MORE;
        const uint8_t *p = b + s->off;              /* the next element, or the rest of it */
        size_t m = n - s->off, e;
        long l = line_len(p + 1, m - 1);
        if (l == LINE_MORE)
            return RESP_MORE;
        if (l < 0)
            return RESP_BAD;
        long long v;
        switch (p[0]) {
        case '+':
        case '-':
            e = (size_t)l + 3;
            break;
        case ':':
            if (!line_int(p + 1, l, &v))
                return RESP_BAD;
            e = (size_t)l + 3;
            break;
        case '$':
            if (!line_int(p + 1, l, &v) || v < -1 || v > (long long)max_bulk)
                return RESP_BAD;
            e = (size_t)l + 3;
            if (v >= 0) {
                if (m < e + (size_t)v + 2)
                    return RESP_MORE;               /* the header is read again next time: at most a line */
                if (p[e + (size_t)v] != '\r' || p[e + (size_t)v + 1] != '\n')
                    return RESP_BAD;
                e += (size_t)v + 2;
            }
            break;
        case '*':
            if (!line_int(p + 1, l, &v) || v < -1 || v > (long long)max_bulk || s->depth >= 4)
                return RESP_BAD;
            s->off += (size_t)l + 3;
            if (v > 0) {                            /* its elements follow */
                s->left[s->depth++] = v;
                continue;
            }
            e = 0;                                  /* empty or nil: complete */
            break;
        default:
            return RESP_BAD;
        }
        s->off += e;
        while (s->depth && --s->left[s->depth - 1] == 0)   /* the arrays this element completes */
            s->depth--;
        if (!s->depth)
            return (long)s->off;
    }
}

long resp_reply_len(const uint8_t *b, size_t n, size_t max_bulk)
{
    resp_scan s = { 0 };
    return resp_scan_feed(&s, b, n, max_bulk);
}

bool resp_parse(const uint8_t *b, size_t n, resp_val *v)
{
    memset(v, 0, sizeof *v);
    long l = n ? line_len(b + 1, n - 1) : LINE_MORE;
    if (l < 0)
        return false;
    switch (b[0]) {
    case '+':
    case '-':
        v->type = b[0] == '+' ? RT_SIMPLE : RT_ERROR;
        v->str = b + 1;
        v->len = (size_t)l;
        return true;
    case ':':
        v->type = RT_INT;
        return line_int(b + 1, l, &v->num);
    case '$':
        if (!line_int(b + 1, l, &v->num) || v->num < -1)
            return false;
        if (v->num == -1) {
            v->type = RT_NIL;
            return true;
        }
        if (n < (size_t)l + 3 + (size_t)v->num)
            return false;
        v->type = RT_BULK;
        v->str = b + l + 3;
        v->len = (size_t)v->num;
        return true;
    case '*':
        if (!line_int(b + 1, l, &v->num) || v->num < -1)
            return false;
        v->type = v->num == -1 ? RT_NIL : RT_ARRAY;
        return true;
    default:
        return false;
    }
}

void resp_error_text(const resp_val *v, char *out, size_t cap)
{
    static const char hex[] = "0123456789abcdef";
    size_t o = 0;
    for (size_t i = 0; i < v->len && i < 200 && o + 5 <= cap; i++) {
        uint8_t c = v->str[i];
        if (c >= 0x20 && c < 0x7f) {
            out[o++] = (char)c;
        } else {
            out[o++] = '\\';
            out[o++] = 'x';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 15];
        }
    }
    if (cap)
        out[o] = '\0';
}

char *resp_array_lines(const uint8_t *b, size_t n)
{
    resp_val v;
    if (!resp_parse(b, n, &v) || v.type != RT_ARRAY)       /* each element is checked below */
        return NULL;
    long l = line_len(b + 1, n - 1);
    size_t off = (size_t)l + 3, total = 0;
    for (long long i = 0; i < v.num; i++) {     /* first pass: sizes and checks */
        resp_val e;
        long el = resp_reply_len(b + off, n - off, FETCH_MAX);
        if (el <= 0 || !resp_parse(b + off, n - off, &e) || (e.type != RT_BULK && e.type != RT_SIMPLE))
            return NULL;
        if (memchr(e.str, '\n', e.len) || memchr(e.str, '\r', e.len) || memchr(e.str, '\0', e.len))
            return NULL;
        total += e.len + 1;
        off += (size_t)el;
    }
    char *out = malloc(total + 1), *p = out;
    if (!out)
        return NULL;
    off = (size_t)l + 3;
    for (long long i = 0; i < v.num; i++) {
        resp_val e;
        long el = resp_reply_len(b + off, n - off, FETCH_MAX);
        resp_parse(b + off, n - off, &e);
        memcpy(p, e.str, e.len);
        p += e.len;
        *p++ = '\n';
        off += (size_t)el;
    }
    *p = '\0';
    return out;
}

long resp_pubsub_next(const uint8_t *b, size_t n, size_t max, int *kind)
{
    *kind = PSK_OTHER;
    long rl = resp_reply_len(b, n, max);
    resp_val v;
    if (rl <= 0)
        return rl;
    resp_parse(b, (size_t)rl, &v);
    if (v.type == RT_ERROR)
        return PUBSUB_ERROR;
    if (v.type == RT_ARRAY && v.num >= 1) {
        /* the first element names the kind: ["subscribe", channel, n] or ["message", channel, data] */
        size_t off = (size_t)line_len(b + 1, n - 1) + 3;
        resp_val e;
        long el = resp_reply_len(b + off, (size_t)rl - off, max);
        if (el > 0 && resp_parse(b + off, (size_t)el, &e) && (e.type == RT_BULK || e.type == RT_SIMPLE)) {
            if (e.len == 9 && !memcmp(e.str, "subscribe", 9))
                *kind = PSK_SUBSCRIBED;
            else if (e.len == 7 && !memcmp(e.str, "message", 7))
                *kind = PSK_MESSAGE;
        }
    }
    return rl;
}

/* ---- HTTP responses ------------------------------------------------------------ */
/* the comma-separated list v[0..vl) holds tok (any case, white space around the elements) */
static bool has_token(const uint8_t *v, size_t vl, const char *tok)
{
    size_t tl = strlen(tok);
    for (size_t i = 0; i < vl;) {
        while (i < vl && (v[i] == ' ' || v[i] == '\t' || v[i] == ','))
            i++;
        size_t s = i;
        while (i < vl && v[i] != ',')
            i++;
        size_t e = i;
        while (e > s && (v[e - 1] == ' ' || v[e - 1] == '\t'))
            e--;
        if (e - s == tl && !strncasecmp((const char *)v + s, tok, tl))
            return true;
    }
    return false;
}

int http_resp_head(const uint8_t *b, size_t n, http_resp *r)
{
    memset(r, 0, sizeof *r);
    r->content_length = -1;
    size_t end = 0;
    for (size_t i = 3; i < n && i < HTTP_HEAD_MAX; i++)
        if (b[i] == '\n' && b[i - 1] == '\r' && b[i - 2] == '\n' && b[i - 3] == '\r') {
            end = i + 1;
            break;
        }
    if (!end)
        return n >= HTTP_HEAD_MAX ? -1 : 0;
    r->head_len = end;
    if (end < 16 || memcmp(b, "HTTP/1.", 7) || (b[7] != '0' && b[7] != '1') || b[8] != ' ')
        return -1;
    for (int i = 9; i < 12; i++)
        if (b[i] < '0' || b[i] > '9')
            return -1;
    if (b[12] != ' ' && b[12] != '\r')
        return -1;
    r->status = (b[9] - '0') * 100 + (b[10] - '0') * 10 + (b[11] - '0');
    bool keep_alive = false;
    const uint8_t *p = (const uint8_t *)memchr(b, '\n', end) + 1;
    if (p[-2] != '\r')
        return -1;                                  /* the status line ends with CRLF too */
    while (p < b + end - 2) {
        const uint8_t *eol = memchr(p, '\n', (size_t)(b + end - p));
        if (!eol || eol == p || eol[-1] != '\r')
            return -1;
        size_t ll = (size_t)(eol - 1 - p);
        const uint8_t *colon = memchr(p, ':', ll);
        if (!colon || colon == p || *p == ' ' || *p == '\t')
            return -1;                              /* no field name, or a folded line */
        size_t nl = (size_t)(colon - p);
        const uint8_t *v = colon + 1, *ve = eol - 1;
        while (v < ve && (*v == ' ' || *v == '\t'))
            v++;
        while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t'))
            ve--;
        size_t vl = (size_t)(ve - v);
        if (nl == 14 && !strncasecmp((const char *)p, "content-length", 14)) {
            long long cl = 0;
            if (vl == 0 || vl > 15 || r->content_length >= 0)
                return -1;                          /* missing, absurd or repeated */
            for (size_t i = 0; i < vl; i++) {
                if (v[i] < '0' || v[i] > '9')
                    return -1;
                cl = cl * 10 + (v[i] - '0');
            }
            r->content_length = cl;
        } else if (nl == 17 && !strncasecmp((const char *)p, "transfer-encoding", 17)) {
            r->chunked = true;                      /* any coding: not read here */
        } else if (nl == 10 && !strncasecmp((const char *)p, "connection", 10)) {
            r->close |= has_token(v, vl, "close");
            keep_alive |= has_token(v, vl, "keep-alive");
        } else if (nl == 4 && !strncasecmp((const char *)p, "etag", 4)) {
            if (vl >= sizeof r->etag)
                return -1;
            memcpy(r->etag, v, vl);
            r->etag[vl] = '\0';
        }
        p = eol + 1;
    }
    if (b[7] == '0' && !keep_alive)
        r->close = true;
    return 1;
}

/* ---- network ------------------------------------------------------------------- */
static _Thread_local int t_cancel = -1;      /* fetch_cancel_fd: this thread's */

void fetch_cancel_fd(int fd) { t_cancel = fd; }

/* poll fd for ev within w ms, and this thread's cancel descriptor: 1 ready, 0 not in time, -2 cancelled */
static int wait_fd(int fd, short ev, int w)
{
    struct pollfd pf[2] = { { .fd = fd, .events = ev }, { .fd = t_cancel, .events = POLLIN } };
    int r = poll(pf, t_cancel >= 0 ? 2 : 1, w);
    if (r > 0 && t_cancel >= 0 && (pf[1].revents & POLLIN))
        return -2;
    return r > 0 && pf[0].revents ? 1 : 0;
}

static int dial_tcp(const src_url *u, uint64_t timeout_ms, uint64_t deadline, char *err, size_t errlen)
{
    char port[8];
    snprintf(port, sizeof port, "%u", u->port);
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM }, *res;
    int rc = getaddrinfo(u->host, port, &hints, &res);
    if (rc) {
        fail(err, errlen, "%s: %s", u->host, gai_strerror(rc));
        return -1;
    }
    int fd = -1, last = 0;
    for (struct addrinfo *a = res; a && fd < 0; a = a->ai_next) {
        fd = socket(a->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0)
            continue;
        if (connect(fd, a->ai_addr, a->ai_addrlen) != 0 && errno != EINPROGRESS) {
            last = errno;
            close(fd);
            fd = -1;
            continue;
        }
        int e = 0, w = wait_ms(timeout_ms, deadline), r = w < 0 ? 0 : wait_fd(fd, POLLOUT, w);
        socklen_t el = sizeof e;
        if (r == -2) {
            close(fd);
            freeaddrinfo(res);
            fail(err, errlen, "titer is stopping");
            return -1;
        }
        if (r != 1 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &el) != 0 || e) {
            last = e ? e : ETIMEDOUT;
            close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(res);
    if (fd < 0)
        fail(err, errlen, "%s:%u: %s", u->host, u->port, strerror(last ? last : ECONNREFUSED));
    return fd;
}

int fetch_dial(const src_url *u, uint64_t timeout_ms, uint64_t deadline, char *err, size_t errlen)
{
    int fd = dial_tcp(u, timeout_ms, deadline, err, errlen);
    return fd;
}

bool send_all(int fd, const char *b, size_t n, uint64_t timeout_ms, uint64_t deadline, char *err, size_t errlen)
{
    while (n) {
        int w = wait_ms(timeout_ms, deadline);
        if (w < 0)
            return fail(err, errlen, LATE, FETCH_DEADLINE_STEPS);
        int r = wait_fd(fd, POLLOUT, w);
        if (r == -2)
            return fail(err, errlen, "titer is stopping");
        if (r != 1)
            return wait_ms(timeout_ms, deadline) < 0 ? fail(err, errlen, LATE, FETCH_DEADLINE_STEPS)
                   : fail(err, errlen, "no progress sending within %llu ms", (unsigned long long)timeout_ms);
        ssize_t k = send(fd, b, n, MSG_NOSIGNAL);
        if (k < 0) {
            if (errno == EAGAIN || errno == EINTR)
                continue;
            return fail(err, errlen, "send: %s", strerror(errno));
        }
        b += k;
        n -= (size_t)k;
    }
    return true;
}

/* Read more into *buf (growing up to max). Returns bytes read, 0 at EOF, -1 on error. wipe: the buffer
 * it leaves behind when it grows is wiped first (it holds logins). */
static ssize_t read_more(int fd, uint8_t **buf, size_t *len, size_t *cap, size_t max, bool wipe, uint64_t timeout_ms,
                         uint64_t deadline, char *err, size_t errlen)
{
    if (*len == *cap) {
        size_t nc = *cap ? *cap * 2 : 65536;
        if (nc > max)
            nc = max;
        if (nc <= *cap) {
            fail(err, errlen, "reply larger than %zu bytes", max);
            return -1;
        }
        uint8_t *nb;
        if (!wipe) {
            nb = realloc(*buf, nc + 1);
        } else if ((nb = malloc(nc + 1)) && *buf) {
            memcpy(nb, *buf, *len);
            explicit_bzero(*buf, *cap);
            free(*buf);
        }
        if (!nb) {
            fail(err, errlen, "out of memory");
            return -1;
        }
        *buf = nb;
        *cap = nc;
    }
    for (;;) {
        int w = wait_ms(timeout_ms, deadline), r = w < 0 ? 0 : wait_fd(fd, POLLIN, w);
        if (r == -2) {
            fail(err, errlen, "titer is stopping");
            return -1;
        }
        if (r != 1) {
            if (wait_ms(timeout_ms, deadline) < 0)
                fail(err, errlen, LATE, FETCH_DEADLINE_STEPS);
            else
                fail(err, errlen, "no answer within %llu ms", (unsigned long long)timeout_ms);
            return -1;
        }
        ssize_t k = recv(fd, *buf + *len, *cap - *len, 0);
        if (k < 0) {
            if (errno == EAGAIN || errno == EINTR)
                continue;
            fail(err, errlen, "recv: %s", strerror(errno));
            return -1;
        }
        *len += (size_t)k;
        return k;
    }
}

static char *text_of(const uint8_t *p, size_t n, char *err, size_t errlen)
{
    if (memchr(p, '\0', n)) {
        fail(err, errlen, "contains a NUL byte (not a text)");
        return NULL;
    }
    char *t = malloc(n + 1);
    if (!t) {
        fail(err, errlen, "out of memory");
        return NULL;
    }
    memcpy(t, p, n);
    t[n] = '\0';
    return t;
}

/* by the field (the part before ':'), so that "bob" comes before "bob1" */
static int line_cmp(const void *a, const void *b)
{
    const char *x = *(char *const *)a, *y = *(char *const *)b;
    size_t lx = strcspn(x, ":"), ly = strcspn(y, ":");
    int c = memcmp(x, y, lx < ly ? lx : ly);
    return c ? c : lx < ly ? -1 : lx > ly ? 1 : strcmp(x, y);
}

/* t's n lines ("...\n" each) in byte order, as a new text; t is wiped and freed. A hash has no
 * order of its own: sorted, the same hash is the same text (no reload without a change), and
 * which users are past proxy_users' limit does not change from one fetch to the next. */
static char *sorted_lines(char *t, size_t n)
{
    size_t tl = strlen(t);
    char **v = malloc((n ? n : 1) * sizeof *v), *out = malloc(tl + 1);
    if (!v || !out) {
        free(v);
        free(out);
        explicit_bzero(t, tl);
        free(t);
        return NULL;
    }
    size_t k = 0;
    for (char *p = t; *p && k < n; k++) {
        v[k] = p;
        p = strchr(p, '\n');
        *p++ = '\0';
    }
    qsort(v, k, sizeof *v, line_cmp);
    char *o = out;
    for (size_t i = 0; i < k; i++) {
        size_t l = strlen(v[i]);
        memcpy(o, v[i], l);
        o += l;
        *o++ = '\n';
    }
    *o = '\0';
    free(v);
    explicit_bzero(t, tl);
    free(t);
    return out;
}

static char *redis_fetch(int fd, const src_url *u, int what, uint64_t timeout_ms, uint64_t deadline, char *err,
                         size_t errlen)
{
    char cmd[1024], dbs[16];
    size_t n = 0;
    int steps = 0;
    if (u->pass[0]) {
        const char *a3[] = { "AUTH", u->user, u->pass }, *a2[] = { "AUTH", u->pass };
        n += u->user[0] ? resp_command(cmd + n, sizeof cmd - n, 3, a3) : resp_command(cmd + n, sizeof cmd - n, 2, a2);
        steps++;
    }
    if (u->db) {
        snprintf(dbs, sizeof dbs, "%u", u->db);
        const char *a[] = { "SELECT", dbs };
        n += resp_command(cmd + n, sizeof cmd - n, 2, a);
        steps++;
    }
    bool logins = what & FETCH_LOGINS;
    size_t text_max = u->limit ? u->limit : FETCH_LOGINS_MAX;
    /* the reply: the text and the protocol around its fields (about as much again for short fields) */
    size_t max = logins ? 2 * text_max + 65536 : FETCH_MAX;
    what &= ~FETCH_LOGINS;
    const char *a[] = { what == FETCH_HASH ? "HGETALL" : what == FETCH_SET ? "SMEMBERS" : "GET", u->key };
    n += resp_command(cmd + n, sizeof cmd - n, 2, a);
    if (!send_all(fd, cmd, n, timeout_ms, deadline, err, errlen))
        return NULL;
    uint8_t *buf = NULL;
    size_t len = 0, cap = 0, off = 0;
    char *out = NULL;
    for (int step = 0; step <= steps; step++) {
        long rl;
        resp_scan sc = { 0 };                       /* each read goes on where the last one stopped */
        while ((rl = resp_scan_feed(&sc, buf ? buf + off : NULL, len - off, max)) == RESP_MORE) {
            ssize_t k = read_more(fd, &buf, &len, &cap, max, logins, timeout_ms, deadline, err, errlen);
            if (k <= 0) {
                if (k == 0)
                    fail(err, errlen, "the server closed the connection%s", len ? "" : " before any answer");
                goto done;
            }
        }
        if (rl < 0) {
            fail(err, errlen, "malformed reply");
            goto done;
        }
        resp_val v;
        resp_parse(buf + off, (size_t)rl, &v);
        if (v.type == RT_ERROR) {
            char et[808];
            resp_error_text(&v, et, sizeof et);
            fail(err, errlen, "%s: %s", step < steps ? "AUTH/SELECT" : a[0], et);
            goto done;
        }
        if (step < steps) {
            if (v.type != RT_SIMPLE) {
                fail(err, errlen, "unexpected reply to AUTH/SELECT");
                goto done;
            }
        } else if (what == FETCH_HASH) {
            /* field value field value ...: one "field:value" line each; a field never holds ':' */
            if (v.type == RT_ARRAY && v.num % 2) {
                fail(err, errlen, "HGETALL %s: a reply of %lld elements (not field and value pairs)", u->key, v.num);
            } else if (!(out = resp_array_lines(buf + off, (size_t)rl))) {
                fail(err, errlen, "HGETALL %s: not a hash of one-line fields and values", u->key);
            } else {
                bool field = true;
                size_t lines = 0;
                for (char *p = out; *p; p++)
                    if (field && (*p == ':' || (*p == '#' && (p == out || p[-1] == '\n')))) {
                        /* ':' would split the name, '#' make the line a comment (no user) */
                        fail(err, errlen, "HGETALL %s: a field %s", u->key, *p == ':' ? "holds ':'" : "starts with '#'");
                        explicit_bzero(out, strlen(out));
                        free(out);
                        out = NULL;
                        break;
                    } else if (*p == '\n') {
                        if (field)
                            *p = ':';
                        else
                            lines++;
                        field = !field;
                    }
                if (out && !(out = sorted_lines(out, lines)))
                    fail(err, errlen, "out of memory");
                if (out && logins && strlen(out) > text_max) {      /* the limit is the text's, as for a file */
                    fail(err, errlen, "HGETALL %s: more than %zu bytes of field:value lines", u->key, text_max);
                    explicit_bzero(out, strlen(out));
                    free(out);
                    out = NULL;
                }
            }
        } else if (what == FETCH_SET) {
            if (!(out = resp_array_lines(buf + off, (size_t)rl)))
                fail(err, errlen, "SMEMBERS %s: not a set of one-line members", u->key);
        } else if (v.type == RT_NIL) {
            fail(err, errlen, "GET %s: no such key", u->key);
        } else if (v.type != RT_BULK) {
            fail(err, errlen, "GET %s: not a string", u->key);
        } else {
            out = text_of(v.str, v.len, err, errlen);
        }
        off += (size_t)rl;
    }
done:
    if (buf && logins)
        explicit_bzero(buf, cap);               /* it held the logins */
    free(buf);
    return out;
}

static char *riak_fetch(int fd, const src_url *u, bool logins, char etag[128], bool *unchanged,
                        uint64_t timeout_ms, uint64_t deadline, char *err, size_t errlen)
{
    char req[1024];
    int n = snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: %s:%u\r\nAccept: */*\r\nConnection: close\r\n%s%s%s\r\n",
                     u->key, u->host, u->port, etag[0] ? "If-None-Match: " : "", etag, etag[0] ? "\r\n" : "");
    if (n <= 0 || (size_t)n >= sizeof req || !send_all(fd, req, (size_t)n, timeout_ms, deadline, err, errlen))
        return NULL;
    uint8_t *buf = NULL;
    size_t len = 0, cap = 0, text_max = u->limit ? u->limit : FETCH_LOGINS_MAX;
    http_resp r;
    char *out = NULL;
    int h;
    while ((h = http_resp_head(buf ? buf : (const uint8_t *)"", len, &r)) == 0) {
        ssize_t k = read_more(fd, &buf, &len, &cap, logins ? text_max + 65536 : FETCH_MAX, logins, timeout_ms,
                              deadline, err, errlen);
        if (k <= 0) {
            if (k == 0)
                fail(err, errlen, "the server closed the connection before the end of the head");
            goto done;
        }
    }
    if (h < 0) {
        fail(err, errlen, "malformed HTTP response");
        goto done;
    }
    if (r.status == 304) {
        if (!etag[0]) {                         /* nothing was asked with If-None-Match: no copy to keep */
            fail(err, errlen, "304 Not Modified to a request without If-None-Match");
            goto done;
        }
        *unchanged = true;
        goto done;
    }
    if (r.status != 200) {
        fail(err, errlen, r.status == 300 ? "the object has siblings (conflicting versions); resolve them or use allow_mult=false"
                          : r.status == 404 ? "no such object" : "HTTP status %d", r.status);
        goto done;
    }
    if (r.chunked) {
        fail(err, errlen, "chunked responses are not supported");
        goto done;
    }
    if (r.content_length > (logins ? (long long)text_max : (long long)CFG_FILE_MAX)) {
        fail(err, errlen, "object larger than %zu bytes", logins ? text_max : (size_t)CFG_FILE_MAX);
        goto done;
    }
    for (;;) {
        size_t have = len - r.head_len;
        if (r.content_length >= 0 && have >= (size_t)r.content_length)
            break;
        ssize_t k = read_more(fd, &buf, &len, &cap, logins ? text_max + 65536 : FETCH_MAX, logins, timeout_ms,
                              deadline, err, errlen);
        if (k < 0)
            goto done;
        if (k == 0) {
            if (r.content_length >= 0) {
                fail(err, errlen, "the object ended early (%zu of %lld bytes)", have, r.content_length);
                goto done;
            }
            break;                                  /* no length: the body ends with the connection */
        }
    }
    size_t body = r.content_length >= 0 ? (size_t)r.content_length : len - r.head_len;
    if ((out = text_of(buf + r.head_len, body, err, errlen)))
        snprintf(etag, 128, "%s", r.etag);
done:
    if (buf && logins)
        explicit_bzero(buf, cap);               /* it held the logins */
    free(buf);
    return out;
}

char *fetch_text(const src_url *u, int what, char etag[128], bool *unchanged, uint64_t timeout_ms,
                 char *err, size_t errlen)
{
    *unchanged = false;
    char e[256], name[700];
    src_url_name(u, name, sizeof name);         /* messages name the source, never its password */
    uint64_t deadline = now_ms() + FETCH_DEADLINE_STEPS * timeout_ms;
    int fd = fetch_dial(u, timeout_ms, deadline, e, sizeof e);
    if (fd < 0) {
        fail(err, errlen, "%s: %s", name, e);
        return NULL;
    }
    char *t = u->kind == SRC_REDIS ? redis_fetch(fd, u, what, timeout_ms, deadline, e, sizeof e)
                                   : riak_fetch(fd, u, what & FETCH_LOGINS, etag, unchanged, timeout_ms, deadline, e, sizeof e);
    close(fd);
    if (!t && !*unchanged)
        fail(err, errlen, "%s: %s", name, e);
    return t;
}
