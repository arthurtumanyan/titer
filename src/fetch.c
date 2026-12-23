/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <arpa/inet.h>
#include <ctype.h>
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
#include <netinet/in.h>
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

/* What a message quotes in place of URL text that may be part of a password. */
#define NOT_SHOWN "(not shown)"

/* HOST[:PORT] or [V6][:PORT] at s, up to the first '/'; returns the rest or NULL. An '@' in s (a URL that takes
 * no credentials, or a password that holds a '/') keeps the host and the port out of the messages. */
static const char *host_port(const char *s, src_url *u, uint16_t defport, char *err, size_t errlen)
{
    bool hide = strchr(s, '@') != NULL;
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
            fail(err, errlen, "'%.64s' is not an IPv6 address", hide ? NOT_SHOWN : host);
            return NULL;
        }
    } else {
        char *c = strchr(hp, ':');
        if (c) {
            *c = '\0';
            port = c + 1;
        }
        if (!*host || !url_chars(host, ".-_")) {
            fail(err, errlen, "host '%.64s': letters, digits, '.', '-', '_' only", hide ? NOT_SHOWN : host);
            return NULL;
        }
    }
    if (strlen(host) >= sizeof u->host) {
        fail(err, errlen, "host longer than %zu characters", sizeof u->host - 1);
        return NULL;
    }
    uint64_t p = defport;
    if (port && (!parse_uint(port, 65535, &p) || p == 0)) {
        fail(err, errlen, "port '%.16s': expected 1-65535", hide ? NOT_SHOWN : port);
        return NULL;
    }
    str_copy(u->host, host);
    u->port = (uint16_t)p;
    return slash;
}

/* The query of a redis or riaks URL (after its '?'): password_file=PATH, an absolute path; what names the URL in
 * the messages. A query with an '@' is part of a password that holds a '/': its parameters are not quoted. */
static bool url_query(const char *q, const char *what, src_url *u, char *err, size_t errlen)
{
    bool hide = strchr(q, '@') != NULL;
    if (!*q)
        return fail(err, errlen, "%s URL: an empty query after '?'", what);
    while (*q) {
        const char *e = strchr(q, '&');
        size_t l = e ? (size_t)(e - q) : strlen(q);
        if (l < 14 || strncmp(q, "password_file=", 14))
            return fail(err, errlen, "%s URL: unknown parameter '%.*s' (expected password_file=PATH)",
                        what, hide ? (int)sizeof NOT_SHOWN - 1 : (int)(l < 32 ? l : 32), hide ? NOT_SHOWN : q);
        if (u->pwfile[0])
            return fail(err, errlen, "%s URL: password_file given twice", what);
        if (l - 14 >= sizeof u->pwfile)
            return fail(err, errlen, "%s URL: password_file longer than %zu characters", what,
                        sizeof u->pwfile - 1);
        memcpy(u->pwfile, q + 14, l - 14);
        u->pwfile[l - 14] = '\0';
        if (u->pwfile[0] != '/' || !url_chars(u->pwfile, "/._-+,"))
            return fail(err, errlen, "%s URL: password_file: an absolute path of letters, digits and / . _ - + , only",
                        what);
        if (e && !e[1])
            return fail(err, errlen, "%s URL: a trailing '&'", what);
        q = e ? e + 1 : q + l;
    }
    return true;
}

bool src_url_pwfile(const char *url, char *out)
{
    const char *s = !strncmp(url, "redis://", 8) ? url + 8 : NULL;
    if (!s)
        return false;
    const char *at = src_url_userinfo_end(s);
    const char *q = strchr(at ? at + 1 : s, '?');
    for (q = q ? q + 1 : NULL; q && *q;) {
        const char *e = strchr(q, '&');
        size_t l = e ? (size_t)(e - q) : strlen(q);
        if (l > 14 && l - 14 < CFG_PATH_MAX && !strncmp(q, "password_file=", 14)) {
            memcpy(out, q + 14, l - 14);
            out[l - 14] = '\0';
            return true;
        }
        q = e ? e + 1 : q + l;
    }
    return false;
}

/* the longest key: the scheme with TLS (9 bytes), a user, "@[" a host "]:65535?password_file=" a path, and its NUL */
_Static_assert(9 + sizeof ((src_url *)0)->user - 1 + 2 + sizeof ((src_url *)0)->host - 1 + 7 + 15 + CFG_PATH_MAX - 1 + 1
               <= CFG_PWKEY_MAX, "CFG_PWKEY_MAX holds every key whole");

int src_url_pwkey(const char *url, char *out, unsigned *flags)
{
    char pf[CFG_PATH_MAX];
    *flags = 0;
    out[0] = '\0';
    if (!src_url_pwfile(url, pf))
        return 0;
    /* the URL without its query (a maxlen= is no part of where the password goes) */
    const char *s = strstr(url, "://") + 3, *at = src_url_userinfo_end(s);
    const char *q = strchr(at ? at + 1 : s, '?');
    char base[1400];
    src_url u;
    char e[256];
    bool parsed = false;
    /* a URL that is not read whole has no key: refused (a key cut short could equal another) */
    if (!parsed && (!q || snprintf(base, sizeof base, "%.*s?password_file=%s", (int)(q - url), url, pf) >= (int)sizeof base ||
        !src_url_parse(base, &u, e, sizeof e) || u.kind != SRC_REDIS))
        return -1;
    for (char *h = u.host; *h; h++)
        *h = (char)tolower((unsigned char)*h);
    bool tls = false;
    bool v6 = strchr(u.host, ':') != NULL;
    unsigned char a[16];
    *flags = (tls ? FETCH_PWKEY_TLS : 0) |
             (inet_pton(AF_INET, u.host, a) == 1 || inet_pton(AF_INET6, u.host, a) == 1 ? 0 : FETCH_PWKEY_NAME);
    int n = snprintf(out, CFG_PWKEY_MAX, "%s%s://%s@%s%s%s:%u?password_file=%s", u.kind == SRC_RIAK ? "riak" : "redis",
                     tls ? "s" : "", u.user, v6 ? "[" : "", u.host, v6 ? "]" : "", u.port, u.pwfile);
    if (n < 0 || n >= CFG_PWKEY_MAX) {
        out[0] = '\0';
        *flags = 0;
        return -1;
    }
    return 1;
}

bool src_url_parse(const char *s, src_url *u, char *err, size_t errlen)
{
    memset(u, 0, sizeof *u);
    if (!strncmp(s, "redis://", 8)) {
        u->kind = SRC_REDIS;
        s += 8;
        const char *at = src_url_userinfo_end(s);
        bool cred = at != NULL;
        /* the query, after the credentials (an inline password may hold a '?') */
        const char *q = strchr(cred ? at + 1 : s, '?');
        char base[1024];
        if (q) {
            if ((size_t)(q - s) >= sizeof base)
                return fail(err, errlen, "redis URL longer than %zu characters", sizeof base - 1);
            if (!url_query(q + 1, "redis", u, err, errlen))
                return false;
            memcpy(base, s, (size_t)(q - s));
            base[q - s] = '\0';
            at = cred ? base + (at - s) : NULL;
            s = base;
        }
        if (cred) {
            const char *colon = memchr(s, ':', (size_t)(at - s));
            if (!colon && !u->pwfile[0])
                return fail(err, errlen, "redis URL: credentials are [USER]:PASSWORD@, or USER@ with "
                            "?password_file=PATH");
            if (colon && u->pwfile[0])
                return fail(err, errlen, "redis URL: a password in the URL and password_file together");
            size_t ul = (size_t)((colon ? colon : at) - s), pl = colon ? (size_t)(at - colon - 1) : 0;
            if (!colon && ul == 0)
                return fail(err, errlen, "redis URL: empty user before '@'");
            if (ul >= sizeof u->user || pl >= sizeof u->pass || (colon && pl == 0))
                return fail(err, errlen, "redis URL: empty or too long password, or too long user");
            memcpy(u->user, s, ul);
            if (colon)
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
            if (!parse_uint(db, 1000000, &v))                /* with an '@' from it on: part of a password */
                return fail(err, errlen, "redis URL: database '%s' is not a number",
                            strchr(path, '@') ? NOT_SHOWN : db);
            u->db = (uint32_t)v;
            path = sl + 1;
        }
        if (!*path || strlen(path) >= sizeof u->key || !url_chars(path, ":._-/{}"))
            return fail(err, errlen, "redis URL: key: letters, digits and : . _ - / { } only, 1-511 characters");
        str_copy(u->key, path);
        return true;
    }
    if (!strncmp(s, "riak://", 7)) {
        u->kind = SRC_RIAK;
        const char *path = host_port(s + 7, u, 8098, err, errlen);
        if (!path)
            return false;
        char seg[6][128];
        int n = 0;
        const char *p = path + 1;
        while (*p && n < 6) {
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
        /* a segment past the sixth (p not at the end) is refused, not dropped */
        if (n == 2)
            snprintf(u->key, sizeof u->key, "/buckets/%s/keys/%s", seg[0], seg[1]);
        else if (n == 6 && !*p && !strcmp(seg[0], "types") && !strcmp(seg[2], "buckets") && !strcmp(seg[4], "keys"))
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
    str_copy(u->key, path);
    return true;
}

void src_url_name(const src_url *u, char *out, size_t cap)
{
    const char *open = strchr(u->host, ':') ? "[" : "", *close = *open ? "]" : "";
    const char *rs = "redis", *ks = "riak";
    if (u->kind == SRC_REDIS && u->db)
        snprintf(out, cap, "%s://%s%s%s:%u/%u/%s", rs, open, u->host, close, u->port, u->db, u->key);
    else if (u->kind == SRC_REDIS)
        snprintf(out, cap, "%s://%s%s%s:%u/%s", rs, open, u->host, close, u->port, u->key);
    else
        snprintf(out, cap, "%s://%s%s%s:%u%.*s", u->kind == SRC_HTTP ? "http" : ks, open, u->host, close, u->port,
                 (int)strcspn(u->key, "?"), u->key);
}

/* ---- password files ----------------------------------------------------------- */
/* The passwords of the password files of the configurations read: those of the latest reading, and the older ones
 * while there is room (a reading that fails later keeps the configuration in use, and its files). */
#define PW_SLOTS (2 * CFG_MAX_PWFILES)
static pthread_mutex_t g_pw_lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
    char     path[CFG_PATH_MAX];
    char     pass[FETCH_PWFILE_LEN + 1];
    uint64_t gen;                               /* the reading that last named it; 0: a free slot */
} g_pw[PW_SLOTS];
static uint64_t g_pw_gen;

static bool pw_get(const char *path, char out[FETCH_PWFILE_LEN + 1])
{
    bool found = false;
    pthread_mutex_lock(&g_pw_lock);
    for (size_t i = 0; i < PW_SLOTS && !found; i++)
        if (g_pw[i].gen && !strcmp(g_pw[i].path, path)) {
            memcpy(out, g_pw[i].pass, FETCH_PWFILE_LEN + 1);
            found = true;
        }
    pthread_mutex_unlock(&g_pw_lock);
    return found;
}

static bool pw_read(const char *path, uid_t owner, char out[FETCH_PWFILE_LEN + 1], char *err, size_t errlen)
{
    char *t = secret_file_read(path, "password_file", owner, FETCH_PWFILE_LEN + 1, err, errlen);
    if (!t)
        return false;
    size_t l = strlen(t);
    if (l && t[l - 1] == '\n')
        t[--l] = '\0';
    if (l && t[l - 1] == '\r')
        t[--l] = '\0';
    bool ok = l > 0 && l <= FETCH_PWFILE_LEN && !strpbrk(t, "\r\n");
    if (ok)
        memcpy(out, t, l + 1);
    else
        fail(err, errlen, "password_file %s: expected one line of 1-%d bytes, the password", path, FETCH_PWFILE_LEN);
    explicit_bzero(t, l);
    free(t);
    return ok;
}

bool fetch_pwfiles_load(const char (*paths)[CFG_PATH_MAX], uint32_t n, uid_t owner, char *err, size_t errlen)
{
    char pw[CFG_MAX_PWFILES][FETCH_PWFILE_LEN + 1];
    if (n > CFG_MAX_PWFILES)
        return fail(err, errlen, "more than %d password files", CFG_MAX_PWFILES);
    bool ok = true;
    for (uint32_t i = 0; i < n && ok; i++)
        ok = pw_read(paths[i], owner, pw[i], err, errlen);
    if (ok) {
        pthread_mutex_lock(&g_pw_lock);
        g_pw_gen++;
        for (uint32_t i = 0; i < n; i++) {
            size_t k = PW_SLOTS, old = PW_SLOTS;
            for (size_t j = 0; j < PW_SLOTS && k == PW_SLOTS; j++)
                if (g_pw[j].gen && !strcmp(g_pw[j].path, paths[i]))
                    k = j;
            for (size_t j = 0; j < PW_SLOTS && k == PW_SLOTS; j++)        /* a free slot, else the oldest */
                if (g_pw[j].gen != g_pw_gen && (old == PW_SLOTS || g_pw[j].gen < g_pw[old].gen))
                    old = j;
            if (k == PW_SLOTS)
                k = old;                        /* never one of this reading: at most CFG_MAX_PWFILES of PW_SLOTS */
            snprintf(g_pw[k].path, sizeof g_pw[k].path, "%s", paths[i]);
            memcpy(g_pw[k].pass, pw[i], sizeof g_pw[k].pass);
            g_pw[k].gen = g_pw_gen;
        }
        pthread_mutex_unlock(&g_pw_lock);
    }
    explicit_bzero(pw, sizeof pw);
    return ok;
}

/* ---- RESP -------------------------------------------------------------------- */
size_t resp_auth(char *out, size_t cap, const src_url *u)
{
    char pass[FETCH_PWFILE_LEN + 1] = "";
    _Static_assert(sizeof u->pass <= sizeof pass, "an inline password fits");
    if (u->pwfile[0])
        pw_get(u->pwfile, pass);
    else
        memcpy(pass, u->pass, sizeof u->pass);
    size_t n = 0;
    if (pass[0]) {
        const char *a3[] = { "AUTH", u->user, pass }, *a2[] = { "AUTH", pass };
        n = u->user[0] ? resp_command(out, cap, 3, a3) : resp_command(out, cap, 2, a2);
    }
    explicit_bzero(pass, sizeof pass);
    return n;
}

size_t riak_auth(char *out, size_t cap, const src_url *u)
{
    if (cap)
        out[0] = '\0';
    (void)u;
    return 0;
}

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

/* ---- the names of URLs that carry a password: never through titer's own dns listener ---------------------------- */
/* A dns listener of titer answers what its rules (which may be written while titer runs) say, so a name looked up
 * through it could lead a password to another server. Where a configuration with a dns listener was read, the host
 * name of a URL with a password_file is looked up in /etc/hosts, then by asking the servers of dns_upstream of the
 * titer.conf read last from disk, or else those of resolv.conf that are no address of this machine (titer's dns
 * listeners can only be there); none left: refused. */
static pthread_mutex_t g_rs_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_rs_dns;                           /* a configuration with a dns listener was read (it stays so) */
static struct sockaddr_storage g_rs_up[CFG_MAX_DNS_UPSTREAMS];
static uint32_t g_rs_n;                         /* dns_upstream of the titer.conf read last from disk; 0: none */
static const char *g_rs_resolv = "/etc/resolv.conf", *g_rs_hosts = "/etc/hosts";

void fetch_resolver_plan(const config *c, bool from_disk)
{
    bool dns = false;
    for (uint32_t i = 0; i < c->n_listeners; i++)
        dns |= c->listeners[i].mode == LM_DNS;
    pthread_mutex_lock(&g_rs_lock);
    g_rs_dns |= dns;
    if (from_disk) {
        g_rs_n = c->dns_upstream_set ? c->n_dns_upstream : 0;
        memcpy(g_rs_up, c->dns_upstream, sizeof g_rs_up);
    }
    pthread_mutex_unlock(&g_rs_lock);
}

void fetch_resolver_files(const char *resolv, const char *hosts)
{
    g_rs_resolv = resolv;
    g_rs_hosts = hosts;
}

/* sa is an address of this machine (or no address to ask: unspecified): a socket can be bound to it */
static bool addr_local(const struct sockaddr_storage *sa)
{
    struct sockaddr_storage b = *sa;
    socklen_t l = b.ss_family == AF_INET6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    if (b.ss_family == AF_INET) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&b;
        if ((ntohl(s4->sin_addr.s_addr) >> 24) == 127 || s4->sin_addr.s_addr == 0)
            return true;
        s4->sin_port = 0;
    } else if (b.ss_family == AF_INET6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&b;
        if (IN6_IS_ADDR_LOOPBACK(&s6->sin6_addr) || IN6_IS_ADDR_UNSPECIFIED(&s6->sin6_addr) ||
            (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr) && (s6->sin6_addr.s6_addr[12] == 127 || !s6->sin6_addr.s6_addr[12])))
            return true;
        s6->sin6_port = 0;
    } else
        return true;
    int fd = socket(b.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return true;                            /* not known: not asked */
    bool local = bind(fd, (struct sockaddr *)&b, l) == 0 || errno != EADDRNOTAVAIL;
    close(fd);
    return local;
}

static bool set_addr(const char *ip, uint16_t port, struct sockaddr_storage *sa)
{
    memset(sa, 0, sizeof *sa);
    struct sockaddr_in *s4 = (struct sockaddr_in *)sa;
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)sa;
    if (inet_pton(AF_INET, ip, &s4->sin_addr) == 1) {
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        return true;
    }
    if (inet_pton(AF_INET6, ip, &s6->sin6_addr) == 1) {
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        return true;
    }
    return false;
}

/* the addresses of name in the hosts file (case ignored), port set; how many (at most max) */
static int hosts_lookup(const char *name, uint16_t port, struct sockaddr_storage *out, int max)
{
    char why[200];
    char *text = read_text_file(g_rs_hosts, 1u << 20, why, sizeof why);
    int n = 0;
    for (char *save = NULL, *line = text ? strtok_r(text, "\n", &save) : NULL; line && n < max;
         line = strtok_r(NULL, "\n", &save)) {
        char *hash = strchr(line, '#');
        if (hash)
            *hash = '\0';
        char *s2 = NULL, *ip = strtok_r(line, " \t\r", &s2);
        struct sockaddr_storage sa;
        if (!ip || !set_addr(ip, port, &sa))
            continue;
        for (char *w = strtok_r(NULL, " \t\r", &s2); w; w = strtok_r(NULL, " \t\r", &s2))
            if (!strcasecmp(w, name)) {
                out[n++] = sa;
                break;
            }
    }
    free(text);
    return n;
}

/* the servers to ask: dns_upstream of titer.conf, or resolv.conf's that are no address of this machine */
static int rs_servers(struct sockaddr_storage *out, int max)
{
    int n = 0;
    pthread_mutex_lock(&g_rs_lock);
    for (uint32_t i = 0; i < g_rs_n && n < max; i++)
        out[n++] = g_rs_up[i];
    pthread_mutex_unlock(&g_rs_lock);
    if (n)
        return n;
    char why[200];
    char *text = read_text_file(g_rs_resolv, 1u << 20, why, sizeof why);
    for (char *save = NULL, *line = text ? strtok_r(text, "\n", &save) : NULL; line && n < max;
         line = strtok_r(NULL, "\n", &save)) {
        char *s2 = NULL, *w = strtok_r(line, " \t\r", &s2), *ip = w ? strtok_r(NULL, " \t\r", &s2) : NULL;
        if (!w || strcmp(w, "nameserver") || !ip)
            continue;
        char *pct = strchr(ip, '%');            /* a scope (fe80::1%eth0): not taken */
        struct sockaddr_storage sa;
        if (!pct && set_addr(ip, 53, &sa) && !addr_local(&sa))
            out[n++] = sa;
    }
    free(text);
    return n;
}

/* the question of a query for name (lower case, dots) and type into q; its length, 0 when it does not fit */
static size_t dns_question(const char *name, uint16_t type, uint8_t *q, size_t cap)
{
    size_t o = 0;
    for (const char *p = name; *p;) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        if (!l || l > 63 || o + 1 + l + 5 >= cap)
            return 0;
        q[o++] = (uint8_t)l;
        memcpy(q + o, p, l);
        o += l;
        p += l + (dot ? 1 : 0);
    }
    if (o + 5 > cap)
        return 0;
    q[o++] = 0;
    q[o++] = (uint8_t)(type >> 8), q[o++] = (uint8_t)type, q[o++] = 0, q[o++] = 1;
    return o;
}

/* past a name of message m (n bytes) at off: the offset after it, 0 when malformed */
static size_t dns_skip_name(const uint8_t *m, size_t n, size_t off)
{
    for (int labels = 0; off < n && labels < 128; labels++) {
        uint8_t l = m[off];
        if (!l)
            return off + 1;
        if ((l & 0xC0) == 0xC0)
            return off + 2 <= n ? off + 2 : 0;
        if (l & 0xC0)
            return 0;
        off += 1 + (size_t)l;
    }
    return 0;
}

/* The A or AAAA records of an answer to the query (id, question q of ql bytes): how many put in out (port set),
 * -1 when the message is no answer to it (another id, question, not a response) or an error rcode */
static int dns_answers(const uint8_t *m, size_t n, uint16_t id, const uint8_t *q, size_t ql, uint16_t type,
                       uint16_t port, struct sockaddr_storage *out, int max)
{
    if (n < 12 + ql || ((m[0] << 8) | m[1]) != id || !(m[2] & 0x80) || (m[3] & 0x0F) ||
        ((m[4] << 8) | m[5]) != 1 || memcmp(m + 12, q, ql))
        return -1;
    unsigned an = (unsigned)((m[6] << 8) | m[7]);
    size_t off = 12 + ql;
    int k = 0;
    for (unsigned i = 0; i < an && k < max; i++) {
        off = dns_skip_name(m, n, off);
        if (!off || off + 10 > n)
            return k;
        uint16_t t = (uint16_t)((m[off] << 8) | m[off + 1]), cls = (uint16_t)((m[off + 2] << 8) | m[off + 3]);
        size_t rdl = (size_t)((m[off + 8] << 8) | m[off + 9]);
        off += 10;
        if (off + rdl > n)
            return k;
        if (t == type && cls == 1 && ((type == 1 && rdl == 4) || (type == 28 && rdl == 16))) {
            memset(&out[k], 0, sizeof out[k]);
            if (type == 1) {
                struct sockaddr_in *s4 = (struct sockaddr_in *)&out[k];
                s4->sin_family = AF_INET;
                s4->sin_port = htons(port);
                memcpy(&s4->sin_addr, m + off, 4);
            } else {
                struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&out[k];
                s6->sin6_family = AF_INET6;
                s6->sin6_port = htons(port);
                memcpy(&s6->sin6_addr, m + off, 16);
            }
            k++;
        }
        off += rdl;
    }
    return k;
}

/* Ask server for the type records of name over UDP (a connected socket: only its answers are read), within the
 * time left; how many addresses, -1 when it gave no answer. */
static int dns_ask(const struct sockaddr_storage *server, const char *name, uint16_t type, uint16_t port,
                   uint64_t timeout_ms, uint64_t deadline, struct sockaddr_storage *out, int max)
{
    uint8_t msg[512], q[300];
    size_t ql = dns_question(name, type, q, sizeof q);
    uint16_t id;
    if (!ql || !random_bytes(&id, sizeof id))
        return -1;
    memset(msg, 0, 12);
    msg[0] = (uint8_t)(id >> 8), msg[1] = (uint8_t)id, msg[2] = 0x01, msg[5] = 1;      /* RD, one question */
    memcpy(msg + 12, q, ql);
    int fd = socket(server->ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    socklen_t sl = server->ss_family == AF_INET6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    if (fd < 0 || connect(fd, (const struct sockaddr *)server, sl) != 0 || send(fd, msg, 12 + ql, 0) < 0) {
        if (fd >= 0)
            close(fd);
        return -1;
    }
    int k = -1;
    for (;;) {
        int w = wait_ms(timeout_ms, deadline);
        if (w < 0 || wait_fd(fd, POLLIN, w) != 1)
            break;
        uint8_t r[1500];
        ssize_t got = recv(fd, r, sizeof r, MSG_DONTWAIT);
        if (got < 0)
            break;
        if ((k = dns_answers(r, (size_t)got, id, q, ql, type, port, out, max)) >= 0)
            break;                              /* another message (an old answer, a forged one): read on */
        if ((size_t)got >= 4 && ((r[0] << 8) | r[1]) == id && (r[2] & 0x80) && (r[3] & 0x0F))
            break;                              /* its error: no address */
    }
    close(fd);
    return k;
}

/* The addresses of u's host for a URL with a password_file whose host is a name, where titer reads a dns listener:
 * how many in out; 0 with a message when none */
#define RS_ADDRS 8
static int rs_lookup(const src_url *u, uint64_t timeout_ms, uint64_t deadline, struct sockaddr_storage *out,
                     char *err, size_t errlen)
{
    int n = hosts_lookup(u->host, u->port, out, RS_ADDRS);
    if (n)
        return n;
    struct sockaddr_storage srv[CFG_MAX_DNS_UPSTREAMS];
    int ns = rs_servers(srv, CFG_MAX_DNS_UPSTREAMS);
    if (!ns) {
        fail(err, errlen, "%s: a URL with a password_file is not resolved through titer's own dns listener, and "
             "resolv.conf names no other server (dns_upstream in titer.conf, or an address in the URL)", u->host);
        return 0;
    }
    char name[sizeof u->host];
    snprintf(name, sizeof name, "%s", u->host);
    for (char *p = name; *p; p++)
        *p = (char)tolower((unsigned char)*p);
    size_t nl = strlen(name);
    if (nl && name[nl - 1] == '.')
        name[nl - 1] = '\0';
    bool answered = false;
    for (int i = 0; i < ns && !n; i++) {
        int a = dns_ask(&srv[i], name, 1, u->port, timeout_ms, deadline, out, RS_ADDRS);
        int b = dns_ask(&srv[i], name, 28, u->port, timeout_ms, deadline, out + (a > 0 ? a : 0),
                        RS_ADDRS - (a > 0 ? a : 0));
        answered |= a >= 0 || b >= 0;
        n = (a > 0 ? a : 0) + (b > 0 ? b : 0);
    }
    if (!n)
        fail(err, errlen, "%s: %s (asked without titer's own dns listener: a URL with a password_file)", u->host,
             answered ? "no address" : "no answer from the DNS servers");
    return n;
}

/* u's host is to be looked up by rs_lookup */
static bool rs_wanted(const src_url *u)
{
    if (!u->pwfile[0])
        return false;
    unsigned char a[16];
    if (inet_pton(AF_INET, u->host, a) == 1 || inet_pton(AF_INET6, u->host, a) == 1)
        return false;
    pthread_mutex_lock(&g_rs_lock);
    bool dns = g_rs_dns;
    pthread_mutex_unlock(&g_rs_lock);
    return dns;
}

static int dial_tcp(const src_url *u, uint64_t timeout_ms, uint64_t deadline, char *err, size_t errlen)
{
    char port[8];
    snprintf(port, sizeof port, "%u", u->port);
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM }, *res = NULL;
    struct sockaddr_storage rs[RS_ADDRS];
    struct addrinfo ra[RS_ADDRS];
    if (rs_wanted(u)) {                         /* the name not through titer's own dns listener */
        int n = rs_lookup(u, timeout_ms, deadline, rs, err, errlen);
        if (!n)
            return -1;
        memset(ra, 0, sizeof ra);
        for (int i = 0; i < n; i++) {
            ra[i].ai_family = rs[i].ss_family;
            ra[i].ai_socktype = SOCK_STREAM;
            ra[i].ai_addr = (struct sockaddr *)&rs[i];
            ra[i].ai_addrlen = rs[i].ss_family == AF_INET6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
            ra[i].ai_next = i + 1 < n ? &ra[i + 1] : NULL;
        }
    } else {
        int rc = getaddrinfo(u->host, port, &hints, &res);
        if (rc) {
            fail(err, errlen, "%s: %s", u->host, gai_strerror(rc));
            return -1;
        }
    }
    struct addrinfo *first = res ? res : ra;
    int fd = -1, last = 0;
    for (struct addrinfo *a = first; a && fd < 0; a = a->ai_next) {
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
            if (res)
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
    if (res)
        freeaddrinfo(res);
    if (fd < 0)
        fail(err, errlen, "%s:%u: %s", u->host, u->port, strerror(last ? last : ECONNREFUSED));
    return fd;
}

int fetch_dial(const src_url *u, uint64_t timeout_ms, uint64_t deadline, char *err, size_t errlen)
{
    char pw[FETCH_PWFILE_LEN + 1];
    bool known = !u->pwfile[0] || pw_get(u->pwfile, pw);
    explicit_bzero(pw, sizeof pw);
    if (!known) {
        fail(err, errlen, "password_file %s: not read (it is read with the configuration)", u->pwfile);
        return -1;
    }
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
    size_t al = resp_auth(cmd, sizeof cmd, u);
    if (al) {
        n += al;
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
            if (!(out = resp_array_lines(buf + off, (size_t)rl))) {
                fail(err, errlen, "SMEMBERS %s: not a set of one-line members", u->key);
            } else if (logins && strlen(out) > text_max) {          /* the limit is the text's, as for a file */
                fail(err, errlen, "SMEMBERS %s: more than %zu bytes of members", u->key, text_max);
                explicit_bzero(out, strlen(out));
                free(out);
                out = NULL;
            }
        } else if (v.type == RT_NIL) {
            fail(err, errlen, "GET %s: no such key", u->key);
        } else if (v.type != RT_BULK) {
            fail(err, errlen, "GET %s: not a string", u->key);
        } else if (logins && v.len > text_max) {        /* the limit is the text's, as for a file */
            fail(err, errlen, "GET %s: more than %zu bytes", u->key, text_max);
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
    char req[1024 + RIAK_AUTH_MAX], auth[RIAK_AUTH_MAX];
    riak_auth(auth, sizeof auth, u);
    bool v6 = strchr(u->host, ':') != NULL;     /* an IPv6 address goes in brackets, as in a URL */
    int n = snprintf(req, sizeof req,
                     "GET %s HTTP/1.1\r\nHost: %s%s%s:%u\r\nAccept: */*\r\nConnection: close\r\n%s%s%s%s\r\n",
                     u->key, v6 ? "[" : "", u->host, v6 ? "]" : "", u->port, auth, etag[0] ? "If-None-Match: " : "",
                     etag, etag[0] ? "\r\n" : "");
    explicit_bzero(auth, sizeof auth);
    bool sent = n > 0 && (size_t)n < sizeof req && send_all(fd, req, (size_t)n, timeout_ms, deadline, err, errlen);
    explicit_bzero(req, sizeof req);
    if (!sent)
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
                          : r.status == 404 ? "no such object"
                          : r.status == 401 ? "HTTP status 401: the login was refused (the user of the URL and the "
                                              "password in its password_file)"
                          : r.status == 403 ? "HTTP status 403: the user may not read the object (riak admin security "
                                              "grant riak_kv.get)"
                          : r.status == 426 ? "HTTP status 426: Riak security is on and wants HTTPS, riaks://"
                          : "HTTP status %d", r.status);
        goto done;
    }
    if (r.chunked) {
        fail(err, errlen, "chunked responses are not supported");
        goto done;
    }
    size_t body_max = logins ? text_max : (size_t)CFG_FILE_MAX;
    if (r.content_length > (long long)body_max) {
        fail(err, errlen, "object larger than %zu bytes", body_max);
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
    if (body > body_max) {                      /* no length: what came until the close */
        fail(err, errlen, "object larger than %zu bytes", body_max);
        goto done;
    }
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
