/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <stdatomic.h>

#include "config.h"
#include "log.h"
#include "users.h"
#include "util.h"

/* each byte pair px_users_check compares; tests/unit/test_users.c counts them (nothing in titer) */
#ifndef PX_CT_TOUCH
#define PX_CT_TOUCH() ((void)0)
#endif

typedef struct {
    char     user[PX_USER_MAX], pass[PX_PASS_MAX];
    uint8_t  ln, la;              /* their lengths (the check reads no strlen of them) */
    unsigned feat;
    uint32_t line;                /* of the source, for messages (a name is never shown: it is the source's bytes) */
    uint64_t fp;                  /* px_pass_fp(pass) */
} px_entry;

struct px_users {
    atomic_uint refs;             /* px_users_ref, px_users_free */
    uint32_t  n;
    /* buckets by a seeded hash of the name: a check compares maxb entries of one bucket (other entries of
     * the table in place of the ones it has fewer of), so its time depends on neither the user nor the
     * table's size */
    uint32_t  nb, maxb;           /* buckets (a power of 2), the most entries in one */
    uint64_t  seed;
    uint32_t *bstart;             /* nb + 1: the entries of bucket b are bent[bstart[b] .. bstart[b+1]) */
    uint32_t *bent;
    px_entry  dummy;              /* compared by a table without users: random, of the longest lengths */
    px_entry  u[];
};

/* FNV-1a over the name zero-padded to PX_USER_MAX bytes, from a random basis: the same steps for
 * every name */
static uint64_t name_hash(uint64_t seed, const char *user, size_t lu)
{
    uint64_t h = 1469598103934665603ULL ^ seed;
    for (size_t k = 0; k < PX_USER_MAX; k++) {
        h ^= (uint8_t)(k < lu ? user[k] : 0);
        h *= 1099511628211ULL;
    }
    return h;
}

/* the buckets of the users (sorted already); false when out of memory */
static bool make_buckets(px_users *us)
{
    us->nb = 1;
    while (us->nb < us->n)
        us->nb <<= 1;
    if (!random_bytes(&us->seed, sizeof us->seed))
        us->seed = 0x9e3779b97f4a7c15ULL ^ (uint64_t)(uintptr_t)us;     /* the bound holds without it */
    us->bstart = calloc(us->nb + 1, sizeof *us->bstart);
    us->bent = calloc(us->n ? us->n : 1, sizeof *us->bent);   /* px_users_check reads a clamped place */
    uint32_t *fill = calloc(us->nb, sizeof *fill);
    if (!us->bstart || !us->bent || !fill) {
        free(fill);
        return false;
    }
    for (uint32_t i = 0; i < us->n; i++)
        us->bstart[(name_hash(us->seed, us->u[i].user, strlen(us->u[i].user)) & (us->nb - 1)) + 1]++;
    us->maxb = 1;                               /* at least the dummy: an empty table costs one entry too */
    for (uint32_t b = 0; b < us->nb; b++) {
        if (us->bstart[b + 1] > us->maxb)
            us->maxb = us->bstart[b + 1];
        us->bstart[b + 1] += us->bstart[b];
    }
    for (uint32_t i = 0; i < us->n; i++) {
        uint32_t b = (uint32_t)(name_hash(us->seed, us->u[i].user, strlen(us->u[i].user)) & (us->nb - 1));
        us->bent[us->bstart[b] + fill[b]++] = i;
    }
    free(fill);
    return true;
}

px_users *px_users_load(const char *path, uint32_t max, char *err, size_t errlen)
{
    char *text = read_text_file(path, PX_USERS_TEXT_MAX(max), err, errlen);
    if (!text)
        return NULL;
    size_t tl = strlen(text);                   /* before the parse puts NULs into it */
    px_users *us = px_users_parse(text, path, false, max, err, errlen);
    explicit_bzero(text, tl);                   /* it held the passwords */
    free(text);
    return us;
}

static int by_user(const void *a, const void *b) { return strcmp((const char *)a, (const char *)b); }

px_users *px_users_parse(char *text, const char *path, bool may_be_empty, uint32_t max, char *err, size_t errlen)
{
    if (max < 1 || max > PX_USERS_LIMIT)
        max = PX_USERS_MAX;
    /* as many entries as the text has lines that may be users (at most max), counted first */
    uint32_t cap = 0;
    for (const char *p = text; *p && cap < max; ) {
        const char *e = strchr(p, '\n');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l && l - (p[l - 1] == '\r') && p[0] != '#')
            cap++;
        p = e ? e + 1 : p + l;
    }
    size_t bytes = sizeof(px_users) + (cap ? cap : 1) * sizeof(px_entry);
    px_users *us = calloc(1, bytes);
    if (us)
        atomic_init(&us->refs, 1);
    if (!us) {
        snprintf(err, errlen, "%s: out of memory", path);
        return NULL;
    }
    uint32_t lineno = 0, over = 0, first_over = 0;
    for (char *line = text, *next; line && *line; line = next) {
        next = strchr(line, '\n');
        if (next)
            *next++ = '\0';
        lineno++;
        size_t l = strlen(line);
        if (l && line[l - 1] == '\r')
            line[--l] = '\0';
        if (!l || line[0] == '#')
            continue;
        char *colon = strchr(line, ':');
        if (!colon || colon == line || !colon[1] || (size_t)(colon - line) >= PX_USER_MAX ||
            strlen(colon + 1) >= PX_PASS_MAX) {
            snprintf(err, errlen, "%s:%u: expected user:password (user 1-63, password 1-127 characters)", path, lineno);
            goto bad;
        }
        if (us->n == cap) {                     /* the first max are used, the rest only counted */
            if (!over++)
                first_over = lineno;
            continue;
        }
        *colon = '\0';
        px_entry *en = &us->u[us->n++];
        str_copy(en->user, line);
        str_copy(en->pass, colon + 1);
        en->ln = (uint8_t)strlen(en->user);
        en->la = (uint8_t)strlen(en->pass);
        en->feat = PXF_ALL;
        en->line = lineno;
        en->fp = px_pass_fp(en->pass);
    }
    if (!us->n && !may_be_empty) {
        snprintf(err, errlen, "%s: no users", path);
        goto bad;
    }
    if (over)
        log_warn("%s: no more users allowed: at most %u, %u more from line %u on not used (they cannot log in; "
                 "proxy_users_max sets the limit of proxy_users)", path, max, over, first_over);
    /* sorted by name: px_users_features and px_users_mask search it; px_users_check reads every entry anyway */
    qsort(us->u, us->n, sizeof us->u[0], by_user);
    for (uint32_t i = 1; i < us->n; i++)
        if (!strcmp(us->u[i - 1].user, us->u[i].user)) {
            /* one password per name: a second one would be a second way in (and fill one bucket) */
            uint32_t a = us->u[i - 1].line < us->u[i].line ? us->u[i - 1].line : us->u[i].line;
            uint32_t b = us->u[i - 1].line < us->u[i].line ? us->u[i].line : us->u[i - 1].line;
            snprintf(err, errlen, "%s:%u: the user of line %u again (each user once)", path, b, a);
            goto bad;
        }
    if (!random_bytes(us->dummy.user, sizeof us->dummy.user) ||
        !random_bytes(us->dummy.pass, sizeof us->dummy.pass))
        memset(&us->dummy, 0x5a, sizeof us->dummy);
    us->dummy.ln = PX_USER_MAX - 1;
    us->dummy.la = PX_PASS_MAX - 1;
    if (!make_buckets(us)) {
        snprintf(err, errlen, "%s: out of memory", path);
        px_users_free(us);
        return NULL;
    }
    return us;
bad:
    explicit_bzero(us, bytes);
    free(us);
    return NULL;
}

/* the first entry named user, or n */
static uint32_t find_user(const px_users *us, const char *user)
{
    uint32_t lo = 0, hi = us->n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (strcmp(us->u[mid].user, user) < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < us->n && !strcmp(us->u[lo].user, user) ? lo : us->n;
}

static const struct { const char *name; unsigned bits; } g_feat[] = {
    { "http", PXF_HTTP }, { "connect", PXF_CONNECT }, { "socks", PXF_SOCKS }, { "udp", PXF_UDP },
    { "all", PXF_ALL }, { "none", 0 } };

bool px_features_parse(const char *text, unsigned *mask, unsigned *position, bool *empty)
{
    unsigned bits = 0, word = 0;
    for (const char *f = text, *next; f; f = next) {
        word++;
        const char *end = strchr(f, ',');
        next = end ? end + 1 : NULL;
        if (!end)
            end = f + strlen(f);
        while (f < end && (*f == ' ' || *f == '\t'))
            f++;
        while (end > f && (end[-1] == ' ' || end[-1] == '\t'))
            end--;
        size_t len = (size_t)(end - f), k = 0;
        while (k < sizeof g_feat / sizeof g_feat[0] &&
               (strlen(g_feat[k].name) != len || memcmp(f, g_feat[k].name, len)))
            k++;
        if (k == sizeof g_feat / sizeof g_feat[0]) {
            *position = word;
            *empty = len == 0;
            return false;
        }
        bits |= g_feat[k].bits;
    }
    *position = word;
    *mask = bits;
    return true;
}

bool px_users_features(px_users *us, char *text, const char *path, const px_role *roles, size_t n_roles,
                       char *err, size_t errlen)
{
    unsigned *feat = calloc(us->n ? us->n : 1, sizeof *feat);   /* applied only when every line is good */
    if (!feat) {
        snprintf(err, errlen, "%s: out of memory", path);
        return false;
    }
    uint32_t lineno = 0;
    for (char *line = text, *next; line && *line; line = next) {
        next = strchr(line, '\n');
        if (next)
            *next++ = '\0';
        lineno++;
        size_t l = strlen(line);
        if (l && line[l - 1] == '\r')
            line[--l] = '\0';
        if (!l || line[0] == '#')
            continue;
        char *colon = strchr(line, ':');
        if (!colon || colon == line || (size_t)(colon - line) >= PX_USER_MAX) {
            snprintf(err, errlen, "%s:%u: expected user:feature,... (http, connect, socks, udp, all, none)", path, lineno);
            free(feat);
            return false;
        }
        *colon = '\0';
        unsigned bits, word;
        bool empty;
        const char *value = colon + 1;
        if (!strncmp(value, "role=", 5)) {
            size_t i = 0;
            while (i < n_roles && strcmp(roles[i].name, value + 5))
                i++;
            if (i == n_roles) {
                snprintf(err, errlen, "%s:%u: unknown proxy role", path, lineno);
                free(feat);
                return false;
            }
            bits = roles[i].features;
        } else if (!px_features_parse(value, &bits, &word, &empty)) {
            /* A word from a credential file supplied in error could be a password. */
            snprintf(err, errlen, "%s:%u: unknown feature, word %u of the line%s (expected http, connect, socks, "
                     "udp, all or none)", path, lineno, word, empty ? " (empty)" : "");
            free(feat);
            return false;
        }
        for (uint32_t i = find_user(us, line); i < us->n && !strcmp(us->u[i].user, line); i++)
            feat[i] = bits;                 /* a user not in proxy_users: passed over */
    }
    for (uint32_t i = 0; i < us->n; i++)
        us->u[i].feat = feat[i];
    free(feat);
    return true;
}

uint32_t px_users_count(const px_users *u) { return u ? u->n : 0; }

static uint64_t g_fpkey;
static pthread_once_t g_fpkey_once = PTHREAD_ONCE_INIT;
static void fpkey_init(void)
{
    if (!random_bytes(&g_fpkey, sizeof g_fpkey))
        g_fpkey = 0x6a09e667f3bcc908ULL ^ (uint64_t)(uintptr_t)&g_fpkey;
}

/* FNV-1a over the password zero-padded to PX_PASS_MAX bytes from a key of this process: the same steps
 * for every password */
uint64_t px_pass_fp(const char *pass)
{
    pthread_once(&g_fpkey_once, fpkey_init);
    size_t lb = strnlen(pass, PX_PASS_MAX);
    uint64_t h = 14695981039346656037ULL ^ g_fpkey;
    for (size_t k = 0; k < PX_PASS_MAX; k++) {
        h ^= (uint8_t)(k < lb ? pass[k] : 0);
        h *= 1099511628211ULL;
    }
    return h;
}

bool px_users_same_pass(const px_users *us, const char *user, uint64_t fp)
{
    uint32_t i = us ? find_user(us, user) : 0;
    return us && i < us->n && us->u[i].fp == fp;       /* each user once */
}

unsigned px_users_mask(const px_users *us, const char *user)
{
    uint32_t i = us ? find_user(us, user) : 0;
    return us && i < us->n ? us->u[i].feat : 0;
}

const px_users *px_users_ref(const px_users *u)
{
    if (u)
        atomic_fetch_add(&((px_users *)(uintptr_t)u)->refs, 1);
    return u;
}

void px_users_free(px_users *u)
{
    if (!u || atomic_fetch_sub(&u->refs, 1) != 1)
        return;
    free(u->bstart);
    free(u->bent);
    explicit_bzero(u, sizeof *u + (u->n ? u->n : 1) * sizeof u->u[0]);   /* the passwords */
    free(u);
}

/* an empty instruction that the compiler must assume reads and changes v: a mask or a sum passed through it
 * cannot be turned back into a branch on the value it came from */
#if defined(__GNUC__) || defined(__clang__)
#define CT_BARRIER(v) __asm__("" : "+r"(v))
#else
#define CT_BARRIER(v) ((void)0)
#endif

bool px_users_check(const px_users *u, const char *user, const char *pass)
{
    bool ok = false;
    if (!u)
        return false;
    /* maxb entries of the name's bucket (other entries of the table for the rest), the user name and the
     * password compared in constant time over their whole fields: the time tells neither whether a user exists,
     * nor how long a stored name or password is, nor how much of a password is right, and does not grow with
     * the number of users. The caller's strings are copied into zeroed buffers of the fields' sizes (the copy
     * takes the time of their own lengths), and a stored field is zero past its length: both sides are read
     * whole, with no index and no branch that depends on a length or on the bucket */
    char ub[PX_USER_MAX] = { 0 }, pb[PX_PASS_MAX] = { 0 };
    size_t lu = strnlen(user, PX_USER_MAX), lb = strnlen(pass, PX_PASS_MAX);
    memcpy(ub, user, lu);
    memcpy(pb, pass, lb);
    uint64_t h = name_hash(u->seed, ub, PX_USER_MAX);
    uint32_t b = (uint32_t)(h & (u->nb - 1));
    uint32_t first = u->bstart[b], have = u->bstart[b + 1] - first;
    /* a table without users compares its dummy (never a match: have is 0); the table's size is no secret */
    const px_entry *base = u->n ? u->u : &u->dummy;
    uint32_t n1 = u->n ? u->n : 1, last = n1 - 1;
    for (uint32_t j = 0; j < u->maxb; j++) {
        /* both places computed every time: the bucket's j-th entry (its index clamped into the table) and an
         * entry chosen by the hash for a place the bucket does not have; a mask selects one */
        uint32_t real = 0u - (uint32_t)(j < have);
        CT_BARRIER(real);
        uint32_t pos = first + j, over = 0u - (uint32_t)(pos > last);
        CT_BARRIER(over);
        pos = (pos & ~over) | (last & over);
        /* the other place by a multiplication, not a division: a divider's time depends on its operands */
        uint32_t other = (uint32_t)(((uint64_t)((uint32_t)(h >> 32) + j * 0x9e3779b1u) * n1) >> 32);
        uint32_t idx = (u->bent[pos] & real) | (other & ~real);
        const px_entry *en = &base[idx];
        unsigned du = (unsigned)(en->ln ^ lu), diff = (unsigned)(en->la ^ lb);
        for (size_t k = 0; k < PX_USER_MAX; k++) {
            PX_CT_TOUCH();
            du |= (unsigned)((uint8_t)en->user[k] ^ (uint8_t)ub[k]);
        }
        for (size_t k = 0; k < PX_PASS_MAX; k++) {
            PX_CT_TOUCH();
            diff |= (unsigned)((uint8_t)en->pass[k] ^ (uint8_t)pb[k]);
        }
        unsigned acc = du | diff;
        CT_BARRIER(acc);
        ok |= (bool)(real & 1u & (unsigned)(acc == 0));
    }
    explicit_bzero(ub, sizeof ub);              /* the caller's password */
    explicit_bzero(pb, sizeof pb);
    return ok;
}

static int b64v(char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool px_base64_decode(const char *s, size_t n, char *out, size_t cap)
{
    if (n % 4)
        return false;
    size_t o = 0;
    for (size_t i = 0; i < n; i += 4) {
        int v[4], pad = 0;
        for (int k = 0; k < 4; k++) {
            if (s[i + k] == '=' && i + 4 == n && k >= 2) {
                v[k] = 0;
                pad++;
            } else if (pad || (v[k] = b64v(s[i + k])) < 0) {
                return false;               /* '=' only at the end, then only '=' */
            }
        }
        uint32_t x = (uint32_t)v[0] << 18 | (uint32_t)v[1] << 12 | (uint32_t)v[2] << 6 | (uint32_t)v[3];
        uint8_t by[3] = { (uint8_t)(x >> 16), (uint8_t)(x >> 8), (uint8_t)x };
        for (int k = 0; k < 3 - pad; k++) {
            if (o + 1 >= cap || by[k] == '\0')
                return false;               /* too long, or a NUL inside */
            out[o++] = (char)by[k];
        }
    }
    out[o] = '\0';
    return true;
}

