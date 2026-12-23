/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "clientaddr.h"
#include "hostname.h"
#include "hostset.h"
#include "util.h"

/* A slot: the name's offset in the arena plus one (0 = empty slot), and the upper 30 bits
 * of its hash with the entry's kind in the low 2 bits. 8 bytes; the table is kept at most
 * half full. */
#define HOST_DIGEST_NAME 255                /* the longest name hostset_digest hashes in one piece */

typedef struct {
    uint32_t off;
    uint32_t hk;
} slot;

struct hostset {
    char  *arena;
    size_t alen, acap;
    slot  *tab;
    size_t tcap, n;                 /* tcap: a power of two */
    /* The names of a text (a file or a source) with exception rules (@@) are kept apart:
     * a set of its own (scoped) with the exceptions beside it (exc), so that the exceptions
     * apply to that text's names only. The scoped sets hang off the first set (next). */
    hostset *exc, *next;
};

/* the key of the table's hash and of hostset_digest, drawn at the first hostset_new of the process: the names of a list
 * come from its source (a file, or redis, riak and http sources, untrusted), and with an unkeyed hash such a source
 * could send names that fill one run of the table, which loading and every lookup landing in it then walk */
static uint8_t g_dkey[16];
static pthread_once_t g_dkey_once = PTHREAD_ONCE_INIT;

static void dkey_make(void)
{
    if (!random_bytes(g_dkey, sizeof g_dkey)) {
        struct timespec ts;                         /* no entropy: still not known before the start */
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t t = ((uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec) ^ (uint64_t)(uintptr_t)&g_dkey;
        memcpy(g_dkey, &t, sizeof t);
    }
}

/* SipHash-2-4 of the name under the process's key: the low bits place it, the high 30 bits are its slot's tag */
static uint64_t hash(const char *s, size_t len) { return siphash24(g_dkey, s, len); }

hostset *hostset_new(void)
{
    pthread_once(&g_dkey_once, dkey_make);      /* before any hash of a name: every set is made here */
    hostset *s = calloc(1, sizeof *s);
    if (s && !(s->tab = calloc(s->tcap = 64, sizeof *s->tab))) {
        free(s);
        s = NULL;
    }
    return s;
}

void hostset_free(hostset *s)
{
    while (s) {
        hostset *nx = s->next;
        hostset_free(s->exc);
        free(s->arena);
        free(s->tab);
        free(s);
        s = nx;
    }
}

/* Distinct names of each set; a name in two texts' sets is counted twice. Exceptions are not
 * counted. */
size_t hostset_count(const hostset *s)
{
    size_t n = 0;
    for (; s; s = s->next)
        n += s->n;
    return n;
}

size_t hostset_exceptions(const hostset *s)
{
    size_t n = 0;
    for (; s; s = s->next)
        n += s->exc ? s->exc->n : 0;
    return n;
}

static bool finish_one(hostset *s)
{
    if (!s->alen || s->alen == s->acap)
        return true;
    char *na = realloc(s->arena, s->alen);
    if (!na)
        return false;                       /* reported like any other allocation failure */
    s->arena = na;
    s->acap = s->alen;
    return true;
}

bool hostset_finish(hostset *s)
{
    for (; s; s = s->next)
        if (!finish_one(s) || (s->exc && !finish_one(s->exc)))
            return false;
    return true;
}

size_t hostset_bytes(const hostset *s)
{
    size_t b = 0;
    for (; s; s = s->next)
        b += sizeof *s + s->acap + s->tcap * sizeof(slot) + (s->exc ? hostset_bytes(s->exc) : 0);
    return b;
}

/* the entries of one table: the sum of a keyed hash of each (name, kind), so that the order of the slots is no part
 * of it (each name is in a table once) */
static uint64_t digest_one(const hostset *s)
{
    uint64_t sum = 0;
    for (size_t i = 0; s && i < s->tcap; i++) {
        if (!s->tab[i].off)
            continue;
        const char *k = s->arena + s->tab[i].off - 1;
        uint8_t b[HOST_DIGEST_NAME + 1];
        size_t l = strlen(k);
        uint64_t h;
        if (l < sizeof b) {
            b[0] = (uint8_t)(s->tab[i].hk & 3);
            memcpy(b + 1, k, l);
            h = siphash24(g_dkey, b, l + 1);
        } else {                                    /* (a name longer than any host name: by its two halves) */
            uint64_t two[2] = { siphash24(g_dkey, k, l), s->tab[i].hk & 3 };
            h = siphash24(g_dkey, two, sizeof two);
        }
        sum += h;
    }
    return sum;
}

uint64_t hostset_digest(const hostset *s)
{
    pthread_once(&g_dkey_once, dkey_make);
    uint64_t d = 0, n = 0;
    for (; s; s = s->next, n++) {                   /* each text's names with its own exceptions, as a pair */
        uint64_t two[2] = { digest_one(s), digest_one(s->exc) };
        d += siphash24(g_dkey, two, sizeof two);
    }
    uint64_t last[2] = { d, n };
    return siphash24(g_dkey, last, sizeof last);
}

static size_t longest_one(const hostset *s)
{
    size_t run = 0, most = 0;
    for (size_t i = 0; s && i < 2 * s->tcap; i++) {     /* twice round: a run may wrap */
        run = s->tab[i & (s->tcap - 1)].off ? run + 1 : 0;
        most = run > most ? run : most;
    }
    return most < (s ? s->tcap : 0) ? most : s ? s->tcap : 0;
}

size_t hostset_longest_run(const hostset *s)
{
    size_t most = 0;
    for (; s; s = s->next) {
        size_t a = longest_one(s), b = longest_one(s->exc);
        most = a > most ? a : most;
        most = b > most ? b : most;
    }
    return most;
}

void hostset_set_key(const uint8_t key[16])
{
    pthread_once(&g_dkey_once, dkey_make);
    memcpy(g_dkey, key, sizeof g_dkey);
}

/* The slot holding name, or the empty slot where it would go. */
static slot *find(const hostset *s, const char *name, size_t len, uint64_t h)
{
    uint32_t tag = (uint32_t)(h >> 32) & ~3u;
    for (size_t i = (size_t)h & (s->tcap - 1);; i = (i + 1) & (s->tcap - 1)) {
        slot *e = &s->tab[i];
        if (!e->off)
            return e;
        if ((e->hk & ~3u) == tag) {
            const char *k = s->arena + e->off - 1;
            if (!strncmp(k, name, len) && k[len] == '\0')     /* stops at the end of a shorter k */
                return e;
        }
    }
}

static bool grow(hostset *s)
{
    size_t nc = s->tcap * 2;
    slot *nt = calloc(nc, sizeof *nt), *old = s->tab;
    if (!nt)
        return false;
    size_t oc = s->tcap;
    s->tab = nt;
    s->tcap = nc;
    for (size_t i = 0; i < oc; i++)
        if (old[i].off) {
            const char *k = s->arena + old[i].off - 1;
            *find(s, k, strlen(k), hash(k, strlen(k))) = old[i];
        }
    free(old);
    return true;
}

bool hostset_add(hostset *s, const char *name, uint8_t kind)
{
    size_t len = strlen(name);
    uint64_t h = hash(name, len);
    slot *e = find(s, name, len, h);
    if (e->off) {
        e->hk |= kind;                      /* the same name again: it covers both */
        return true;
    }
    if (s->alen + len + 1 > s->acap) {
        size_t nc = s->acap ? s->acap * 2 : 4096;  /* doubling is enough: a name has at most 253 bytes */
        if (nc > UINT32_MAX)
            return false;                   /* offsets are 32-bit: 4 GB of names */
        char *na = realloc(s->arena, nc);
        if (!na)
            return false;
        s->arena = na;
        s->acap = nc;
    }
    if ((s->n + 1) * 2 > s->tcap) {
        if (!grow(s))
            return false;
        e = find(s, name, len, h);
    }
    memcpy(s->arena + s->alen, name, len + 1);
    e->off = (uint32_t)s->alen + 1;
    e->hk = ((uint32_t)(h >> 32) & ~3u) | kind;
    s->alen += len + 1;
    s->n++;
    return true;
}

static uint8_t kind_of(const hostset *s, const char *name)
{
    size_t len = strlen(name);
    const slot *e = find(s, name, len, hash(name, len));
    return e->off ? (uint8_t)(e->hk & 3) : 0;
}

static bool match_one(const hostset *s, const char *host)
{
    if (kind_of(s, host) & HS_EXACT)
        return true;
    for (const char *d = strchr(host, '.'); d; d = strchr(d + 1, '.'))
        if (kind_of(s, d + 1) & HS_SUB)
            return true;
    return false;
}

/* A name of a scoped set counts only when no exception of the same text covers the host. */
bool hostset_match(const hostset *s, const char *host)
{
    for (; s; s = s->next)
        if (s->n && match_one(s, host) && !(s->exc && match_one(s->exc, host)))
            return true;
    return false;
}

bool hostset_parse_format(const char *name, enum hs_format *fmt)
{
    static const char *const n[] = { "auto", "hosts", "plain", "filter" };
    for (int i = 0; i < 4; i++)
        if (!strcmp(name, n[i])) {
            *fmt = (enum hs_format)i;
            return true;
        }
    if (!strcmp(name, "adblock")) {         /* the former name of the format, kept for configurations written with it */
        *fmt = HSF_FILTER;
        return true;
    }
    return false;
}

static void bad(hs_stats *st, const char *reason)
{
    st->skipped++;
    if (!st->first_bad_line) {
        st->first_bad_line = (uint32_t)st->lines;
        snprintf(st->first_bad_reason, sizeof st->first_bad_reason, "%s", reason);
    }
}

/* Where the lines of one text go. */
typedef struct {
    hostset *top;       /* the list's first set: $important rules, and every name of a text without exceptions */
    hostset *blk;       /* this text's names: top, or the text's scoped set */
    hostset *exc;       /* this text's exceptions; NULL when it has none */
    hostset *bf;        /* rules a $badfilter rule of this text disables (rule_key); NULL when none */
} dest;

/* Normalize a name or count it as skipped: 0 skipped, else the normalized length. */
static int norm_name(const char *p, size_t len, char *norm, hs_stats *st)
{
    int n = hostname_normalize((const uint8_t *)p, len, norm);
    if (n <= 0)
        bad(st, "not a valid host name");
    return n > 0 ? n : 0;
}

/* Add one name (with its kind) or count it as skipped. False only when out of memory. */
static bool add_name(hostset *s, const char *p, size_t len, uint8_t kind, hs_stats *st)
{
    char norm[TITER_HOST_MAX + 1];
    if (!norm_name(p, len, norm, st))
        return true;
    if (!hostset_add(s, norm, kind))
        return false;
    st->added++;
    return true;
}

/* A domain filter rule titer uses (the DNS-level subset of the rule syntax of common
 * ad-blocking filter lists):
 *   [@@] "||" NAME "^" ["|"] ["$" OPTIONS]    NAME and the names below it
 *   [@@] "|"  NAME "^" ["|"] ["$" OPTIONS]    NAME only
 * "@@" makes it an exception; the options known are important and badfilter, any other
 * makes the line skipped: a rule is never applied in part. */
typedef struct {
    bool exc, important, badfilter;
    uint8_t kind;
    const char *name;
    size_t nlen;
    const char *bad;            /* why the line is skipped */
} adb_rule;

static bool adb_parse(const char *p, size_t len, adb_rule *r)
{
    memset(r, 0, sizeof *r);
    if (len >= 2 && p[0] == '@' && p[1] == '@') {
        r->exc = true;
        p += 2;
        len -= 2;
    }
    if (len >= 2 && p[0] == '|' && p[1] == '|') {
        r->kind = HS_DOMAIN;
        p += 2;
        len -= 2;
    } else if (len && p[0] == '|') {
        r->kind = HS_EXACT;
        p++;
        len--;
    } else {
        r->bad = r->exc ? "exception rule without || or |" : "not a ||NAME^ rule";
        return false;
    }
    const char *end = p + len, *caret = memchr(p, '^', len), *dollar = memchr(p, '$', len);
    if (!caret || (dollar && dollar < caret)) {
        r->bad = "filter rule without ^";
        return false;
    }
    r->name = p;
    r->nlen = (size_t)(caret - p);
    if (memchr(p, '*', r->nlen)) {
        r->bad = "filter rule with a wildcard";
        return false;
    }
    const char *q = caret + 1;
    if (q < end && *q == '|')
        q++;
    if (q < end && *q == '$') {
        q++;
        if (q == end) {
            r->bad = "filter rule with an empty option";
            return false;
        }
        while (q <= end) {
            const char *c = memchr(q, ',', (size_t)(end - q));
            size_t l = c ? (size_t)(c - q) : (size_t)(end - q);
            if (l == 9 && !memcmp(q, "important", 9)) {
                r->important = true;
            } else if (l == 9 && !memcmp(q, "badfilter", 9)) {
                r->badfilter = true;
            } else {
                r->bad = "filter rule with an option titer does not use";
                return false;
            }
            if (!c)
                break;
            q = c + 1;
        }
    } else if (q < end) {
        r->bad = "filter rule with more after ^";
        return false;
    }
    if (r->exc && r->important) {
        r->bad = "exception rule with $important is not used";
        return false;
    }
    return true;
}

/* A rule as $badfilter names it: exception, important and kind, then the normalized name.
 * False when the name is not one. */
static bool rule_key(const adb_rule *r, char *key)
{
    key[0] = r->exc ? 'e' : 'b';
    key[1] = r->important ? 'i' : '-';
    key[2] = (char)('0' + r->kind);
    return hostname_normalize((const uint8_t *)r->name, r->nlen, key + 3) > 0;
}

static void trim(const char **pp, size_t *lenp)
{
    const char *p = *pp;
    size_t len = *lenp;
    while (len && (*p == ' ' || *p == '\t')) {
        p++;
        len--;
    }
    while (len && (p[len - 1] == ' ' || p[len - 1] == '\t' || p[len - 1] == '\r'))
        len--;
    *pp = p;
    *lenp = len;
}

/* Is the (trimmed, not empty) line read as filter rule syntax? */
static bool adb_line(const char *p, size_t len, enum hs_format fmt)
{
    return fmt == HSF_FILTER ||
           (fmt == HSF_AUTO && (*p == '|' || *p == '!' || *p == '[' || (len >= 2 && p[0] == '@' && p[1] == '@')));
}

static bool is_ip_word(const char *p, size_t len)
{
    char w[64];
    struct sockaddr_storage ss;
    socklen_t l;
    if (len >= sizeof w)
        return false;
    memcpy(w, p, len);
    w[len] = '\0';
    return parse_ip(w, &ss, &l);
}

static bool adb_one(const dest *d, const char *p, size_t len, hs_stats *st)
{
    if (*p == '!' || *p == '[')
        return true;                        /* filter list comment or header */
    adb_rule r;
    if (!adb_parse(p, len, &r)) {
        bad(st, r.bad);
        return true;
    }
    if (r.badfilter)
        return true;                        /* used before the text was read (first pass) */
    char key[TITER_HOST_MAX + 4];
    if (!rule_key(&r, key)) {
        bad(st, "not a valid host name");
        return true;
    }
    if (d->bf && kind_of(d->bf, key)) {
        st->disabled++;                     /* a $badfilter rule of the text turns it off */
        return true;
    }
    if (r.exc) {
        if (!hostset_add(d->exc, key + 3, r.kind))
            return false;
        st->exceptions++;
        return true;
    }
    /* $important blocks even where an exception of the text applies: kept with the names
     * no exception covers */
    if (!hostset_add(r.important ? d->top : d->blk, key + 3, r.kind))
        return false;
    st->added++;
    return true;
}

static bool one_line(const dest *d, const char *p, size_t len, enum hs_format fmt, hs_stats *st)
{
    trim(&p, &len);
    if (!len || *p == '#')
        return true;                        /* empty or a comment */
    if (adb_line(p, len, fmt))
        return adb_one(d, p, len, st);
    hostset *s = d->blk;
    const char *hash_ = memchr(p, '#', len);        /* a comment after an entry */
    if (hash_) {
        len = (size_t)(hash_ - p);
        while (len && (p[len - 1] == ' ' || p[len - 1] == '\t'))
            len--;
    }
    size_t w = 0;
    while (w < len && p[w] != ' ' && p[w] != '\t')
        w++;
    if (fmt == HSF_HOSTS || (fmt == HSF_AUTO && is_ip_word(p, w))) {
        if (!is_ip_word(p, w)) {
            bad(st, "hosts line without an IP address first");
            return true;
        }
        bool any = false;
        for (size_t i = w; i < len;) {
            while (i < len && (p[i] == ' ' || p[i] == '\t'))
                i++;
            size_t j = i;
            while (j < len && p[j] != ' ' && p[j] != '\t')
                j++;
            if (j > i) {
                if (!add_name(s, p + i, j - i, HS_EXACT, st))
                    return false;
                any = true;
            }
            i = j;
        }
        if (!any)
            bad(st, "hosts line without a name");
        return true;
    }
    if (w != len) {
        bad(st, "more than one word");
        return true;
    }
    if (len > 2 && p[0] == '*' && p[1] == '.')
        return add_name(s, p + 2, len - 2, HS_SUB, st);
    if (len > 1 && p[0] == '.')
        return add_name(s, p + 1, len - 1, HS_DOMAIN, st);
    return add_name(s, p, len, HS_EXACT, st);
}

/* First pass over a text in filter rule syntax: does it hold exceptions, and which rules do its
 * $badfilter rules turn off? Only lines starting with @@ or holding a $ are parsed. False only
 * when out of memory. */
static bool first_pass(const char *text, enum hs_format fmt, bool *has_exc, hostset **bf)
{
    *has_exc = false;
    *bf = NULL;
    if (fmt != HSF_FILTER && fmt != HSF_AUTO)
        return true;
    for (const char *p = text; *p;) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        const char *l = p;
        size_t ll = len;
        p += len + (nl ? 1 : 0);
        trim(&l, &ll);
        adb_rule r;
        if (!ll || !adb_line(l, ll, fmt) || (*l != '@' && !memchr(l, '$', ll)) || !adb_parse(l, ll, &r))
            continue;
        char key[TITER_HOST_MAX + 4];
        if (!r.badfilter) {
            *has_exc |= r.exc;
            continue;
        }
        if (!rule_key(&r, key))
            continue;                       /* counted when the line is read */
        if (!*bf && !(*bf = hostset_new()))
            return false;
        if (!hostset_add(*bf, key, HS_EXACT))
            return false;
    }
    return true;
}

/* Move every name of src into dst. False only when out of memory. */
static bool merge(hostset *dst, const hostset *src)
{
    for (size_t i = 0; i < src->tcap; i++)
        if (src->tab[i].off && !hostset_add(dst, src->arena + src->tab[i].off - 1, (uint8_t)(src->tab[i].hk & 3)))
            return false;
    return true;
}

bool hostset_add_text(hostset *s, const char *text, enum hs_format fmt, hs_stats *st)
{
    bool has_exc;
    dest d = { .top = s, .blk = s };
    if (!first_pass(text, fmt, &has_exc, &d.bf))
        goto oom;
    if (has_exc && (!(d.blk = hostset_new()) || !(d.exc = d.blk->exc = hostset_new())))
        goto oom;
    for (const char *p = text; *p;) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        st->lines++;
        if (!one_line(&d, p, len, fmt, st))
            goto oom;
        p += len + (nl ? 1 : 0);
    }
    hostset_free(d.bf);
    if (d.blk == s)
        return true;
    if (!d.exc->n) {                        /* every exception was turned off: nothing to keep apart */
        bool ok = merge(s, d.blk);
        hostset_free(d.blk);
        return ok;
    }
    d.blk->next = s->next;                  /* the text's names with its exceptions, apart */
    s->next = d.blk;
    return true;
oom:
    hostset_free(d.bf);
    if (d.blk != s)
        hostset_free(d.blk);
    return false;
}
