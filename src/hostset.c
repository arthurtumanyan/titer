/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hostname.h"
#include "hostset.h"
#include "util.h"

/* A slot: the name's offset in the arena plus one (0 = empty slot), and the upper 30 bits
 * of its hash with the entry's kind in the low 2 bits. 8 bytes; the table is kept at most
 * half full. */
typedef struct {
    uint32_t off;
    uint32_t hk;
} slot;

struct hostset {
    char  *arena;
    size_t alen, acap;
    slot  *tab;
    size_t tcap, n;                 /* tcap: a power of two */
};

static uint64_t hash(const char *s, size_t len)
{
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < len; i++)
        h = (h ^ (uint8_t)s[i]) * 1099511628211ULL;
    return h ^ (h >> 31);
}

hostset *hostset_new(void)
{
    hostset *s = calloc(1, sizeof *s);
    if (s && !(s->tab = calloc(s->tcap = 64, sizeof *s->tab))) {
        free(s);
        s = NULL;
    }
    return s;
}

void hostset_free(hostset *s)
{
    if (!s)
        return;
    free(s->arena);
    free(s->tab);
    free(s);
}

size_t hostset_count(const hostset *s) { return s->n; }

bool hostset_finish(hostset *s)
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
size_t hostset_bytes(const hostset *s) { return sizeof *s + s->acap + s->tcap * sizeof(slot); }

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

bool hostset_match(const hostset *s, const char *host)
{
    if (kind_of(s, host) & HS_EXACT)
        return true;
    for (const char *d = strchr(host, '.'); d; d = strchr(d + 1, '.'))
        if (kind_of(s, d + 1) & HS_SUB)
            return true;
    return false;
}

bool hostset_parse_format(const char *name, enum hs_format *fmt)
{
    static const char *const n[] = { "auto", "hosts", "plain", "adblock" };
    for (int i = 0; i < 4; i++)
        if (!strcmp(name, n[i])) {
            *fmt = (enum hs_format)i;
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

/* Add one name (with its kind) or count it as skipped. False only when out of memory. */
static bool add_name(hostset *s, const char *p, size_t len, uint8_t kind, hs_stats *st)
{
    char norm[TITER_HOST_MAX + 1];
    if (hostname_normalize((const uint8_t *)p, len, norm) <= 0) {
        bad(st, "not a valid host name");
        return true;
    }
    if (!hostset_add(s, norm, kind))
        return false;
    st->added++;
    return true;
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

static bool one_line(hostset *s, const char *p, size_t len, enum hs_format fmt, hs_stats *st)
{
    while (len && (*p == ' ' || *p == '\t')) {
        p++;
        len--;
    }
    while (len && (p[len - 1] == ' ' || p[len - 1] == '\t' || p[len - 1] == '\r'))
        len--;
    if (!len || *p == '#')
        return true;                        /* empty or a comment */
    bool adb = len >= 2 && p[0] == '|' && p[1] == '|';
    if (fmt == HSF_ADBLOCK || (fmt == HSF_AUTO && (adb || *p == '!' || *p == '[' || (len >= 2 && p[0] == '@' && p[1] == '@')))) {
        if (*p == '!' || *p == '[')
            return true;                    /* adblock comment or header */
        if (!adb) {
            bad(st, len >= 2 && p[0] == '@' && p[1] == '@' ? "adblock exception rules are not used"
                                                            : "not a ||NAME^ rule");
            return true;
        }
        const char *caret = memchr(p, '^', len);
        if (!caret) {
            bad(st, "adblock rule without ^");
            return true;
        }
        size_t rest = len - (size_t)(caret - p) - 1;
        if (rest && !(rest == 1 && caret[1] == '|')) {
            bad(st, "adblock rule with options or a path");
            return true;
        }
        return add_name(s, p + 2, (size_t)(caret - p) - 2, HS_DOMAIN, st);
    }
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

bool hostset_add_text(hostset *s, const char *text, enum hs_format fmt, hs_stats *st)
{
    for (const char *p = text; *p;) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        st->lines++;
        if (!one_line(s, p, len, fmt, st))
            return false;
        p += len + (nl ? 1 : 0);
    }
    return true;
}
