/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The router's own hosts; see inthost.h.
 */
#include <stdio.h>
#include <string.h>
#include <netinet/in.h>

#include "feature.h"
#include "hostname.h"
#include "inthost.h"

unsigned inthost_kind(const config *c, const char *name)
{
    char n[TITER_HOST_MAX + 1];
    if (!c || !name || hostname_normalize((const uint8_t *)name, strlen(name), n) < 0)
        return 0;
    unsigned k = 0;
    if (FEAT_pages && c->pages_host[0] && !strcmp(n, c->pages_host))
        k |= IH_PAGES;
    return k;
}

static bool under(const char *n, const char *host)
{
    size_t nl = strlen(n), hl = strlen(host);
    return hl && nl > hl + 1 && n[nl - hl - 1] == '.' && !strcmp(n + nl - hl, host);
}

bool inthost_under(const config *c, const char *name)
{
    char n[TITER_HOST_MAX + 1];
    if (!c || !name || hostname_normalize((const uint8_t *)name, strlen(name), n) < 0)
        return false;
    bool u = FEAT_pages && c->pages_host[0] && under(n, c->pages_host);
    return u;
}

const char *inthost_label(unsigned k)
{
    (void)k;
    return "pages_host";
}

static const char *const SILENT[] = { "home.arpa", "internal" };
static const char *const WARNED[] = { "lan", "home", "corp", "intranet", "localdomain", "test" };

/* the suffix of n among list (with at least one label before it), NULL for none */
static const char *suffix_of(const char *n, const char *const *list, size_t k)
{
    size_t nl = strlen(n);
    for (size_t i = 0; i < k; i++) {
        size_t sl = strlen(list[i]);
        if (nl > sl + 1 && n[nl - sl - 1] == '.' && !strcmp(n + nl - sl, list[i]))
            return list[i];
    }
    return NULL;
}

int inthost_name_class(const char *name)
{
    char n[TITER_HOST_MAX + 1];
    if (!name || hostname_normalize((const uint8_t *)name, strlen(name), n) < 0)
        return 0;
    for (const char *p = n; *p;) {                      /* no label localhost (localhost.localdomain: loopback) */
        size_t l = strcspn(p, ".");
        if (l == 9 && !strncmp(p, "localhost", 9))
            return 0;
        p += l + (p[l] == '.');
    }
    if (suffix_of(n, SILENT, sizeof SILENT / sizeof SILENT[0]))
        return 1;
    return suffix_of(n, WARNED, sizeof WARNED / sizeof WARNED[0]) ? 2 : 0;
}

bool inthost_name_warning(const char *directive, const char *name, char *out, size_t outlen)
{
    const char *s;
    if (!name || !name[0] || inthost_name_class(name) != 2 ||
        !(s = suffix_of(name, WARNED, sizeof WARNED / sizeof WARNED[0])))
        return false;
    if (!strcmp(s, "test"))                     /* RFC 6761: names for testing, not for a network's own */
        snprintf(out, outlen, "%s %s: the suffix .test is reserved for testing (RFC 6761), not for a network's own "
                 "names; home.arpa and internal are reserved for local names", directive, name);
    else
        snprintf(out, outlen, "%s %s: the suffix .%s is reserved by nothing (a public top-level domain could be "
                 "delegated under it later, and another network's DNS answers it); home.arpa and internal are reserved "
                 "for local names", directive, name, s);
    return true;
}

bool inthost_addr_ok(const struct sockaddr_storage *a)
{
    if (a->ss_family == AF_INET) {
        const uint8_t *b = (const uint8_t *)&((const struct sockaddr_in *)a)->sin_addr;
        return b[0] != 127 && !(b[0] == 169 && b[1] == 254) && (b[0] | b[1] | b[2] | b[3]);
    }
    if (a->ss_family == AF_INET6) {
        const struct in6_addr *x = &((const struct sockaddr_in6 *)a)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(x)) {
            const uint8_t *b = x->s6_addr + 12;
            return b[0] != 127 && !(b[0] == 169 && b[1] == 254) && (b[0] | b[1] | b[2] | b[3]);
        }
        return !IN6_IS_ADDR_LOOPBACK(x) && !IN6_IS_ADDR_LINKLOCAL(x) && !IN6_IS_ADDR_UNSPECIFIED(x);
    }
    return false;
}
