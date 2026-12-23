/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The router's own hosts (src/inthost.c): which names are internal hosts, which lie under one, and which answer
 * addresses a DNS answer for one may carry.
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "t.h"
#include "../../src/inthost.h"

static struct sockaddr_storage addr(const char *a)
{
    struct sockaddr_storage s;
    memset(&s, 0, sizeof s);
    if (strchr(a, ':')) {
        s.ss_family = AF_INET6;
        inet_pton(AF_INET6, a, &((struct sockaddr_in6 *)&s)->sin6_addr);
    } else {
        s.ss_family = AF_INET;
        inet_pton(AF_INET, a, &((struct sockaddr_in *)&s)->sin_addr);
    }
    return s;
}

int main(void)
{
    config *c = calloc(1, sizeof *c);
    CHECK(c != NULL);
    if (!c)
        return T_DONE();
    CHECK_EQ(inthost_kind(c, "ca.lab.test"), 0);                       /* nothing configured: no internal host */
    CHECK(!inthost_under(c, "x.ca.lab.test"));
    /* the owner's rule of names (22 December 2026): 1 silent, 2 with a warning, 0 refused */
    static const struct { const char *n; int cls; } N[] = {
        { "pages.home.arpa", 1 }, { "a.b.home.arpa", 1 }, { "x.internal", 1 }, { "X.Internal.", 1 },
        { "ca.local.lan", 2 }, { "r.home", 2 }, { "r.corp", 2 }, { "r.intranet", 2 }, { "r.localdomain", 2 },
        { "pg.lab.test", 2 }, { "x.private", 0 }, { "localhost.localdomain", 0 }, { "a.localhost.internal", 0 },
        { "localhost", 0 }, { "x.local", 0 }, { "home.arpa", 0 }, { "arpa", 0 }, { "internal", 0 }, { "lan", 0 },
        { "test", 0 }, { "pages.example.com", 0 }, { "x.onion", 0 }, { "x.alt", 0 }, { "xinternal", 0 },
        { "x.notinternal", 0 }, { "x.home.arpa.evil", 0 }, { "", 0 }, { "a..internal", 0 }, { "localhostx.internal", 1 },
    };
    for (size_t i = 0; i < sizeof N / sizeof N[0]; i++) {
        if (inthost_name_class(N[i].n) != N[i].cls)
            fprintf(stderr, "%s: %d\n", N[i].n, inthost_name_class(N[i].n));
        CHECK_EQ(inthost_name_class(N[i].n), N[i].cls);
        char w[512];
        CHECK(inthost_name_warning("pages_host", N[i].n, w, sizeof w) == (N[i].cls == 2));
    }
    char tw[512];
    CHECK(inthost_name_warning("pages_host", "pg.lab.test", tw, sizeof tw) &&
          strstr(tw, "pages_host pg.lab.test: the suffix .test is reserved for testing (RFC 6761)"));
    CHECK(!inthost_name_class(NULL));
    /* pages_host: the pages host, and one name for both */
    strcpy(c->pages_host, "pg.lab.test");
    CHECK((inthost_kind(c, "PG.lab.test") & IH_PAGES) == (FEAT_pages ? IH_PAGES : 0));
    CHECK(inthost_under(c, "x.pg.lab.test") == (FEAT_pages != 0));
    static const struct { const char *a; bool ok; } A[] = {
        { "192.168.50.1", true }, { "10.0.0.1", true }, { "127.0.0.1", false }, { "127.8.9.1", false },
        { "169.254.1.1", false }, { "0.0.0.0", false }, { "fd00::1", true }, { "2001:db8::1", true }, { "::1", false },
        { "fe80::1", false }, { "::", false }, { "::ffff:127.0.0.1", false }, { "::ffff:192.168.1.1", true },
        { "::ffff:169.254.0.9", false },
    };
    for (size_t i = 0; i < sizeof A / sizeof A[0]; i++) {
        struct sockaddr_storage s = addr(A[i].a);
        if (inthost_addr_ok(&s) != A[i].ok)
            fprintf(stderr, "%s\n", A[i].a);
        CHECK(inthost_addr_ok(&s) == A[i].ok);
    }
    struct sockaddr_storage none;
    memset(&none, 0, sizeof none);
    CHECK(!inthost_addr_ok(&none));
    free(c);
    return T_DONE();
}
