/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * landlock_merge: one rule per path, the access of its rules joined (unveil(2) keeps only the last call's
 * permissions for a path). Runs on every system; the unveil itself is checked on OpenBSD by
 * docs/openbsd/STATUS.md's smoke test (a reload reads titer.conf). */
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include "t.h"
#include "config.h"
#include "landlock.h"

#define LL_R (LL_READ_FILE | LL_READ_DIR)        /* as in src/landlock.c */

int main(void)
{
    static ll_rule r[8];
    static const struct { const char *p; uint64_t a; } in[] = {
        { "/etc", LL_R },
        { "/home/t/smoke", LL_R },                                 /* titer.conf */
        { "/home/t/smoke/rules.d", LL_R },                         /* a rules file */
        { "/home/t/smoke", LL_WRITE_FILE | LL_MAKE_REG | LL_MAKE_DIR },             /* access log */
        { "/home/t/smoke", LL_WRITE_FILE | LL_MAKE_REG | LL_TRUNCATE | LL_REMOVE_FILE }, /* pid file */
        { "/home/t/smoke", LL_REMOVE_FILE | LL_MAKE_SOCK },        /* admin socket */
        { "/usr", LL_R },
    };
    size_t n = sizeof in / sizeof in[0];
    for (size_t i = 0; i < n; i++) {
        memcpy(r[i].path, in[i].p, strlen(in[i].p) + 1);
        r[i].access = in[i].a;
    }
    n = landlock_merge(r, n);
    CHECK_EQ(n, 4);
    CHECK_STR(r[0].path, "/etc");
    CHECK_EQ(r[0].access, LL_R);
    CHECK_STR(r[1].path, "/home/t/smoke");
    CHECK_EQ(r[1].access, LL_R | LL_WRITE_FILE | LL_MAKE_REG | LL_MAKE_DIR | LL_TRUNCATE | LL_REMOVE_FILE | LL_MAKE_SOCK);
    CHECK_STR(r[2].path, "/home/t/smoke/rules.d");
    CHECK_EQ(r[2].access, LL_R);
    CHECK_STR(r[3].path, "/usr");
    CHECK_EQ(landlock_merge(r, 0), 0);
    CHECK_EQ(landlock_merge(r, 1), 1);

    /* landlock_inherit: a path beneath another takes its rights too (Landlock's union; unveil(2) would apply the
     * closest path alone): the list directory beneath titer.conf's writable directory is writable, a sibling with a
     * common prefix and the directory above are not */
    static const struct { const char *p; uint64_t a; } in2[] = {
        { "/etc/titer", LL_R | LL_WRITE_FILE | LL_MAKE_REG },      /* titer.conf's directory (written) */
        { "/etc/titer/lists", LL_R },                               /* a list directory */
        { "/etc/titer-other", LL_R },                               /* a common prefix, not beneath */
        { "/etc", LL_R },
        { "/", LL_EXECUTE },
    };
    for (size_t i = 0; i < 5; i++) {
        memcpy(r[i].path, in2[i].p, strlen(in2[i].p) + 1);
        r[i].access = in2[i].a;
    }
    landlock_inherit(r, 5);
    CHECK_EQ(r[1].access, LL_R | LL_WRITE_FILE | LL_MAKE_REG | LL_EXECUTE);
    CHECK_EQ(r[2].access, LL_R | LL_EXECUTE);
    CHECK_EQ(r[0].access, LL_R | LL_WRITE_FILE | LL_MAKE_REG | LL_EXECUTE);
    CHECK_EQ(r[3].access, LL_R | LL_EXECUTE);
    CHECK_EQ(r[4].access, LL_EXECUTE);

    /* the unix sockets titer sends to: "w" on each under unveil and the sandbox helper of FreeBSD (connect and
     * sendto need it), nothing on Linux */
    static config c;
    static ll_rule all[64];
    snprintf(c.classifier, sizeof c.classifier, "/home/t/cls.sock");
    snprintf(c.events[0], sizeof c.events[0], "unix:/home/t/ev.sock");
    c.n_events = 1;
    size_t k = landlock_rules(&c, "/home/t/titer.conf", "", all, 64);
    static const char *const socks[] = { "/home/t/cls.sock", "/home/t/ev.sock",
                                         NULL };
    for (const char *const *s = socks; *s; s++) {
        bool w = false;
        for (size_t i = 0; i < k; i++)
            if (!strcmp(all[i].path, *s) && (all[i].access & LL_WRITE_FILE))
                w = true;
#if defined(__OpenBSD__) || defined(__FreeBSD__)
        CHECK(w);
#else
        CHECK(!w);
#endif
    }
    return T_DONE();
}
