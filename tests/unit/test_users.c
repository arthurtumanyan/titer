/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The constant-time login compare of users.c, built into this test with a counter in its loops: for any
 * user name and password (an existing user with a right or a wrong password, a name wrong in its first
 * or its last byte, an empty or a longest one) px_users_check compares the same number of byte pairs,
 * every field of every entry whole. The timing of it is tested by test_httpproxy.
 */
static unsigned long g_touch;
#define PX_CT_TOUCH() (g_touch++)
#include "../../src/users.c"

#include <fcntl.h>
#include <unistd.h>
#include "log.h"
#include "sbuf.h"
#include "t.h"

int main(void)
{
    /* proves: F-HTTPPROXY F-ADMIN-LOGIN */
    char path[] = "/tmp/titer-users-ct-XXXXXX";
    int fd = mkstemp(path);
    static const char U[] = "alice:s3cret\nbob:pa:ss\nan-operator-account:a-much-longer-password\n";
    CHECK(fd >= 0 && write(fd, U, sizeof U - 1) == (ssize_t)(sizeof U - 1));
    close(fd);
    char err[256];
    px_users *u = px_users_load(path, PX_USERS_MAX, err, sizeof err);
    unlink(path);
    CHECK(u != NULL);
    if (!u)
        return T_DONE();
    char longest_u[PX_USER_MAX], longest_p[PX_PASS_MAX];
    memset(longest_u, 'u', sizeof longest_u - 1);
    longest_u[sizeof longest_u - 1] = 0;
    memset(longest_p, 'p', sizeof longest_p - 1);
    longest_p[sizeof longest_p - 1] = 0;
    static const char *const tries[][2] = {
        { "alice", "s3cret" }, { "alice", "s3creX" }, { "Xlice", "s3cret" }, { "alicX", "s3cret" },
        { "carol", "x" }, { "", "" }, { "an-operator-account", "a" }, { "bob", "pa:ss" },
    };
    /* the same number of whole entries for every try (those of the largest bucket), at most the three */
    g_touch = 0;
    px_users_check(u, "nobody", "x");
    const unsigned long want = g_touch, row = PX_USER_MAX + PX_PASS_MAX;
    CHECK(want && want % row == 0 && want <= 3 * row);
    for (size_t i = 0; i < sizeof tries / sizeof *tries; i++) {
        g_touch = 0;
        bool ok = px_users_check(u, tries[i][0], tries[i][1]);
        CHECK_EQ(g_touch, want);
        CHECK(ok == (i == 0 || i == 7));
    }
    g_touch = 0;
    CHECK(!px_users_check(u, longest_u, longest_p));
    CHECK_EQ(g_touch, want);

    /* proves: F-USER-FEATURES */
    CHECK_EQ(px_users_mask(u, "alice"), PXF_ALL);                    /* no proxy_user_features: everything */
    char f1[] = "# features\nalice: connect, socks\nbob:none\ncarol:all\n";   /* carol is no user: passed over */
    CHECK(px_users_features(u, f1, "f", NULL, 0, err, sizeof err));
    CHECK_EQ(px_users_mask(u, "alice"), PXF_CONNECT | PXF_SOCKS);
    CHECK_EQ(px_users_mask(u, "bob"), 0u);
    CHECK_EQ(px_users_mask(u, "an-operator-account"), 0u);           /* not named: none */
    CHECK_EQ(px_users_mask(u, "carol"), 0u);
    char f2[] = "alice:http,udp\nbob:connect,bogus\n";               /* a bad line: nothing applied */
    CHECK(!px_users_features(u, f2, "f", NULL, 0, err, sizeof err) && strstr(err, "f:2: unknown feature, word 2 of the line") &&
          !strstr(err, "bogus"));                                     /* never the word: it may be a password */
    CHECK_EQ(px_users_mask(u, "alice"), PXF_CONNECT | PXF_SOCKS);
    char f3[] = "alice\n", f4[] = "bob:\n";
    CHECK(!px_users_features(u, f3, "f", NULL, 0, err, sizeof err) && strstr(err, "f:1: expected user:feature"));
    CHECK(!px_users_features(u, f4, "f", NULL, 0, err, sizeof err) && strstr(err, "f:1: unknown feature, word 1 of the line (empty)"));
    char f5[] = "alice:http,udp\r\nan-operator-account:all\n";
    CHECK(px_users_features(u, f5, "f", NULL, 0, err, sizeof err));
    CHECK_EQ(px_users_mask(u, "alice"), PXF_HTTP | PXF_UDP);
    CHECK_EQ(px_users_mask(u, "an-operator-account"), PXF_ALL);
    CHECK_EQ(px_users_mask(u, "bob"), 0u);
    const px_role roles[] = { { "office", PXF_HTTP | PXF_CONNECT }, { "blocked", 0 } };
    char f6[] = "alice:role=office\nbob:role=blocked\nan-operator-account:socks\n";
    CHECK(px_users_features(u, f6, "f", roles, 2, err, sizeof err));
    CHECK_EQ(px_users_mask(u, "alice"), PXF_HTTP | PXF_CONNECT);
    CHECK_EQ(px_users_mask(u, "bob"), 0u);
    CHECK_EQ(px_users_mask(u, "an-operator-account"), PXF_SOCKS);
    char f7[] = "alice:role=blocked\nbob:role=redacted-secret\n";
    CHECK(!px_users_features(u, f7, "f", roles, 2, err, sizeof err));
    CHECK(strstr(err, "f:2: unknown proxy role") && !strstr(err, "redacted-secret"));
    CHECK_EQ(px_users_mask(u, "alice"), PXF_HTTP | PXF_CONNECT);
    char t1[] = "x:y\n";                                               /* px_users_parse: the text form */
    px_users *u2 = px_users_parse(t1, "redis://h:6379/0/k", false, PX_USERS_MAX, err, sizeof err);
    CHECK(u2 && px_users_check(u2, "x", "y") && px_users_mask(u2, "x") == PXF_ALL);
    px_users_free(u2);
    char t2[] = "# none\n";
    CHECK(!px_users_parse(t2, "redis://h:6379/0/k", false, PX_USERS_MAX, err, sizeof err) && strstr(err, "redis://h:6379/0/k: no users"));
    /* a network source without users: a list of none, every login refused (never "no login needed") */
    char t3[] = "# none\n", t3b[] = "";
    px_users *u3 = px_users_parse(t3, "redis://h:6379/0/k", true, PX_USERS_MAX, err, sizeof err);
    CHECK(u3 && px_users_count(u3) == 0 && !px_users_check(u3, "x", "y") && px_users_mask(u3, "x") == 0);
    px_users_free(u3);
    u3 = px_users_parse(t3b, "riak://h:8098/b/k", true, PX_USERS_MAX, err, sizeof err);
    CHECK(u3 && px_users_count(u3) == 0);
    px_users_free(u3);

    /* proves: F-USERS-LIMIT */
    /* more than PX_USERS_MAX: the first PX_USERS_MAX of the text are used, a warning names the rest */
    size_t cap = (PX_USERS_MAX + 3) * 24 + 1, off = 0;
    char *big = malloc(cap);
    for (int i = 0; i < PX_USERS_MAX + 3; i++)
        off += (size_t)snprintf(big + off, cap - off, "u%05d:p%d\n", PX_USERS_MAX + 3 - i, i);   /* names descending */
    FILE *lgf = tmpfile();                     /* the warning goes to stderr: kept in a file */
    int saved_err = dup(STDERR_FILENO);
    if (lgf)
        dup2(fileno(lgf), STDERR_FILENO);
    px_users *u4 = px_users_parse(big, "/etc/titer/users", false, PX_USERS_MAX, err, sizeof err);
    dup2(saved_err, STDERR_FILENO);
    close(saved_err);
    CHECK(u4 && px_users_count(u4) == PX_USERS_MAX);
    CHECK(u4 && px_users_check(u4, "u01027", "p0") && !px_users_check(u4, "u00001", "p1026"));   /* the 1025th line on: out */
    CHECK(u4 && px_users_mask(u4, "u00004") == PXF_ALL && px_users_mask(u4, "u00003") == 0);   /* sorted, still found */
    /* proves: F-USERS-CT */
    /* 1024 users: a check compares a few entries, the same number for an existing, a missing and an empty
     * name (before: all 1024, 196608 byte pairs) */
    unsigned long t1024[4];
    const char *names[4] = { "u01027", "nobody", "", "u00004" };
    for (int i = 0; u4 && i < 4; i++) {
        g_touch = 0;
        px_users_check(u4, names[i], "wrong");
        t1024[i] = g_touch;
    }
    CHECK(u4 && t1024[0] == t1024[1] && t1024[1] == t1024[2] && t1024[2] == t1024[3] &&
          t1024[0] % (PX_USER_MAX + PX_PASS_MAX) == 0 && t1024[0] <= 12ul * (PX_USER_MAX + PX_PASS_MAX));
    char ee[] = "a:b\n";                       /* the dummy entry never matches: "" with "" is no login */
    px_users *u5 = px_users_parse(ee, "f", false, PX_USERS_MAX, err, sizeof err);
    CHECK(u5 && !px_users_check(u5, "", "") && px_users_check(u5, "a", "b"));
    /* each user once: a second password for a name is refused, naming both lines (never the name) */
    char dup[] = "a:b\nx:y\n# c\na:other\n";
    CHECK(!px_users_parse(dup, "f", false, PX_USERS_MAX, err, sizeof err) && strstr(err, "f:4: the user of line 1 again"));
    /* the password fingerprint a connection keeps of its login: the same password, the same user */
    CHECK(u5 && px_users_same_pass(u5, "a", px_pass_fp("b")) && !px_users_same_pass(u5, "a", px_pass_fp("c")) &&
          !px_users_same_pass(u5, "x", px_pass_fp("b")) && px_pass_fp("b") != px_pass_fp("b\x01"));
    px_users_free(u5);
    char none[] = "";
    u5 = px_users_parse(none, "riak://h:8098/b/k", true, PX_USERS_MAX, err, sizeof err);
    CHECK(u5 && !px_users_check(u5, "", "") && !px_users_check(u5, "a", "b"));
    px_users_free(u5);
    char lg[4096] = "";
    if (lgf) {
        rewind(lgf);
        lg[fread(lg, 1, sizeof lg - 1, lgf)] = 0;
        fclose(lgf);
    }
    CHECK(strstr(lg, "/etc/titer/users: no more users allowed: at most 1024, 3 more from line 1025 on not used") ||
          (fprintf(stderr, "  log: %s\n", lg), 0));
    px_users_free(u4);
    free(big);
    /* proxy_users_max: more than 1024 (all 1027 of the text), or fewer (the first 10, a warning naming it) */
    off = 0;
    big = malloc(cap);
    for (int i = 0; i < PX_USERS_MAX + 3; i++)
        off += (size_t)snprintf(big + off, cap - off, "u%05d:p%d\n", PX_USERS_MAX + 3 - i, i);
    char *big2 = strdup(big);
    u4 = px_users_parse(big, "/etc/titer/users", false, 5000, err, sizeof err);
    CHECK(u4 && px_users_count(u4) == PX_USERS_MAX + 3 && px_users_check(u4, "u00001", "p1026"));
    px_users_free(u4);
    lgf = tmpfile();
    saved_err = fcntl(STDERR_FILENO, F_DUPFD_CLOEXEC, 0);     /* dup() is hidden by the array above */
    if (lgf)
    dup2(fileno(lgf), STDERR_FILENO);
    u4 = px_users_parse(big2, "/etc/titer/users", false, 10, err, sizeof err);
    dup2(saved_err, STDERR_FILENO);
    close(saved_err);
    lg[0] = 0;
    if (lgf) {
    rewind(lgf);
    lg[fread(lg, 1, sizeof lg - 1, lgf)] = 0;
    fclose(lgf);
    }
    CHECK(u4 && px_users_count(u4) == 10 && px_users_check(u4, "u01018", "p9") && !px_users_check(u4, "u01017", "p10") &&
      strstr(lg, "at most 10, 1017 more from line 11 on not used") && strstr(lg, "proxy_users_max"));
    px_users_free(u4);
    free(big);
    free(big2);
    px_users_free(u);
    return T_DONE();
}
