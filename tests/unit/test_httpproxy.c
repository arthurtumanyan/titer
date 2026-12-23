/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The explicit HTTP proxy's request handling (httpproxy.c): CONNECT and absolute-form targets
 * (names, IPv4, bracketed IPv6, ports), what is refused, Proxy-Authorization Basic, the request
 * passed on to the server, base64 (RFC 4648 test vectors) and the users file.
 */
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include "t.h"
#include "httpproxy.h"

#define S(x) (const uint8_t *)(x), sizeof(x) - 1

static void targets(void)
{
    /* proves: F-HTTPPROXY */
    px_req q;
    CHECK(px_parse(S("CONNECT www.Example.COM:443 HTTP/1.1\r\nHost: www.example.com:443\r\n\r\n"), 8192, &q) == PX_OK);
    CHECK(q.connect && !strcmp(q.target, "www.example.com") && q.port == 443 && !q.has_auth);
    CHECK(px_parse(S("CONNECT 192.0.2.7:8443 HTTP/1.1\r\n\r\n"), 8192, &q) == PX_OK && !strcmp(q.target, "192.0.2.7") &&
          q.port == 8443);
    CHECK(px_parse(S("CONNECT [2001:db8::1]:443 HTTP/1.1\r\n\r\n"), 8192, &q) == PX_OK && !strcmp(q.target, "2001:db8::1"));
    CHECK(px_parse(S("GET http://a.example/x/y?z=1 HTTP/1.1\r\nHost: a.example\r\n\r\n"), 8192, &q) == PX_OK);
    CHECK(!q.connect && !strcmp(q.target, "a.example") && q.port == 80 && q.path_len == 8);
    CHECK(px_parse(S("GET HTTP://a.example:8080 HTTP/1.0\r\n\r\n"), 8192, &q) == PX_OK && q.port == 8080 && q.path_len == 0);
    static const struct { const char *req; int rc; } E[] = {
        { "CONNECT a.example HTTP/1.1\r\n\r\n", PX_BAD },                 /* CONNECT needs a port */
        { "CONNECT a.example:0 HTTP/1.1\r\n\r\n", PX_BAD },
        { "CONNECT a.example:65536 HTTP/1.1\r\n\r\n", PX_BAD },
        { "CONNECT [::1 HTTP/1.1\r\n\r\n", PX_BAD },
        { "CONNECT [10.0.0.1]:443 HTTP/1.1\r\n\r\n", PX_BAD },            /* brackets hold IPv6 only */
        { "CONNECT a..b:443 HTTP/1.1\r\n\r\n", PX_BAD },
        { "CONNECT user@a.example:443 HTTP/1.1\r\n\r\n", PX_BAD },
        { "GET /x HTTP/1.1\r\nHost: a.example\r\n\r\n", PX_NOT_PROXY },   /* origin form: not a proxy request */
        { "GET https://a.example/ HTTP/1.1\r\n\r\n", PX_BAD },           /* clients use CONNECT for https */
        { "GET http:///x HTTP/1.1\r\n\r\n", PX_BAD },
        { "GET http://a.example:x/ HTTP/1.1\r\n\r\n", PX_BAD },
        { "CONNECT a.example:443 HTTP/1.1\r\n", PX_MORE }, { "CONN", PX_MORE },
        { "\x16\x03\x01\x02\x00", PX_BAD },                               /* TLS to a proxy port */
        { "CONNECT [1111:2222:3333:4444:5555:6666:777.255.255.255]:443 HTTP/1.1\r\n\r\n", PX_BAD },  /* 45, not IPv6 */
        { "CONNECT [1111:2222:3333:4444:5555:6666:1777.255.255.255]:443 HTTP/1.1\r\n\r\n", PX_BAD }, /* 46: too long */
        { "CONNECT [1111:2222:3333:4444:5555:6666:1.2.3.4]:443 HTTP/1.1\r\n\r\n", PX_OK },
    };
    for (size_t i = 0; i < sizeof E / sizeof E[0]; i++) {
        int rc = px_parse((const uint8_t *)E[i].req, strlen(E[i].req), 8192, &q);
        CHECK(rc == E[i].rc || (fprintf(stderr, "  '%s': %d, want %d\n", E[i].req, rc, E[i].rc), 0));
    }
    char big[300];
    memset(big, 'a', sizeof big);
    memcpy(big, "CONNECT ", 8);
    CHECK(px_parse((const uint8_t *)big, sizeof big, 200, &q) == PX_TOO_BIG);
}

static void auth(void)
{
    /* proves: F-HTTPPROXY */
    px_req q;
    /* "Aladdin:open sesame" is RFC 7617's example */
    CHECK(px_parse(S("CONNECT a.example:443 HTTP/1.1\r\nProxy-Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\n"),
                   8192, &q) == PX_OK);
    CHECK(q.has_auth && !strcmp(q.user, "Aladdin") && !strcmp(q.pass, "open sesame"));
    CHECK(px_parse(S("CONNECT a.example:443 HTTP/1.1\r\nproxy-authorization:\tbasic   dTpw  \r\n\r\n"), 8192, &q) == PX_OK);
    CHECK(q.has_auth && !strcmp(q.user, "u") && !strcmp(q.pass, "p"));     /* names and schemes in any case */
    static const char *const BAD[] = {
        "Proxy-Authorization: Basic !!!!\r\n", "Proxy-Authorization: Bearer dTpw\r\n",
        "Proxy-Authorization: Basic dXNlcg==\r\n",                            /* "user": no colon */
        "Proxy-Authorization: Basic dTpw=\r\n",                                /* length not a multiple of 4 */
    };
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) {
        char r[200];
        snprintf(r, sizeof r, "CONNECT a.example:443 HTTP/1.1\r\n%s\r\n", BAD[i]);
        CHECK((px_parse((const uint8_t *)r, strlen(r), 8192, &q) == PX_OK && !q.has_auth) ||
              (fprintf(stderr, "  %s", BAD[i]), 0));
    }
    /* the longest user (63) and password (127) are taken; one more is no login */
    char u[70], pw[140], cred[220], enc[400], req[600];
    memset(u, 'u', 63); u[63] = '\0';
    memset(pw, 'p', 127); pw[127] = '\0';
    for (int extra = 0; extra < 3; extra++) {
        u[63] = extra == 1 ? 'u' : '\0'; u[64] = '\0';
        pw[127] = extra == 2 ? 'p' : '\0'; pw[128] = '\0';
        snprintf(cred, sizeof cred, "%s:%s", u, pw);
        static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        size_t cl = strlen(cred), o = 0;          /* base64 by hand, padding included */
        for (size_t i = 0; i < cl; i += 3) {
            uint32_t x = (uint32_t)(uint8_t)cred[i] << 16 | (i + 1 < cl ? (uint32_t)(uint8_t)cred[i + 1] << 8 : 0) |
                         (i + 2 < cl ? (uint8_t)cred[i + 2] : 0);
            enc[o++] = A[x >> 18 & 63];
            enc[o++] = A[x >> 12 & 63];
            enc[o++] = i + 1 < cl ? A[x >> 6 & 63] : '=';
            enc[o++] = i + 2 < cl ? A[x & 63] : '=';
        }
        enc[o] = '\0';
        snprintf(req, sizeof req, "CONNECT a.example:443 HTTP/1.1\r\nProxy-Authorization: Basic %s\r\n\r\n", enc);
        CHECK(px_parse((const uint8_t *)req, strlen(req), 8192, &q) == PX_OK);
        CHECK((extra == 0) == q.has_auth || (fprintf(stderr, "  user %zu, password %zu: auth %d\n", strlen(u),
                                                      strlen(pw), q.has_auth), 0));
    }
    /* base64: RFC 4648 section 10 */
    static const char *const V[][2] = { { "Zg==", "f" }, { "Zm8=", "fo" }, { "Zm9v", "foo" }, { "Zm9vYg==", "foob" },
                                        { "Zm9vYmE=", "fooba" }, { "Zm9vYmFy", "foobar" }, { "", "" } };
    char out[64];
    for (size_t i = 0; i < sizeof V / sizeof V[0]; i++)
        CHECK((px_base64_decode(V[i][0], strlen(V[i][0]), out, sizeof out) && !strcmp(out, V[i][1])) ||
              (fprintf(stderr, "  base64 '%s'\n", V[i][0]), 0));
    /* every class of the alphabet, its first and last letters: A=0 Z=25 a=26 z=51 0=52 9=61 += 62 /=63 */
    CHECK(px_base64_decode("AQID", 4, out, sizeof out) && !memcmp(out, "\x01\x02\x03", 4));
    CHECK(px_base64_decode("ZXpa", 4, out, sizeof out) && !strcmp(out, "ezZ"));
    CHECK(px_base64_decode("a0==", 4, out, sizeof out) && !strcmp(out, "k"));      /* the digit 0 (value 52) */
    CHECK(px_base64_decode("YWF6", 4, out, sizeof out) && !strcmp(out, "aaz"));
    CHECK(px_base64_decode("MDk5", 4, out, sizeof out) && !strcmp(out, "099"));
    CHECK(px_base64_decode("+/+/", 4, out, sizeof out) && !memcmp(out, "\xfb\xff\xbf", 4));
    CHECK(!px_base64_decode("Zg=a", 4, out, sizeof out));                   /* data after '=' */
    for (size_t n = 1; n < 8; n++) {                                      /* not a multiple of 4: nothing read */
        if (n % 4 == 0)
            continue;
        char *exact = malloc(n);
        memcpy(exact, "Zm9vYmFy", n);
        CHECK(!px_base64_decode(exact, n, out, sizeof out) || (fprintf(stderr, "  base64 length %zu\n", n), 0));
        free(exact);
    }
    CHECK(!px_base64_decode("Zm9v-g==", 8, out, sizeof out) && !px_base64_decode("Zm9v_g==", 8, out, sizeof out));
    CHECK(!px_base64_decode("Zm9v\x7fg==", 8, out, sizeof out) && !px_base64_decode("@m9v", 4, out, sizeof out));
    CHECK(!px_base64_decode("=Zg=", 4, out, sizeof out));
    CHECK(!px_base64_decode("AA==", 4, out, sizeof out));                   /* a NUL byte */
    CHECK(!px_base64_decode("Zm9vYmFy", 8, out, 6));                        /* 6 bytes + NUL do not fit in 6 */
    CHECK(px_base64_decode("Zm9vYmFy", 8, out, 7) && !strcmp(out, "foobar"));
}

static void rewrite(void)
{
    /* proves: F-HTTPPROXY */
    px_req q;
    uint8_t out[1024];
    static const char req[] = "GET http://a.example:8080/x?y HTTP/1.1\r\nHost: other.example\r\nProxy-Connection: keep-alive\r\n"
                              "Proxy-Authorization: Basic dTpw\r\nConnection: keep-alive\r\nKeep-Alive: 5\r\nUser-Agent: t\r\n\r\n";
    CHECK(px_parse(S(req), 8192, &q) == PX_OK);
    size_t n = px_rewrite((const uint8_t *)req, &q, NULL, false, out, sizeof out);
    out[n] = '\0';
    CHECK_STR((char *)out, "GET /x?y HTTP/1.1\r\nHost: a.example:8080\r\nUser-Agent: t\r\nConnection: close\r\n\r\n");
    static const char noh[] = "GET http://[2001:db8::1]:81 HTTP/1.0\r\n\r\n";        /* no Host, no path */
    CHECK(px_parse(S(noh), 8192, &q) == PX_OK);
    n = px_rewrite((const uint8_t *)noh, &q, NULL, false, out, sizeof out);
    out[n] = '\0';
    CHECK_STR((char *)out, "GET / HTTP/1.0\r\nHost: [2001:db8::1]:81\r\nConnection: close\r\n\r\n");
    static const char q80[] = "POST http://b.example?k=v HTTP/1.1\r\n\r\n";            /* a query without a path */
    CHECK(px_parse(S(q80), 8192, &q) == PX_OK);
    n = px_rewrite((const uint8_t *)q80, &q, NULL, false, out, sizeof out);
    out[n] = '\0';
    CHECK_STR((char *)out, "POST /?k=v HTTP/1.1\r\nHost: b.example\r\nConnection: close\r\n\r\n");
    for (size_t cap = 0; cap < n; cap++)                                       /* all or nothing */
        CHECK(px_rewrite((const uint8_t *)q80, &q, NULL, false, out, cap) == 0 || (fprintf(stderr, "  cap %zu\n", cap), 0));
    CHECK_EQ(px_rewrite((const uint8_t *)q80, &q, NULL, false, out, n), n);
    /* proves: F-SELF-VIA */
    static const char via[] = "GET http://c.example/ HTTP/1.1\r\nVia: 1.0 up\r\n\r\n";   /* appended after the others */
    CHECK(px_parse(S(via), 8192, &q) == PX_OK);
    n = px_rewrite((const uint8_t *)via, &q, "titer-ab", false, out, sizeof out);
    out[n] = '\0';
    CHECK_STR((char *)out, "GET / HTTP/1.1\r\nHost: c.example\r\nVia: 1.0 up\r\nVia: 1.1 titer-ab\r\nConnection: close\r\n\r\n");
    for (size_t cap = 0; cap < n; cap++)
        CHECK(px_rewrite((const uint8_t *)via, &q, "titer-ab", false, out, cap) == 0 || (fprintf(stderr, "  cap %zu\n", cap), 0));
    /* proves: F-ELITE */
    static const char tr[] = "GET http://c.example/ HTTP/1.1\r\nVia: 1.0 up\r\nX-Forwarded-For: 10.1.0.2\r\nForwarded: for=x\r\n"
                             "X-Real-IP: 10.1.0.2\r\nCookie: c=1\r\nUser-Agent: ua\r\nProxy-Connection: keep-alive\r\n\r\n";
    CHECK(px_parse(S(tr), 8192, &q) == PX_OK);
    n = px_rewrite((const uint8_t *)tr, &q, "titer-ab", true, out, sizeof out);
    out[n] = '\0';
    CHECK_STR((char *)out, "GET / HTTP/1.1\r\nHost: c.example\r\nCookie: c=1\r\nUser-Agent: ua\r\nConnection: close\r\n\r\n");
    n = px_rewrite((const uint8_t *)tr, &q, "titer-ab", false, out, sizeof out);
    out[n] = '\0';
    CHECK_STR((char *)out, "GET / HTTP/1.1\r\nHost: c.example\r\nVia: 1.0 up\r\nX-Forwarded-For: 10.1.0.2\r\nForwarded: for=x\r\n"
                           "X-Real-IP: 10.1.0.2\r\nCookie: c=1\r\nUser-Agent: ua\r\nVia: 1.1 titer-ab\r\nConnection: close\r\n\r\n");
}

static void users(void)
{
    /* proves: F-HTTPPROXY */
    char path[] = "/tmp/titer-users-XXXXXX", err[256];
    int fd = mkstemp(path);
    FILE *f = fdopen(fd, "w");
    fputs("# proxy users\nalice:s3cret\r\n\nbob:pa:ss\n", f);
    fclose(f);
    px_users *u = px_users_load(path, PX_USERS_MAX, err, sizeof err);
    CHECK(u && px_users_check(u, "alice", "s3cret") && px_users_check(u, "bob", "pa:ss"));
    CHECK(!px_users_check(u, "alice", "s3cre") && !px_users_check(u, "alice", "s3cret!") && !px_users_check(u, "carol", "x") &&
          !px_users_check(u, "alice", "") && !px_users_check(u, "", "s3cret"));
    px_users_free(u);
    static const struct { const char *text, *err; } B[] = {
        { "alice\n", ":1: expected user:password" }, { ":x\n", ":1: expected" }, { "a:\n", ":1: expected" },
        { "# none\n", "no users" },
    };
    for (size_t i = 0; i < sizeof B / sizeof B[0]; i++) {
        f = fopen(path, "w");
        fputs(B[i].text, f);
        fclose(f);
        CHECK((!(u = px_users_load(path, PX_USERS_MAX, err, sizeof err)) && strstr(err, B[i].err)) || (fprintf(stderr, "  %s", err), 0));
    }
    /* limits: user 63 and password 127 characters, 1024 users */
    char ul[80], pl[140];
    memset(ul, 'u', 64); ul[64] = '\0';
    memset(pl, 'p', 128); pl[128] = '\0';
    for (int k = 0; k < 4; k++) {
        f = fopen(path, "w");
        fprintf(f, "%.*s:%.*s\n", k == 1 ? 64 : 63, ul, k == 2 ? 128 : 127, pl);
        fclose(f);
        u = px_users_load(path, PX_USERS_MAX, err, sizeof err);
        CHECK((k == 1 || k == 2) ? !u && strstr(err, ":1: expected user:password") : u != NULL);
        if (u) {
            ul[63] = '\0';
            pl[127] = '\0';
            CHECK(px_users_check(u, ul, pl));
            ul[63] = 'u';
            pl[127] = 'p';
        }
        px_users_free(u);
    }
    f = fopen(path, "w");
    for (int k = 0; k < 1024; k++)
        fprintf(f, "user%d:pw%d\n", k, k);
    fclose(f);
    u = px_users_load(path, PX_USERS_MAX, err, sizeof err);
    CHECK(u && px_users_check(u, "user1023", "pw1023") && px_users_check(u, "user0", "pw0") && !px_users_check(u, "", ""));
    px_users_free(u);
    f = fopen(path, "a");
    fputs("user1024:x\n", f);
    fclose(f);
    u = px_users_load(path, PX_USERS_MAX, err, sizeof err);   /* the 1025th: not used, a warning (no more users allowed) */
    CHECK(u && px_users_count(u) == 1024 && px_users_check(u, "user1023", "pw1023") && !px_users_check(u, "user1024", "x"));
    px_users_free(u);
    unlink(path);
    CHECK(!px_users_load(path, PX_USERS_MAX, err, sizeof err));
}

/* R10: px_users_check takes the same time whether the user exists, the name is wrong in its first or
 * its last byte, or only the password is wrong: the cases run interleaved in short timings on one CPU,
 * and each case's median share of its batch is within 15 % of the others' (a compare that stops at the
 * first wrong byte, or skips the password of a wrong name, differs by far more). The same name and
 * password checked against a stored name and password of 1 character and against the longest ones take
 * the same time within 3 % (a compare that branches on the stored lengths differs by 15 % and more).
 * Not checked under a sanitizer or valgrind, whose instrumentation is what such a build times. */
static uint64_t ns_now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

static int u64cmp(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

static void users_timing(void)
{
    char path[] = "/tmp/titer-users-t-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    close(fd);
    /* the table of the four cases; tables whose stored name and password are 1 character long and tables whose
     * are PX_USER_MAX - 1 and PX_PASS_MAX - 1 long, both checked with the same name and password. Four copies of
     * each, loaded alternately and used in turn from batch to batch: where a table lies in memory changes the
     * time a little (seen up to 8 % on a fast core, the same in every attempt of one process), and one copy
     * that lies badly then moves a quarter of the batches, not the median */
    char longest[PX_USER_MAX + PX_PASS_MAX + 2];
    memset(longest, 'n', PX_USER_MAX - 1);
    longest[PX_USER_MAX - 1] = ':';
    memset(longest + PX_USER_MAX, 'p', PX_PASS_MAX - 1);
    snprintf(longest + PX_USER_MAX + PX_PASS_MAX - 1, 3, "\n");
    const char *const text[] = { "operator-account-name:a-long-password-for-the-proxy-login\n", "o:a\n", longest };
    enum { COPIES = 4, TABS = 1 + 2 * COPIES };
    px_users *tab[TABS];
    char err[256];
    for (int i = 0; i < TABS; i++) {
        FILE *f = fopen(path, "w");
        CHECK(f && fputs(text[i ? 2 - i % 2 : 0], f) >= 0);
        if (f)
            fclose(f);
        tab[i] = px_users_load(path, PX_USERS_MAX, err, sizeof err);
        CHECK(tab[i] != NULL);
    }
    unlink(path);
    bool loaded = true;
    for (int i = 0; i < TABS; i++)
        loaded &= tab[i] != NULL;
    if (!loaded) {
        for (int i = 0; i < TABS; i++)
            px_users_free(tab[i]);
        return;
    }
    /* cases 0-3 on the first table: a wrong password, a name wrong in its first or its last byte, a short
     * password; cases 4 and 5: the same name and password against the shortest and the longest stored ones */
    static const char *const name[] = { "operator-account-name", "Xperator-account-name", "operator-account-namX",
                                        "operator-account-name", "operator-account-name", "operator-account-name" };
    static const char *const pass[] = { "a-long-password-for-the-proxy-logiX", "a-long-password-for-the-proxy-login",
                                        "a-long-password-for-the-proxy-login", "X", "a-long-password-for-the-proxy-logiX",
                                        "a-long-password-for-the-proxy-logiX" };
    /* RATIO_MAX: the largest median share of cases 0-3 against the smallest, in thousandths; LEN_MAX: the larger
     * of the median shares of cases 4 and 5 against the smaller. 620 batches of 100 calls per case, in timings
     * of tens of microseconds */
    enum { CASES = 6, BATCHES = 620, CALLS = 100, RATIO_MAX = 1150, LEN_MAX = 1030 };
    /* each case's name and password at the same place of a line of its own: where a string lies (across two
     * lines of the cache or not) changes the time of its copy, not something the check is about */
    static _Alignas(64) char nbuf[CASES][PX_USER_MAX], pbuf[CASES][PX_PASS_MAX];
    for (int c = 0; c < CASES; c++) {
        snprintf(nbuf[c], sizeof nbuf[c], "%s", name[c]);
        snprintf(pbuf[c], sizeof pbuf[c], "%s", pass[c]);
    }
    static uint64_t t[CASES][BATCHES];
    volatile bool sink = false;
    /* one CPU for the whole measurement: on a CPU with fast and slow cores a batch moved between them
     * differs by a quarter and more, whatever the code does */
#ifdef __linux__
    cpu_set_t was, one;
    bool pinned = sched_getaffinity(0, sizeof was, &was) == 0 && sched_getcpu() >= 0;
    if (pinned) {
        CPU_ZERO(&one);
        CPU_SET(sched_getcpu(), &one);
        pinned = sched_setaffinity(0, sizeof one, &one) == 0;
    }
#endif
    /* up to three whole measurements: a machine busy with other work (parallel package builds) can still spread
     * one by more than the bound; a comparison whose time depends on the input exceeds it in every one
     * */
    uint64_t med_ratio = UINT64_MAX, len_ratio = UINT64_MAX, share[CASES];
    for (int attempt = 0; attempt < 3 && (med_ratio > RATIO_MAX || len_ratio > LEN_MAX); attempt++) {
        /* the cases of a batch run back to back, the first one rotating from batch to batch (each case as often
         * in each place of a batch: a place that is slower, a cache warmed by the case before, counts for every
         * case alike) */
        for (int b = 0; b < BATCHES; b++)
            for (int i = 0; i < CASES; i++) {
                int c = (b + i) % CASES;
                const px_users *of = c < 4 ? tab[0] : tab[c - 3 + 2 * (b % COPIES)];
                uint64_t t0 = ns_now();
                for (int k = 0; k < CALLS; k++)
                    sink |= px_users_check(of, nbuf[c], pbuf[c]);
                t[c][b] = ns_now() - t0;
            }
        /* each case's share of its batch (in millionths), the median share of each case over the batches, and the
         * largest median share against the smallest. A batch lasts about a hundred microseconds: the rest of the
         * machine (a busy sibling thread of the core, a clock that changes, a scope's CPU quota) changes the speed
         * over milliseconds, and the cases of one batch run at the same speed, so the share leaves the speed
         * out; a time that depends on the input moves the share of its case in every batch. Measured on a CPU with
         * fast and slow cores beside 6 to 24 busy processes: each case's median time over 31 batches of 2000 calls
         * (used before) spread up to 1.54 for the same code and fell to 1.12 for a compare that stops at the first
         * wrong byte of the name; the median share stayed at or below 1.06 and that compare at or above 1.25.
         * With the strings at one place of their lines and the compare without branches, the same code stays
         * within 1.04 (stored lengths 1.01), a compare that branches on the stored lengths gives 1.15 to 1.42 */
        for (int b = 0; b < BATCHES; b++) {
            uint64_t sum = 0;
            for (int c = 0; c < CASES; c++)
                sum += t[c][b];
            for (int c = 0; c < CASES; c++)
                t[c][b] = t[c][b] * 1000000 / (sum ? sum : 1);
        }
        for (int c = 0; c < CASES; c++) {
            qsort(t[c], BATCHES, sizeof t[c][0], u64cmp);
            share[c] = t[c][BATCHES / 2];
        }
        uint64_t lo = share[0], hi = share[0];
        for (int c = 1; c < 4; c++) {
            lo = share[c] < lo ? share[c] : lo;
            hi = share[c] > hi ? share[c] : hi;
        }
        med_ratio = hi * 1000 / (lo ? lo : 1);
        lo = share[4] < share[5] ? share[4] : share[5];
        hi = share[4] < share[5] ? share[5] : share[4];
        len_ratio = hi * 1000 / (lo ? lo : 1);
    }
#ifdef __linux__
    if (pinned)
        sched_setaffinity(0, sizeof was, &was);
#endif
    CHECK(!sink);
    if (med_ratio > RATIO_MAX || len_ratio > LEN_MAX || getenv("TITER_TEST_TIMING_SHOW"))
        fprintf(stderr, "px_users_check: largest/smallest median share of the cases %llu/1000, stored lengths 1 and "
                "longest %llu/1000; median shares of a batch (millionths): %llu %llu %llu %llu %llu %llu\n",
                (unsigned long long)med_ratio, (unsigned long long)len_ratio, (unsigned long long)share[0],
                (unsigned long long)share[1], (unsigned long long)share[2], (unsigned long long)share[3],
                (unsigned long long)share[4], (unsigned long long)share[5]);
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define TITER_SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define TITER_SANITIZED 1
#endif
#endif
    /* a sanitizer or valgrind instruments each memory access of the caller's strings, and a short one has
     * fewer: the time measures the instrumentation, not the shipped code (tests/unit/test_users.c counts the
     * byte pairs compared, the same for every input, in every build) */
    const char *pre = getenv("LD_PRELOAD");
    bool instrumented = pre && strstr(pre, "vgpreload");
#ifdef TITER_SANITIZED
    instrumented = true;
#endif
    /* a package build runs the unit tests side by side with each other (make -jN) and with other builds: a
     * time measured there tells nothing about the code, so it sets TITER_TEST_NO_TIMING and the ratio is only
     * reported; the gate and make check measure it */
    bool no_timing = getenv("TITER_TEST_NO_TIMING") != NULL;
    if (no_timing && (med_ratio > RATIO_MAX || len_ratio > LEN_MAX))
        fprintf(stderr, "px_users_check: timing not judged (TITER_TEST_NO_TIMING)\n");
    if (!instrumented && !no_timing) {
        CHECK(med_ratio <= RATIO_MAX);
        CHECK(len_ratio <= LEN_MAX);
    }
    for (int i = 0; i < TABS; i++)
        px_users_free(tab[i]);
}

int main(void)
{
    users_timing();
    targets();
    auth();
    rewrite();
    users();
    return T_DONE();
}
