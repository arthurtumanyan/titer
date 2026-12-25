/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Allocation failure injection. Linked with -Wl,--wrap=malloc,--wrap=calloc,--wrap=realloc,
 * --wrap=strdup,--wrap=strndup (libc allocates their copies itself): allocation number N fails, for every N until the operation needs no more allocations.
 * Each run must either succeed or fail cleanly with "out of memory"; ASan/valgrind check
 * that nothing leaks and nothing is used after free. Also checks the RULES_MAX limit,
 * which this test binary is compiled with at 64.
 */
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "t.h"
#include "account.h"
#include "admin.h"
#include "metrics.h"
#include "config.h"
#include "hostset.h"
#include "live.h"
#include "log.h"
#include "rules.h"
#include "sbuf.h"
#include "sources.h"
#include "theap.h"
#include "upgrade.h"

void *__real_malloc(size_t);
void *__real_calloc(size_t, size_t);
void *__real_realloc(void *, size_t);
void *__wrap_malloc(size_t n);
void *__wrap_calloc(size_t a, size_t b);
void *__wrap_realloc(void *p, size_t n);
char *__real_strdup(const char *);
char *__real_strndup(const char *, size_t);
char *__wrap_strdup(const char *s);
char *__wrap_strndup(const char *s, size_t n);

static long fail_at = -1, count;
static bool fail_now(void) { return fail_at >= 0 && count++ == fail_at; }
void *__wrap_malloc(size_t n) { return fail_now() ? NULL : __real_malloc(n); }
void *__wrap_calloc(size_t a, size_t b) { return fail_now() ? NULL : __real_calloc(a, b); }
void *__wrap_realloc(void *p, size_t n) { return fail_now() ? NULL : __real_realloc(p, n); }
char *__wrap_strdup(const char *s) { return fail_now() ? NULL : __real_strdup(s); }
char *__wrap_strndup(const char *s, size_t n) { return fail_now() ? NULL : __real_strndup(s, n); }

static const char *TEXT =
    "host a.com,*.b.com,.c.com,* -> deny\n"
    "client 10.0.0.0/8 ja4 t13* -> via socks5://127.0.0.1:1 ratelimit 1mbit\n"
    "host d.com -> upstream x:1,y:2 lb rr\n"
    "* -> allow\n"
    "host e1.com -> allow\nhost e2.com -> allow\nhost e3.com -> allow\nhost e4.com -> allow\n"
    "host e5.com -> allow\nhost e6.com -> allow\nhost e7.com -> allow\nhost e8.com -> allow\n"
    "host e9.com -> allow\nhost e10.com -> allow\nhost e11.com -> allow\nhost e12.com -> allow\n"
    "host e13.com -> allow\nhost e14.com -> allow\nhost e15.com -> allow\nhost e16.com -> allow\n"
    "host e17.com -> allow\nhost a.com -> deny\nhost a.com -> deny\nhost a.com -> deny\nhost a.com -> deny\n"
    /* runtime blocks and a weighted schedule, allocated by rules_finish */
    "host f.com -> upstream 10.0.0.1:1@2,10.0.0.2:2@3 lb weighted ratelimit 1mbit per rule\n"
    "host g.com -> upstream 10.0.0.1:1@1,10.0.0.2:2@1000 lb weighted\n";

static void rules_oom(void)
{
    /* proves: F-RULE-ERRORS */
    char err[512];
    long n;
    int clean = 0;
    for (n = 0; n < 10000; n++) {
        fail_at = n;
        count = 0;
        ruleset *rs = rules_parse(TEXT, "oom", err, sizeof err);
        fail_at = -1;
        if (rs) {
            /* success is only allowed when the injected failure was never reached:
             * otherwise an allocation failure was swallowed and a rule may be missing */
            if (count > n) {
                fprintf(stderr, "  allocation %ld failed but rules_parse succeeded\n", n);
                CHECK(0);
            }
            conn_facts f = { .host = "x.b.com", .family = AF_INET };
            const rule_t *r = rules_match(rs, &f);
            CHECK(r && r->line == 1);
            f.host = NULL;
            r = rules_match(rs, &f);
            CHECK(r && r->line == 4);
            rules_free(rs);
            break;                          /* allocation n was never reached: done */
        }
        if (strstr(err, "out of memory"))
            clean++;
        else {
            fprintf(stderr, "  allocation %ld failed: unexpected error '%s'\n", n, err);
            CHECK(0);
        }
    }
    CHECK(n > 20);                          /* the text really needs many allocations */
    CHECK_EQ(clean, n);
}

static void file_oom(void)
{
    /* proves: F-CFG-ERRORS */
    char path[512], err[512];
    const char *base = getenv("TMPDIR");
    snprintf(path, sizeof path, "%s/titer-oom-XXXXXX", base && *base ? base : "/tmp");
    int fd = mkstemp(path);
    static char data[50000];
    memset(data, 'x', sizeof data);
    CHECK(fd >= 0 && write(fd, data, sizeof data) == (ssize_t)sizeof data);
    close(fd);
    long n;
    for (n = 0; n < 100; n++) {
        fail_at = n;
        count = 0;
        char *t = read_text_file(path, 1 << 20, err, sizeof err);
        fail_at = -1;
        if (t) {
            CHECK(count <= n);
            CHECK_EQ(strlen(t), sizeof data);
            free(t);
            break;
        }
        CHECK(strstr(err, "out of memory") != NULL);
    }
    CHECK(n >= 4);                          /* 4 KiB doubling to 64 KiB: initial + 4 grows */
    unlink(path);
}

/* Host lists under allocation failure: every failure is reported, never a list with
 * names missing; with lists in a rule set, rules_finish fails cleanly too. */
static void hostset_oom(void)
{
    /* proves: F-LIST-FORMATS */
    static char text[20000];
    text[0] = '\0';
    for (int i = 0; i < 400; i++) {
        char l[48];
        snprintf(l, sizeof l, "0.0.0.0 h%d.example\n||a%d.example^\n", i, i);
        strcat(text, l);
    }
    long n;
    int clean = 0;
    for (n = 0; n < 200; n++) {
        fail_at = n;
        count = 0;
        hostset *s = hostset_new();
        hs_stats st = { 0 };
        bool ok = s && hostset_add_text(s, text, HSF_AUTO, &st) && hostset_finish(s);
        fail_at = -1;
        if (ok && count <= n) {
            CHECK_EQ(hostset_count(s), 800);
            CHECK(hostset_match(s, "h399.example") && hostset_match(s, "x.a0.example"));
            hostset_free(s);
            break;
        }
        CHECK(!ok || (fprintf(stderr, "  allocation %ld failed but the list was built\n", n), 0));
        clean++;
        hostset_free(s);
    }
    CHECK(n > 5);
    CHECK_EQ(clean, n);
    /* a rule set with lists: resolving the lists can fail too */
    char err[512];
    for (n = 0; n < 100; n++) {
        hostset *s = hostset_new();
        CHECK(s && hostset_add(s, "a.example", HS_EXACT));
        ruleset *rs = rules_new();
        CHECK(rs && rules_add_list(rs, "l", s, err, sizeof err) &&
              rules_add_text(rs, "hostlist l -> deny\n* -> allow\n", "t", err, sizeof err));
        fail_at = n;
        count = 0;
        bool ok = rules_finish(rs, err, sizeof err);
        fail_at = -1;
        if (ok) {
            conn_facts f = { .host = "a.example", .family = AF_INET };
            const rule_t *r = rules_match(rs, &f);
            CHECK(r && r->line == 1);
            rules_free(rs);
            break;
        }
        CHECK(strstr(err, "out of memory") != NULL);
        rules_free(rs);
    }
    CHECK(n >= 1);
}

static void too_many_rules(void)
{
    /* proves: F-RULE-ERRORS */
    char err[512], text[64 * 12 + 32] = "";
    for (int i = 0; i < 64; i++)
        strcat(text, "* -> allow\n");
    ruleset *rs = rules_parse(text, "max", err, sizeof err);
    CHECK(rs != NULL && rules_count(rs) == 64);
    rules_free(rs);
    strcat(text, "* -> allow\n");
    rs = rules_parse(text, "max", err, sizeof err);
    CHECK(rs == NULL);
    CHECK_STR(err, "max:65: more than 64 rules");
    rules_free(rs);
    /* origins: 64 sources accepted, the 65th refused */
    rs = rules_new();
    for (int i = 0; i < 64; i++)
        CHECK(rules_add_text(rs, "", "src", err, sizeof err));
    CHECK(!rules_add_text(rs, "", "src65", err, sizeof err));
    CHECK_STR(err, "src65: more than 64 rule sources");
    rules_free(rs);
}

static void heap_oom(void)
{
    /* proves: F-PROXY-TIMEOUTS */
    theap h = { 0 };
    theap_node n;
    theap_node_init(&n);
    fail_at = 0;
    count = 0;
    CHECK(!theap_set(&h, &n, 5));          /* growing fails: an error, and the node is not in the heap */
    fail_at = -1;
    CHECK_EQ(n.idx, THEAP_NONE);
    CHECK(theap_top(&h) == NULL);
    CHECK(theap_set(&h, &n, 5));
    CHECK(theap_top(&h) == &n);
    theap_free(&h);
}

static void account_oom(void)
{
    /* proves: F-ACCOUNT */
    for (long n = 0; n < 3; n++) {               /* two tables: allocation 0, 1, then none fails */
        fail_at = n;
        count = 0;
        bool ok = account_init(64, true);
        fail_at = -1;
        CHECK(ok == (count <= n) || (fprintf(stderr, "  account_init with allocation %ld failing: %d\n", n, ok), 0));
        CHECK(account_enabled() == ok);
        account_free();
    }
}

static void sbuf_oom(void)
{
    /* proves: F-ADMIN */
    sbuf b;
    sbuf_init(&b, 1 << 20);
    fail_at = 0;
    count = 0;
    sbuf_add(&b, "abc", 3);                       /* the first allocation fails */
    fail_at = -1;
    CHECK(b.failed && b.len == 0);
    sbuf_add(&b, "abc", 3);                       /* and stays failed */
    CHECK(b.failed && b.len == 0);
    sbuf_free(&b);
    sbuf_init(&b, 1 << 20);
    sbuf_add(&b, "abc", 3);
    fail_at = 0;
    count = 0;
    char big[2000];
    memset(big, 'z', sizeof big);
    sbuf_add(&b, big, sizeof big);                /* growing fails: what was there stays */
    fail_at = -1;
    CHECK(b.failed && b.len == 3 && !strcmp(b.p, "abc"));
    sbuf_free(&b);
}

/* Building an answer while allocations fail: either it says it failed, or it is complete. */
static void answers_oom(void)
{
    /* proves: F-METRICS F-CTL */
    account_init(8, true);
    account_add("a.example", "10.0.0.1", 5, 6, false);
    account_add("b.example", "10.0.0.2", 1, 1, true);
    int ok_runs = 0, clean = 0;
    for (long n = 0; n < 40; n++) {
        sbuf b;
        sbuf_init(&b, 1 << 20);
        fail_at = n;
        count = 0;
        metrics_json(&b, 5);
        fail_at = -1;
        if (!b.failed) {
            CHECK((b.p && strstr(b.p, "\"host\":\"a.example\"") && strstr(b.p, "\"client\":\"10.0.0.2\"") &&
                   strstr(b.p, "\"account_pushes\"")) || (fprintf(stderr, "  allocation %ld: incomplete JSON\n", n), 0));
            ok_runs++;
        } else {
            clean++;
        }
        sbuf_free(&b);
        if (count <= n)
            break;
    }
    CHECK(ok_runs == 1 && clean > 0);
    for (long n = 0, done = 0; n < 40 && !done; n++) {
        sbuf b;
        sbuf_init(&b, 1 << 20);
        fail_at = n;
        count = 0;
        bool ok = admin_command("top", &b);
        fail_at = -1;
        CHECK((ok ? strstr(b.p, "a.example") && strstr(b.p, "b.example")
                  : !strcmp(b.p ? b.p : "", "the answer is too large or out of memory") || b.failed) ||
              (fprintf(stderr, "  allocation %ld: top %s '%s'\n", n, ok ? "ok" : "failed", b.p ? b.p : ""), 0));
        done = count <= n;
        sbuf_free(&b);
    }
    account_free();
}

/* The descriptors from a titer before a binary upgrade: taken, or refused when memory runs out. */
static bool any(int fd, const void *arg)
{
    (void)fd;
    (void)arg;
    return true;
}

static void upgrade_oom(void)
{
    char name[] = "titer", err[256];
    char *argv[] = { name, NULL };
    for (fail_at = 0;; fail_at++) {
        int p[2];
        CHECK(pipe(p) == 0);
        char v[32];
        snprintf(v, sizeof v, "%d,%d", p[0], p[1]);
        setenv("TITER_FDS", v, 1);
        count = 0;
        bool ok = upgrade_init(argv, err, sizeof err);
        bool injected = count > fail_at;
        long at = fail_at;
        fail_at = -1;
        int a = upgrade_take(any, NULL), b = upgrade_take(any, NULL);
        CHECK(ok == !injected);
        CHECK(ok ? a == p[0] && b == p[1] : a == -1 && b == -1);
        CHECK(!getenv("TITER_FDS"));
        upgrade_close_rest();
        close(p[0]);
        close(p[1]);
        fail_at = at;
        if (!injected)
            break;
    }
    fail_at = -1;
}

static void put(const char *dir, const char *name, const char *text)
{
    char p[600];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "w");
    CHECK(f && fputs(text, f) >= 0 && fclose(f) == 0);
}

/* A configuration as titer starts with it: titer.conf with relative paths, the users file,
 * rule files with header policies, a list file and a list directory, then the version of
 * live.h. Every failure is reported, never a configuration or rule set with parts missing. */
static void config_oom(void)
{
    /* proves: F-CFG-ERRORS F-RULE-ERRORS */
    char dir[512], conf[600], sub[600], err[512];
    const char *base = getenv("TMPDIR");
    snprintf(dir, sizeof dir, "%s/titer-oom-XXXXXX", base && *base ? base : "/tmp");
    CHECK(mkdtemp(dir) != NULL);
    snprintf(sub, sizeof sub, "%s/lists", dir);
    CHECK(mkdir(sub, 0700) == 0);
    put(dir, "titer.conf", "listen 127.0.0.1:3910 proxy\nproxy_users users\nrules r1\nrules r2\n"
                           "list one one.txt\nlist many lists format plain\n");
    put(dir, "users", "alice:secret\nbob:other\n");
    put(dir, "r1", "hostlist one -> deny\nproto http host a.example -> header anonymous header remove X-A,x-b-* "
                   "header set DNT=1 header set X-C=d response remove Server,X-Powered-By\n");
    put(dir, "r2", "hostlist many -> deny\n* -> allow\n");
    put(dir, "one.txt", "0.0.0.0 ads.example\n||track.example^\n");
    put(sub, "a", "x.example\ny.example\n");
    put(sub, "b", "z.example\n");
    snprintf(conf, sizeof conf, "%s/titer.conf", dir);
    log_set_level(LOG_WARN);                /* not a line per list and run */
    long n;
    int clean = 0;
    for (n = 0; n < 1000; n++) {
        config *c = malloc(sizeof *c);
        CHECK(c != NULL);
        fail_at = n;
        count = 0;
        bool ok = config_load(conf, c, err, sizeof err);
        ruleset *rs = ok ? sources_build(c, err, sizeof err) : NULL;
        const config *lc = rs ? live_new(c, err, sizeof err) : NULL;
        fail_at = -1;
        if (lc) {
            CHECK(count <= n || (fprintf(stderr, "  allocation %ld failed but the configuration was built\n", n), 0));
            CHECK_EQ(rules_count(rs), 4);
            CHECK_EQ(rules_list_names(rs), 5);
            conn_facts f = { .host = "y.example", .family = AF_INET };
            const rule_t *r = rules_match(rs, &f);
            CHECK(r && r->line == 1 && r->verdict == V_DENY);
            char d[1024] = "";
            f.host = "a.example";
            f.proto = P_HTTP;
            r = rules_match(rs, &f);
            CHECK(r != NULL);
            if (r)
                rule_describe_actions(r, d, sizeof d);
            CHECK(strstr(d, "header set DNT=1 header set X-C=d response remove server,x-powered-by") != NULL ||
                  (fprintf(stderr, "  allocation %ld: '%s'\n", n, d), 0));
            CHECK(px_users_check(live_users(lc), "bob", "other"));
            live_release(lc);
            rules_free(rs);
            free(c);
            break;
        }
        if (strstr(err, "out of memory"))
            clean++;
        else
            fprintf(stderr, "  allocation %ld failed: unexpected error '%s'\n", n, err);
        rules_free(rs);
        free(c);
    }
    CHECK(n > 20);
    CHECK_EQ(clean, n);
    char cmd[600];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", dir);
    CHECK(system(cmd) == 0);
}

int main(void)
{
    /* where the compiler emulates thread-local storage (OpenBSD), a thread's copy of a _Thread_local is allocated
     * by the runtime at its first use, through the wrapped malloc, and a failure there aborts: the variables of the
     * rules are used once before any failure is injected (a real program has them from its first rule set) */
    {
        char err[512];
        ruleset *rs = rules_parse(TEXT, "warm", err, sizeof err);
        CHECK(rs != NULL);
        if (rs) rules_free(rs);
    }
    answers_oom();
    sbuf_oom();
    account_oom();
    heap_oom();
    rules_oom();
    file_oom();
    hostset_oom();
    too_many_rules();
    if (FEAT_upgrade)
        upgrade_oom();
    config_oom();
    return T_DONE();
}
