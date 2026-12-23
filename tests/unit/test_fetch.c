/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Network sources (fetch.c), the parts without a network: source URLs, RESP2 commands and
 * replies (redis.io/docs/reference/protocol-spec), and HTTP/1.1 response heads (RFC 9112),
 * each checked against byte strings written from those specifications; replies read in pieces
 * (resp_scan_feed) against a whole-buffer reader. Then fetches from a scripted server on
 * 127.0.0.1, also one that trickles its reply past the deadline of a whole fetch.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "feature.h"
#include "t.h"
#include "config.h"
#include "classify.h"
#include "fetch.h"
#include "util.h"

/* the address of the test's "Redis" server named by a name: 127.0.0.2 where the whole of 127/8 is this
 * machine's (Linux); OpenBSD's lo0 has 127.0.0.1 alone */
#ifdef __linux__
#define LAB_LO "127.0.0.2"
#define LAB_LO_LAST 2
#else
#define LAB_LO "127.0.0.1"
#define LAB_LO_LAST 1
#endif

static char err[256];

#define FETCH_MAX_TEST (1u << 28)

static void urls(void)
{
    /* proves: F-SRC-URL */
    src_url u;
    CHECK(src_url_parse("/etc/titer/rules.conf", &u, err, sizeof err) && u.kind == SRC_FILE);
    CHECK(src_url_parse("rules.conf", &u, err, sizeof err) && u.kind == SRC_FILE);
    CHECK(src_url_parse("redis://10.0.0.5/titer:rules", &u, err, sizeof err));
    CHECK(u.kind == SRC_REDIS && !strcmp(u.host, "10.0.0.5") && u.port == 6379 && u.db == 0 && !strcmp(u.key, "titer:rules"));
    CHECK(!u.user[0] && !u.pass[0]);
    CHECK(src_url_parse("redis://:s3cret@redis.internal:6380/2/fleet/rules", &u, err, sizeof err));
    CHECK(!strcmp(u.host, "redis.internal") && u.port == 6380 && u.db == 2 && !strcmp(u.key, "fleet/rules"));
    CHECK(!u.user[0] && !strcmp(u.pass, "s3cret"));
    CHECK(src_url_parse("redis://titer:pw@[2001:db8::5]:7000/{lists}:ads", &u, err, sizeof err));
    CHECK(!strcmp(u.host, "2001:db8::5") && u.port == 7000 && !strcmp(u.user, "titer") && !strcmp(u.key, "{lists}:ads"));
    char nm[200];
    CHECK(src_url_parse("redis://h/k", &u, err, sizeof err));
    src_url_name(&u, nm, sizeof nm);
    CHECK_STR(nm, "redis://h:6379/k");
    CHECK(src_url_parse("riak://10.0.0.7/titer/rules", &u, err, sizeof err));
    CHECK(u.kind == SRC_RIAK && u.port == 8098 && !strcmp(u.key, "/buckets/titer/keys/rules"));
    CHECK(src_url_parse("riak://riak1:8099/types/conf/buckets/titer/keys/rules.v2", &u, err, sizeof err));
    CHECK(u.port == 8099 && !strcmp(u.key, "/types/conf/buckets/titer/keys/rules.v2"));
    static const struct { const char *u, *e; } BADS[] = {
        { "redis://", "expected a path" }, { "redis://h", "expected a path" }, { "redis://h/", "key" },
        { "redis://h:0/k", "port" }, { "redis://h:65536/k", "port" }, { "redis://h:x/k", "port" },
        { "redis://user@h/k", "credentials" }, { "redis://u:@h/k", "password" },
        { "redis://[::1/k", "IPv6" }, { "redis://[nothex]:1/k", "IPv6" }, { "redis://h!/k", "host" },
        { "redis://h/x/k", "database" }, { "redis://h/1/", "key" }, { "redis://h/k k", "key" },
        { "riak://h/b", "expected /BUCKET/KEY" }, { "riak://h/b/k/x", "expected /BUCKET/KEY" },
        { "riak://h/b/", "trailing" }, { "riak://h//k", "empty" }, { "riak://h/b%20/k", "letters" },
        { "riak://h/types/t/buckets/b/k/x", "expected" },
        { "redis:///k", "missing or too long host" }, { "redis://h/k@x", "key" },  /* '@' after the host: not credentials */
        { "riak://h!/b/k", "host" }, { "riak:///b/k", "missing or too long host" },
    };
    for (size_t i = 0; i < sizeof BADS / sizeof BADS[0]; i++) {
        bool ok = src_url_parse(BADS[i].u, &u, err, sizeof err);
        CHECK((!ok && strstr(err, BADS[i].e)) || (fprintf(stderr, "  '%s': %s '%s'\n", BADS[i].u, ok ? "accepted" : "error",
                                                           ok ? "" : err), 0));
    }
    /* the host part has room for 299 characters; 300 and more are refused before copying */
    char lu[600];
    for (int hl = 299; hl <= 400; hl += hl == 299 ? 1 : 100) {
        int k = snprintf(lu, sizeof lu, "redis://");
        memset(lu + k, 'a', (size_t)hl);
        snprintf(lu + k + hl, sizeof lu - (size_t)(k + hl), "/k");
        bool ok = src_url_parse(lu, &u, err, sizeof err);
        CHECK((!ok && strstr(err, hl == 299 ? "host longer than 255" : "missing or too long host")) ||
              (fprintf(stderr, "  host of %d: '%s'\n", hl, ok ? "accepted" : err), 0));
    }
}

/* a file of mode m holding text, in dir */
static void put_file(const char *path, const char *text, mode_t m)
{
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    if (!f)
        return;
    fputs(text, f);
    fclose(f);
    chmod(path, m);
}

/* the AUTH command resp_auth makes for u, as text ("" for none) */
static const char *auth_of(const src_url *u)
{
    static char b[512];
    size_t n = resp_auth(b, sizeof b - 1, u);
    b[n] = '\0';
    return b;
}

static void pwfile_urls(void)
{
    /* proves: F-REDIS-PWFILE */
    src_url u;
    char pf[CFG_PATH_MAX];
    CHECK(src_url_parse("redis://titer@10.0.0.5/0/titer:msg?password_file=/etc/titer/redis.pw", &u, err, sizeof err));
    CHECK(u.kind == SRC_REDIS && !strcmp(u.user, "titer") && !u.pass[0] && !strcmp(u.pwfile, "/etc/titer/redis.pw") &&
          !strcmp(u.key, "titer:msg") && u.db == 0 && !strcmp(u.host, "10.0.0.5"));
    CHECK(src_url_parse("redis://h:7000/2/k?password_file=/p.pw", &u, err, sizeof err) && !u.user[0] && !u.pass[0] &&
          !strcmp(u.pwfile, "/p.pw") && u.port == 7000 && u.db == 2 && !strcmp(u.key, "k"));
    CHECK(src_url_parse("redis://:pw?x@h/k", &u, err, sizeof err) && !strcmp(u.pass, "pw?x") && !u.pwfile[0]);
    CHECK(src_url_parse("redis://h/k", &u, err, sizeof err) && !u.pwfile[0]);
    CHECK(src_url_pwfile("redis://titer@h/k?password_file=/a/b.pw", pf) && !strcmp(pf, "/a/b.pw"));
    CHECK(src_url_pwfile("redis://h/k?maxlen=5&password_file=/a/c", pf) && !strcmp(pf, "/a/c"));
    char key[CFG_PWKEY_MAX];                    /* where the password goes: scheme, user, host, port, file */
    unsigned kf;
    CHECK(src_url_pwkey("redis://titer@RedisHost/2/k?password_file=/a/b", key, &kf) == 1 && kf == FETCH_PWKEY_NAME &&
          !strcmp(key, "redis://titer@redishost:6379?password_file=/a/b"));
    CHECK(src_url_pwkey("redis://10.0.0.5:6380/k?maxlen=5&password_file=/a/c", key, &kf) == 1 && kf == 0 &&
          !strcmp(key, "redis://@10.0.0.5:6380?password_file=/a/c"));
    CHECK(src_url_pwkey("redis://u@[::1]:7000/k?password_file=/a/c", key, &kf) == 1 && kf == 0 &&
          !strcmp(key, "redis://u@[::1]:7000?password_file=/a/c"));
    CHECK(src_url_pwkey("redis://u:p@h/k", key, &kf) == 0 && src_url_pwkey("/etc/titer/rules.conf", key, &kf) == 0);
    /* a URL not read whole has no key (never one cut short, which could equal another's): -1 */
    CHECK(src_url_pwkey("redis://h:99999/k?password_file=/a/c", key, &kf) == -1 && !key[0] && !kf);
    CHECK(src_url_pwkey("redis://u:@h/k?password_file=/a/c", key, &kf) == -1 && !key[0]);
    {                                           /* the longest key there is fits whole */
        char url[2048], pfl[CFG_PATH_MAX], usr[64], hst[256];
        memset(usr, 'u', 63), usr[63] = '\0';
        memset(hst, 'h', 253), hst[253] = '\0';
        pfl[0] = '/', memset(pfl + 1, 'p', CFG_PATH_MAX - 2), pfl[CFG_PATH_MAX - 1] = '\0';
        snprintf(url, sizeof url, "redis://%s@%s:65535/k?password_file=%s", usr, hst, pfl);
        CHECK(src_url_pwkey(url, key, &kf) == 1 && strlen(key) == 9 + 63 + 1 + 253 + 6 + 15 + CFG_PATH_MAX - 1 - 1 &&
              !strcmp(key + strlen(key) - 4, "pppp"));
    }
    CHECK(!src_url_pwfile("redis://h/k", pf) && !src_url_pwfile("riak://h/b/k?password_file=/x", pf) &&
          !src_url_pwfile("/etc/rules?password_file=/x", pf));
    CHECK(!src_url_pwfile("redis://:p@q?password_file=x@h/k", pf));
    CHECK(src_url_parse("redis://:p@q?z@h/k", &u, err, sizeof err) && !strcmp(u.pass, "p@q?z"));
    CHECK(!src_url_pwfile("redis://:p?password_file=x@h/k", pf));                /* inside an inline password */
    CHECK(src_url_parse("redis://:p?password_file=x@h/k", &u, err, sizeof err) && !strcmp(u.pass, "p?password_file=x") &&
          !u.pwfile[0]);
    static const struct { const char *u, *e; } BADS[] = {
        { "redis://:pw@h/k?password_file=/p", "together" },
        { "redis://u:pw@h/k?password_file=/p", "together" },
        { "redis://u@h/k", "credentials" },
        { "redis://@h/k?password_file=/p", "empty user" },
        { "redis://h/k?password_file=p", "absolute path" },
        { "redis://h/k?password_file=", "absolute path" },
        { "redis://h/k?password_file=/a b", "absolute path" },
        { "redis://h/k?password_file=/a%20b", "absolute path" },
        { "redis://h/k?password_file=/a&password_file=/b", "twice" },
        { "redis://h/k?password_file=/a&", "trailing" },
        { "redis://h/k?", "empty query" },
        { "redis://h/k?maxlen=5", "unknown parameter" },
        { "redis://h/k?pass=x", "unknown parameter" },
        { "redis://h?password_file=/p", "expected a path" },
        { "redis://h/?password_file=/p", "key" },
    };
    for (size_t i = 0; i < sizeof BADS / sizeof BADS[0]; i++) {
        bool ok = src_url_parse(BADS[i].u, &u, err, sizeof err);
        CHECK((!ok && strstr(err, BADS[i].e)) || (fprintf(stderr, "  '%s': %s '%s'\n", BADS[i].u, ok ? "accepted" : "error",
                                                           ok ? "" : err), 0));
    }

    /* the files: read, checked, used by AUTH, read again, a failed reading changes nothing */
    char dir[] = "/tmp/titer-pwfile-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char p[2][CFG_PATH_MAX];
    snprintf(p[0], sizeof p[0], "%s/a.pw", dir);
    snprintf(p[1], sizeof p[1], "%s/b.pw", dir);
    put_file(p[0], "first-secret\n", 0600);
    put_file(p[1], "other\r\n", 0400);
    char url[400];
    snprintf(url, sizeof url, "redis://titer@h/k?password_file=%s", p[0]);
    CHECK(src_url_parse(url, &u, err, sizeof err));
    CHECK_STR(auth_of(&u), "");                                         /* not read yet: no AUTH */
    CHECK(fetch_dial(&u, 100, 0, err, sizeof err) < 0 && strstr(err, "not read"));
    CHECK(fetch_pwfiles_load((const char (*)[CFG_PATH_MAX])p, 2, getuid(), err, sizeof err));
    CHECK_STR(auth_of(&u), "*3\r\n$4\r\nAUTH\r\n$5\r\ntiter\r\n$12\r\nfirst-secret\r\n");
    src_url v;
    snprintf(url, sizeof url, "redis://h/k?password_file=%s", p[1]);
    CHECK(src_url_parse(url, &v, err, sizeof err));
    CHECK_STR(auth_of(&v), "*2\r\n$4\r\nAUTH\r\n$5\r\nother\r\n");      /* CRLF taken off, no user: AUTH PASSWORD */
    put_file(p[0], "second-secret", 0600);                              /* changed: used after the next reading */
    CHECK_STR(auth_of(&u), "*3\r\n$4\r\nAUTH\r\n$5\r\ntiter\r\n$12\r\nfirst-secret\r\n");
    CHECK(fetch_pwfiles_load((const char (*)[CFG_PATH_MAX])p, 1, getuid(), err, sizeof err));
    CHECK_STR(auth_of(&u), "*3\r\n$4\r\nAUTH\r\n$5\r\ntiter\r\n$13\r\nsecond-secret\r\n");
    CHECK_STR(auth_of(&v), "*2\r\n$4\r\nAUTH\r\n$5\r\nother\r\n");      /* an older reading's file stays known */
    static const struct { const char *text; mode_t m; const char *e; } REFUSED[] = {
        { "third\n", 0644, "readable or writable by others" },
        { "third\n", 0620, "readable or writable by others" },
        { "two\nlines\n", 0600, "one line" },
        { "\n", 0600, "one line" },
        { "", 0600, "one line" },
        { "a\r\rb\n", 0600, "one line" },
    };
    for (size_t i = 0; i < sizeof REFUSED / sizeof REFUSED[0]; i++) {
        put_file(p[0], REFUSED[i].text, REFUSED[i].m);
        bool ok = fetch_pwfiles_load((const char (*)[CFG_PATH_MAX])p, 1, getuid(), err, sizeof err);
        CHECK((!ok && strstr(err, REFUSED[i].e) && strstr(err, p[0]) && !strstr(err, "third") && !strstr(err, "lines")) ||
              (fprintf(stderr, "  file %zu: %s '%s'\n", i, ok ? "accepted" : "error", ok ? "" : err), 0));
        CHECK_STR(auth_of(&u), "*3\r\n$4\r\nAUTH\r\n$5\r\ntiter\r\n$13\r\nsecond-secret\r\n");   /* the old one kept */
    }
    char longpw[200];
    memset(longpw, 'x', 128);
    str_copy(longpw + 128, "\n");                                          /* 128 bytes and the line break */
    put_file(p[0], longpw, 0600);
    CHECK(!fetch_pwfiles_load((const char (*)[CFG_PATH_MAX])p, 1, getuid(), err, sizeof err) && strstr(err, "limit"));
    longpw[127] = '\n';
    longpw[128] = '\0';                                                  /* 127 bytes: the longest */
    put_file(p[0], longpw, 0600);
    CHECK(fetch_pwfiles_load((const char (*)[CFG_PATH_MAX])p, 1, getuid(), err, sizeof err));
    CHECK(strstr(auth_of(&u), "$127\r\nxxx") != NULL);
    unlink(p[0]);
    CHECK(!fetch_pwfiles_load((const char (*)[CFG_PATH_MAX])p, 1, getuid(), err, sizeof err) &&
          strstr(err, "No such file"));
    CHECK(symlink(p[1], p[0]) == 0);                                     /* a link is not followed */
    CHECK(!fetch_pwfiles_load((const char (*)[CFG_PATH_MAX])p, 1, getuid(), err, sizeof err));
    unlink(p[0]);
    unlink(p[1]);
    rmdir(dir);
}

static void resp(void)
{
    /* proves: F-SRC-REDIS */
    char b[256];
    const char *a[] = { "SMEMBERS", "titer:ads" };
    size_t n = resp_command(b, sizeof b, 2, a);
    CHECK(n == strlen("*2\r\n$8\r\nSMEMBERS\r\n$9\r\ntiter:ads\r\n") && !memcmp(b, "*2\r\n$8\r\nSMEMBERS\r\n$9\r\ntiter:ads\r\n", n));
    CHECK_EQ(resp_command(b, n - 1, 2, a), 0);               /* one byte short */
    CHECK_EQ(resp_command(b, n, 2, a), n);
    const char *e[] = { "" };
    CHECK(resp_command(b, sizeof b, 1, e) == 10 && !memcmp(b, "*1\r\n$0\r\n\r\n", 10));

    static const struct { const char *s; size_t len; } OK[] = {
        { "+OK\r\n", 5 }, { "-ERR wrong\r\n", 12 }, { ":42\r\n", 5 }, { ":-7\r\n", 5 }, { "$5\r\nhello\r\n", 11 },
        { "$0\r\n\r\n", 6 }, { "$-1\r\n", 5 }, { "*-1\r\n", 5 }, { "*0\r\n", 4 },
        { "*2\r\n$1\r\na\r\n$2\r\nbc\r\n", 19 }, { "*2\r\n*1\r\n:1\r\n+x\r\n", 16 }, { "+\r\n", 3 },
    };
    for (size_t i = 0; i < sizeof OK / sizeof OK[0]; i++) {
        const uint8_t *s = (const uint8_t *)OK[i].s;
        CHECK((resp_reply_len(s, OK[i].len, 1000) == (long)OK[i].len) ||
              (fprintf(stderr, "  reply %zu: %ld\n", i, resp_reply_len(s, OK[i].len, 1000)), 0));
        for (size_t k = 0; k < OK[i].len; k++)              /* every proper prefix needs more */
            CHECK(resp_reply_len(s, k, 1000) == RESP_MORE ||
                  (fprintf(stderr, "  reply %zu prefix %zu: %ld\n", i, k, resp_reply_len(s, k, 1000)), 0));
        CHECK_EQ(resp_reply_len(s, OK[i].len + 3, 1000), (long)OK[i].len);   /* bytes after it do not count */
    }
    static const char *const BAD[] = { "?x\r\n", "$5\r\nhelloXY", "$-2\r\n", "$x\r\n", ":1x\r\n", ":\r\n",
                                       "*-2\r\n", "$3\nabc\r\n", "+O\rK\r\n", "*1\r\n?\r\n", "$1001\r\n" };
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++)
        CHECK(resp_reply_len((const uint8_t *)BAD[i], strlen(BAD[i]), 1000) == RESP_BAD ||
              (fprintf(stderr, "  bad %zu accepted\n", i), 0));
    CHECK_EQ(resp_reply_len((const uint8_t *)"*1001\r\n", 7, 1000), RESP_BAD);   /* too many elements */
    const char *deep = "*1\r\n*1\r\n*1\r\n*1\r\n:1\r\n";
    CHECK_EQ(resp_reply_len((const uint8_t *)deep, strlen(deep), 1000), (long)strlen(deep));     /* 4 levels */
    const char *deeper = "*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n:1\r\n";
    CHECK_EQ(resp_reply_len((const uint8_t *)deeper, strlen(deeper), 1000), RESP_BAD);           /* 5 */
    static char longline[5000];
    memset(longline, 'x', sizeof longline);
    longline[0] = '+';
    CHECK_EQ(resp_reply_len((const uint8_t *)longline, sizeof longline, 1000), RESP_BAD);       /* no CRLF in 4 KiB */
    CHECK_EQ(resp_reply_len((const uint8_t *)longline, 100, 1000), RESP_MORE);

    resp_val v;
    CHECK(resp_parse((const uint8_t *)"$5\r\nhello\r\n", sizeof "$5\r\nhello\r\n" - 1, &v) && v.type == RT_BULK && v.len == 5 && !memcmp(v.str, "hello", 5));
    CHECK(resp_parse((const uint8_t *)"-ERR no\r\n", sizeof "-ERR no\r\n" - 1, &v) && v.type == RT_ERROR && v.len == 6);
    CHECK(resp_parse((const uint8_t *)"$-1\r\n", sizeof "$-1\r\n" - 1, &v) && v.type == RT_NIL);
    CHECK(resp_parse((const uint8_t *)":-12\r\n", sizeof ":-12\r\n" - 1, &v) && v.type == RT_INT && v.num == -12);
    CHECK(resp_parse((const uint8_t *)"*3\r\n", sizeof "*3\r\n" - 1, &v) && v.type == RT_ARRAY && v.num == 3);

    const char *set = "*3\r\n$11\r\nads.example\r\n+.cdn.example\r\n$0\r\n\r\n";
    char *lines = resp_array_lines((const uint8_t *)set, strlen(set));
    CHECK_STR(lines, "ads.example\n.cdn.example\n\n");
    free(lines);
    lines = resp_array_lines((const uint8_t *)"*0\r\n", 4);
    CHECK_STR(lines, "");
    free(lines);
    CHECK(resp_array_lines((const uint8_t *)"*1\r\n$3\r\na\nb\r\n", 13) == NULL);    /* a line break in a member */
    CHECK(resp_array_lines((const uint8_t *)"*1\r\n:1\r\n", 8) == NULL);            /* not a string */
    CHECK(resp_array_lines((const uint8_t *)"$1\r\na\r\n", 7) == NULL);             /* not an array */
}

static void http(void)
{
    /* proves: F-SRC-RIAK */
    http_resp r;
    const char *ok = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nETag: \"6y5Yd\"\r\nContent-Length: 12\r\n\r\nhost a -> x\n";
    size_t hl = strlen(ok) - 12;
    CHECK_EQ(http_resp_head((const uint8_t *)ok, strlen(ok), &r), 1);
    CHECK(r.status == 200 && r.head_len == hl && r.content_length == 12 && !r.chunked && !strcmp(r.etag, "\"6y5Yd\""));
    for (size_t k = 0; k < hl; k++)
        CHECK_EQ(http_resp_head((const uint8_t *)ok, k, &r), 0);
    CHECK_EQ(http_resp_head((const uint8_t *)"HTTP/1.0 304 Not Modified\r\n\r\n", sizeof "HTTP/1.0 304 Not Modified\r\n\r\n" - 1, &r), 1);
    CHECK(r.status == 304 && r.content_length == -1 && !r.etag[0]);
    /* the connection ends after the answer: Connection: close (a token of the list, any case), or HTTP/1.0
     * without keep-alive (RFC 9112 9.3) */
    static const struct { const char *head; bool close; } END[] = {
        { "HTTP/1.1 204 No\r\n\r\n", false }, { "HTTP/1.1 204 No\r\nConnection: close\r\n\r\n", true },
        { "HTTP/1.1 204 No\r\nconnection: Upgrade, CLOSE \r\n\r\n", true },
        { "HTTP/1.1 204 No\r\nConnection: closed\r\n\r\n", false }, { "HTTP/1.0 204 No\r\n\r\n", true },
        { "HTTP/1.0 204 No\r\nConnection: keep-alive\r\n\r\n", false },
        { "HTTP/1.0 204 No\r\nConnection: keep-alive\r\nConnection: close\r\n\r\n", true },
    };
    for (size_t i = 0; i < sizeof END / sizeof END[0]; i++)
        CHECK(http_resp_head((const uint8_t *)END[i].head, strlen(END[i].head), &r) == 1 && r.close == END[i].close);
    const char *ch = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\netag:x\r\n\r\n";
    CHECK(http_resp_head((const uint8_t *)ch, strlen(ch), &r) == 1 && r.chunked && !strcmp(r.etag, "x"));
    static const char *const BAD[] = {
        "HTTP/2 200 OK\r\n\r\n", "HTTP/1.1 2x0 OK\r\n\r\n", "HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
        "HTTP/1.1 200 OK\r\n folded: x\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 1x\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n", "HTTP/1.1 200 OK\nX: y\r\n\r\n",
        "HTTP/1.1 200 OK\r\n: v\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length:\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 1234567890123456\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++)
        CHECK(http_resp_head((const uint8_t *)BAD[i], strlen(BAD[i]), &r) == -1 ||
              (fprintf(stderr, "  bad head %zu accepted\n", i), 0));
    char big[400] = "HTTP/1.1 200 OK\r\nETag: ";
    memset(big + strlen(big), 'e', 128);
    strcat(big, "\r\n\r\n");
    CHECK_EQ(http_resp_head((const uint8_t *)big, strlen(big), &r), -1);      /* an ETag longer than 127 */
    static char huge[17000];
    memcpy(huge, "HTTP/1.1 200 OK\r\n", 17);
    memset(huge + 17, 'h', sizeof huge - 17);
    CHECK_EQ(http_resp_head((const uint8_t *)huge, sizeof huge, &r), -1);    /* no end of head in 16 KiB */
    CHECK_EQ(http_resp_head((const uint8_t *)huge, 1000, &r), 0);
}

/* Every byte value in a host name and in a key: exactly the documented characters pass. */
static void url_bytes(void)
{
    /* proves: F-SRC-URL */
    src_url u;
    int host_ok = 0, key_ok = 0, riak_ok = 0;
    for (int ch = 1; ch < 256; ch++) {
        char url[64];
        snprintf(url, sizeof url, "redis://h%cx/k", ch);
        bool want_h = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                      ch == '.' || ch == '-' || ch == '_';
        bool got = ch != '/' && ch != ':' && ch != '@' && ch != '[' && src_url_parse(url, &u, err, sizeof err);
        if (ch != '/' && ch != ':' && ch != '@' && ch != '[')
            host_ok += got == want_h;
        else
            host_ok++;
        snprintf(url, sizeof url, "redis://h/k%c", ch);
        bool want_k = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                      (ch && strchr(":._-{}", ch));
        key_ok += ch == '/' || src_url_parse(url, &u, err, sizeof err) == want_k;   /* "k/": k would be a database */
        snprintf(url, sizeof url, "riak://h/b%c/k", ch);
        bool want_r = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                      (ch && strchr("._-~", ch));
        riak_ok += ch == '/' || src_url_parse(url, &u, err, sizeof err) == want_r;
    }
    CHECK_EQ(host_ok, 255);
    CHECK_EQ(key_ok, 255);
    CHECK_EQ(riak_ok, 255);
    /* lengths at their limits */
    char url[1200], part[600];
    memset(part, 'u', sizeof part);
    part[63] = '\0';
    snprintf(url, sizeof url, "redis://%s:pw@h/k", part);
    CHECK(src_url_parse(url, &u, err, sizeof err) && strlen(u.user) == 63);                 /* user 63 */
    part[63] = 'u';
    part[64] = '\0';
    snprintf(url, sizeof url, "redis://%s:pw@h/k", part);
    CHECK(!src_url_parse(url, &u, err, sizeof err));                                         /* 64 */
    memset(part, 'p', sizeof part);
    part[127] = '\0';
    snprintf(url, sizeof url, "redis://:%s@h/k", part);
    CHECK(src_url_parse(url, &u, err, sizeof err) && strlen(u.pass) == 127);                 /* password 127 */
    part[127] = 'p';
    part[128] = '\0';
    snprintf(url, sizeof url, "redis://:%s@h/k", part);
    CHECK(!src_url_parse(url, &u, err, sizeof err));                                         /* 128 */
    memset(part, 'k', sizeof part);
    part[511] = '\0';
    snprintf(url, sizeof url, "redis://h/%s", part);
    CHECK(src_url_parse(url, &u, err, sizeof err) && strlen(u.key) == 511);                  /* key 511 */
    part[511] = 'k';
    part[512] = '\0';
    snprintf(url, sizeof url, "redis://h/%s", part);
    CHECK(!src_url_parse(url, &u, err, sizeof err));
    memset(part, 'h', sizeof part);
    part[255] = '\0';
    snprintf(url, sizeof url, "redis://%s/k", part);
    CHECK(src_url_parse(url, &u, err, sizeof err) && strlen(u.host) == 255);                 /* host 255 */
    part[255] = 'h';
    part[256] = '\0';
    snprintf(url, sizeof url, "redis://%s/k", part);
    CHECK(!src_url_parse(url, &u, err, sizeof err) && strstr(err, "longer than 255"));        /* 256 */
    part[256] = 'h';
    part[299] = '\0';
    snprintf(url, sizeof url, "redis://%s/k", part);
    CHECK(!src_url_parse(url, &u, err, sizeof err));                                         /* 299: refused too */
    CHECK(src_url_parse("redis://h/1000000/k", &u, err, sizeof err) && u.db == 1000000);
    CHECK(!src_url_parse("redis://h/1000001/k", &u, err, sizeof err));
    CHECK(src_url_parse("redis://h/0/k", &u, err, sizeof err) && u.db == 0 && !strcmp(u.key, "k"));
    CHECK(!src_url_parse("redis://h/1234567890123456/k", &u, err, sizeof err));            /* db: 15 digits */
    CHECK(src_url_parse("redis://h/a@b", &u, err, sizeof err) == false);                     /* '@' after the path */
    CHECK(src_url_parse("redis://h@x/k", &u, err, sizeof err) == false);                     /* no ':' in credentials */
    memset(part, 'b', sizeof part);
    part[127] = '\0';
    snprintf(url, sizeof url, "riak://h/%s/k", part);
    CHECK(src_url_parse(url, &u, err, sizeof err));                                          /* bucket 127 */
    part[127] = 'b';
    part[128] = '\0';
    snprintf(url, sizeof url, "riak://h/%s/k", part);
    CHECK(!src_url_parse(url, &u, err, sizeof err));
    CHECK(!src_url_parse("riak://h/a/b/c/d/e/f/g", &u, err, sizeof err));                    /* more than 6 segments */
    /* the typed form with segments past the key: refused, not cut to the first six (another object) */
    CHECK(!src_url_parse("riak://h/types/t/buckets/b/keys/k/extra", &u, err, sizeof err) && strstr(err, "expected"));
    CHECK(!src_url_parse("riak://h/types/t/buckets/b/keys/k/extra/more", &u, err, sizeof err) && strstr(err, "expected"));
    CHECK(!src_url_parse("riak://h/types/t/buckets/b/keys/k/", &u, err, sizeof err) && strstr(err, "trailing"));
    CHECK(src_url_parse("riak://h/types/t/buckets/b/keys/k", &u, err, sizeof err) &&
          !strcmp(u.key, "/types/t/buckets/b/keys/k"));
    char name[700];
    src_url_parse("redis://:pw@h:7/3/k", &u, err, sizeof err);
    src_url_name(&u, name, sizeof name);
    CHECK_STR(name, "redis://h:7/3/k");
    src_url_parse("redis://:pw@[::1]/k", &u, err, sizeof err);
    src_url_name(&u, name, sizeof name);
    CHECK_STR(name, "redis://[::1]:6379/k");
    /* a password with '@': the credentials end at the last '@' before the path, and no part of
     * the password reaches the name (nor the messages that use it) */
    CHECK(src_url_parse("redis://u:S3cr@tP@ss@h:7/k", &u, err, sizeof err));
    CHECK_STR(u.user, "u");
    CHECK_STR(u.pass, "S3cr@tP@ss");
    CHECK_STR(u.host, "h");
    src_url_name(&u, name, sizeof name);
    CHECK_STR(name, "redis://h:7/k");
    CHECK(!src_url_parse("redis://u:S3cr@tP@ss@h!/k", &u, err, sizeof err) && strstr(err, "'h!'") && !strstr(err, "tP"));
    /* an '@' where no credentials end (an http URL takes none, a Redis password with a '/'): the host, the port,
     * the database and the query parameters are not quoted, as they may be part of the password. A riak URL with
     * credentials is refused before any of its text is quoted. */
    CHECK(!src_url_parse("riak://admin:S3cretPW@10.0.0.1/b/k", &u, err, sizeof err) && strstr(err, "port") &&
          strstr(err, "not shown") && !strstr(err, "S3cret"));
    CHECK(!http_url_parse("http://sinkuser:S3cretPW@10.0.0.1/p", &u, err, sizeof err) && strstr(err, "port") &&
          !strstr(err, "S3cret"));
    CHECK(!http_url_parse("http://S3cretPW@h/p", &u, err, sizeof err) && strstr(err, "host") && !strstr(err, "S3cret"));
    CHECK(!http_url_parse("http://[u:S3cret@::1]/p", &u, err, sizeof err) && strstr(err, "IPv6") &&
          !strstr(err, "S3cret"));
    CHECK(!src_url_parse("redis://u:ab/S3cretPW@h/0/k", &u, err, sizeof err) && strstr(err, "port") &&
          !strstr(err, "'ab'"));
    CHECK(!src_url_parse("redis://u:12/ab/S3cret@h/0/k", &u, err, sizeof err) && strstr(err, "database") &&
          !strstr(err, "'ab'"));
    CHECK(!src_url_parse("redis://u:12/ab@h/0/k", &u, err, sizeof err) && strstr(err, "database") &&
          !strstr(err, "'ab"));
    CHECK(!src_url_parse("redis://u:a/b?cd&S3cret@h/k", &u, err, sizeof err) && strstr(err, "parameter") &&
          !strstr(err, "'cd'"));
    /* without an '@' they are */
    CHECK(!src_url_parse("riak://h:99x/b/k", &u, err, sizeof err) && strstr(err, "'99x'"));
    CHECK(!src_url_parse("redis://h/x/k", &u, err, sizeof err) && strstr(err, "'x'"));
    CHECK(!src_url_parse("redis://h/k?zz", &u, err, sizeof err) && strstr(err, "'zz'"));
    /* an HTTP URL is named without its query, which may hold a token */
    CHECK(http_url_parse("http://c.example:8080/in?token=t0k3n&x=1", &u, err, sizeof err));
    src_url_name(&u, name, sizeof name);
    CHECK_STR(name, "http://c.example:8080/in");
    CHECK_STR(u.key, "/in?token=t0k3n&x=1");
    src_url_parse("riak://h/b/k", &u, err, sizeof err);
    src_url_name(&u, name, sizeof name);
    CHECK_STR(name, "riak://h:8098/buckets/b/keys/k");
    src_url_parse("riak://h/types/t/buckets/b/keys/k", &u, err, sizeof err);
    src_url_name(&u, name, sizeof name);
    CHECK_STR(name, "riak://h:8098/types/t/buckets/b/keys/k");
}

static void resp_edges(void)
{
    /* proves: F-SRC-REDIS */
    char b[64];
    const char *a[] = { "GET", "key" };
    size_t n = resp_command(b, sizeof b, 2, a);
    for (size_t cap = 0; cap <= n + 2; cap++) {                 /* every capacity: all or nothing ... */
        char c[64];
        memset(c, '#', sizeof c);
        size_t got = resp_command(c, cap, 2, a);
        bool inside = true;                                      /* ... and nothing written beyond cap */
        for (size_t j = cap; j < sizeof c; j++)
            inside = inside && c[j] == '#';
        CHECK(((cap < n ? got == 0 : got == n && !memcmp(c, b, n)) && inside) || (fprintf(stderr, "  cap %zu\n", cap), 0));
    }
    for (size_t cap = 0; cap <= 6; cap++) {                      /* no arguments: "*0\r\n" */
        char c[8];
        size_t got = resp_command(c, cap, 0, a);
        CHECK(got == 0 || (got == 4 && !memcmp(c, "*0\r\n", 4)) || (fprintf(stderr, "  argc 0, cap %zu\n", cap), 0));
    }
    /* a line's text may be up to 4095 bytes (its CR within the first 4096 after the type byte) */
    static uint8_t ln[5000];
    memset(ln, 'x', sizeof ln);
    ln[0] = '+';
    ln[1 + 4095] = '\r';
    ln[1 + 4096] = '\n';
    CHECK_EQ(resp_reply_len(ln, 1 + 4095 + 2, 100), 1 + 4095 + 2);
    ln[1 + 4095] = 'x';
    ln[1 + 4096] = '\r';
    ln[1 + 4097] = '\n';
    CHECK_EQ(resp_reply_len(ln, 1 + 4096 + 2, 100), RESP_BAD);
    memset(ln, 'x', sizeof ln);                                 /* no CR yet: wait up to 4095, refuse at 4096 */
    ln[0] = '+';
    CHECK_EQ(resp_reply_len(ln, 1 + 4095, 100), RESP_MORE);
    CHECK_EQ(resp_reply_len(ln, 1 + 4096, 100), RESP_BAD);
    static const struct { const char *s; long want; } E[] = {
        { ":-\r\n", RESP_BAD }, { ":-0\r\n", 5 }, { ":123456789012345678\r\n", 21 },
        { ":1234567890123456789\r\n", RESP_BAD }, { "$100\r\n", RESP_MORE }, { "$101\r\n", RESP_BAD },
        { "*100\r\n", RESP_MORE }, { "*101\r\n", RESP_BAD }, { "$1\r\nab\r\n", RESP_BAD }, { "$1\r\na\rX", RESP_BAD },
        { "$1\r\na\r", RESP_MORE }, { "", RESP_MORE }, { "*1\r\n", RESP_MORE }, { "-\r\n", 3 },
        { ":\r\n", RESP_BAD }, { "$\r\n", RESP_BAD }, { "*\r\n", RESP_BAD }, { "+a\r\r\n", RESP_BAD },
    };
    for (size_t i = 0; i < sizeof E / sizeof E[0]; i++) {
        long got = resp_reply_len((const uint8_t *)E[i].s, strlen(E[i].s), 100);
        CHECK(got == E[i].want || (fprintf(stderr, "  '%s': %ld, want %ld\n", E[i].s, got, E[i].want), 0));
    }
    resp_val v;
    CHECK(!resp_parse((const uint8_t *)"", sizeof "" - 1, &v));
    CHECK(!resp_parse((const uint8_t *)"?x\r\n", sizeof "?x\r\n" - 1, &v));
    CHECK(!resp_parse((const uint8_t *)":x\r\n", sizeof ":x\r\n" - 1, &v));
    CHECK(!resp_parse((const uint8_t *)"$-2\r\n", sizeof "$-2\r\n" - 1, &v));
    CHECK(!resp_parse((const uint8_t *)"*-2\r\n", sizeof "*-2\r\n" - 1, &v));
    CHECK(!resp_parse((const uint8_t *)"$5\r\nab", sizeof "$5\r\nab" - 1, &v));                  /* bulk data not all there */
    CHECK(resp_parse((const uint8_t *)"$2\r\nab", sizeof "$2\r\nab" - 1, &v) && v.len == 2);    /* data there (CRLF checked by the length) */
    CHECK(resp_parse((const uint8_t *)"*-1\r\n", sizeof "*-1\r\n" - 1, &v) && v.type == RT_NIL);
    CHECK(resp_parse((const uint8_t *)"+\r\n", sizeof "+\r\n" - 1, &v) && v.type == RT_SIMPLE && v.len == 0);
    CHECK(!resp_parse((const uint8_t *)"+x\r", sizeof "+x\r" - 1, &v));
    CHECK(!resp_parse((const uint8_t *)"+x\r\n", 3, &v));          /* the LF is beyond n: not looked at */
    /* set members: a nil, a nested array, '\r' or NUL in a member are refused */
    static const char *const NOT[] = { "*1\r\n$-1\r\n", "*1\r\n*0\r\n", "*1\r\n$3\r\na\rb\r\n", "*1\r\n-ERR\r\n", "*1\r\n" };
    for (size_t i = 0; i < sizeof NOT / sizeof NOT[0]; i++)
        CHECK(resp_array_lines((const uint8_t *)NOT[i], strlen(NOT[i])) == NULL || (fprintf(stderr, "  members %zu\n", i), 0));
    CHECK(resp_array_lines((const uint8_t *)"*1\r\n$3\r\na\0b\r\n", 13) == NULL);
    CHECK(resp_array_lines((const uint8_t *)"*1\r\n$3\r\nabc", 11) == NULL);     /* member without its CRLF */
    CHECK(resp_array_lines((const uint8_t *)"+OK\r\n", 5) == NULL);                /* not an array */
    CHECK(resp_array_lines((const uint8_t *)":0\r\n", 4) == NULL);
    char *l = resp_array_lines((const uint8_t *)"*2\r\n+a\r\n$1\r\nb\r\n", 15);
    CHECK_STR(l, "a\nb\n");
    free(l);
    /* pub/sub */
    int kind;
    CHECK(resp_pubsub_next((const uint8_t *)"*3\r\n$9\r\nsubscribe\r\n$1\r\nc\r\n:1\r\n", sizeof "*3\r\n$9\r\nsubscribe\r\n$1\r\nc\r\n:1\r\n" - 1, 100, &kind) == (long)(sizeof "*3\r\n$9\r\nsubscribe\r\n$1\r\nc\r\n:1\r\n" - 1) &&
          kind == PSK_SUBSCRIBED);
    CHECK(resp_pubsub_next((const uint8_t *)"*3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$1\r\nx\r\n", sizeof "*3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$1\r\nx\r\n" - 1, 100, &kind) == (long)(sizeof "*3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$1\r\nx\r\n" - 1) &&
          kind == PSK_MESSAGE);
    CHECK(resp_pubsub_next((const uint8_t *)"*1\r\n+message\r\n", sizeof "*1\r\n+message\r\n" - 1, 100, &kind) == (long)(sizeof "*1\r\n+message\r\n" - 1) && kind == PSK_MESSAGE);
    CHECK(resp_pubsub_next((const uint8_t *)"*1\r\n$8\r\nmessages\r\n", sizeof "*1\r\n$8\r\nmessages\r\n" - 1, 100, &kind) == (long)(sizeof "*1\r\n$8\r\nmessages\r\n" - 1) && kind == PSK_OTHER);
    CHECK(resp_pubsub_next((const uint8_t *)"*1\r\n$6\r\nmessag\r\n", sizeof "*1\r\n$6\r\nmessag\r\n" - 1, 100, &kind) == (long)(sizeof "*1\r\n$6\r\nmessag\r\n" - 1) && kind == PSK_OTHER);
    CHECK(resp_pubsub_next((const uint8_t *)"*1\r\n:7\r\n", sizeof "*1\r\n:7\r\n" - 1, 100, &kind) == (long)(sizeof "*1\r\n:7\r\n" - 1) && kind == PSK_OTHER);
    CHECK(resp_pubsub_next((const uint8_t *)"*0\r\n", sizeof "*0\r\n" - 1, 100, &kind) == (long)(sizeof "*0\r\n" - 1) && kind == PSK_OTHER);
    CHECK(resp_pubsub_next((const uint8_t *)"$10\r\n+message\r\n\r\n", sizeof "$10\r\n+message\r\n\r\n" - 1, 100, &kind) == (long)(sizeof "$10\r\n+message\r\n\r\n" - 1) && kind == PSK_OTHER);   /* a string, not an array */
    CHECK(resp_pubsub_next((const uint8_t *)"+OK\r\n", sizeof "+OK\r\n" - 1, 100, &kind) == (long)(sizeof "+OK\r\n" - 1) && kind == PSK_OTHER);
    CHECK_EQ(resp_pubsub_next((const uint8_t *)"-NOAUTH x\r\n", sizeof "-NOAUTH x\r\n" - 1, 100, &kind), PUBSUB_ERROR);
    CHECK_EQ(resp_pubsub_next((const uint8_t *)"*3\r\n$7\r\nmess", sizeof "*3\r\n$7\r\nmess" - 1, 100, &kind), RESP_MORE);
    CHECK_EQ(resp_pubsub_next((const uint8_t *)"?\r\n", sizeof "?\r\n" - 1, 100, &kind), RESP_BAD);
}

static void http_edges(void)
{
    /* proves: F-SRC-RIAK */
    http_resp r;
    char h[400];
    snprintf(h, sizeof h, "HTTP/1.1 200 OK\r\nETag: %0127d\r\n\r\n", 0);                  /* ETag of 127 */
    CHECK(http_resp_head((const uint8_t *)h, strlen(h), &r) == 1 && strlen(r.etag) == 127);
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 200 OK\r\nContent-Length: 123456789012345\r\n\r\n", sizeof "HTTP/1.1 200 OK\r\nContent-Length: 123456789012345\r\n\r\n" - 1, &r) == 1 &&
          r.content_length == 123456789012345LL);                                         /* 15 digits */
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 200 OK\r\nX: \t a b \t\r\nETag:\t\"e\" \r\n\r\n", sizeof "HTTP/1.1 200 OK\r\nX: \t a b \t\r\nETag:\t\"e\" \r\n\r\n" - 1, &r) == 1 &&
          !strcmp(r.etag, "\"e\""));                                                       /* trimmed, tabs too */
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 200\r\n\r\n", sizeof "HTTP/1.1 200\r\n\r\n" - 1, &r) == 1 && r.status == 200);
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 200xOK\r\n\r\n", sizeof "HTTP/1.1 200xOK\r\n\r\n" - 1, &r) == -1);
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 /00 OK\r\n\r\n", sizeof "HTTP/1.1 /00 OK\r\n\r\n" - 1, &r) == -1);
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 2:0 OK\r\n\r\n", sizeof "HTTP/1.1 2:0 OK\r\n\r\n" - 1, &r) == -1);
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 999 X\r\n\r\n", sizeof "HTTP/1.1 999 X\r\n\r\n" - 1, &r) == 1 && r.status == 999);
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 000 X\r\n\r\n", sizeof "HTTP/1.1 000 X\r\n\r\n" - 1, &r) == 1 && r.status == 0);
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 200 OK\r\nX: y\nZ: w\r\n\r\n", sizeof "HTTP/1.1 200 OK\r\nX: y\nZ: w\r\n\r\n" - 1, &r) == -1);      /* bare LF */
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 200 OK\r\n\r\n\r\n", sizeof "HTTP/1.1 200 OK\r\n\r\n\r\n" - 1, &r) == 1 && r.head_len == 19);
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n\r\n", sizeof "HTTP/1.1 200 OK\r\nTransfer-Encoding: identity\r\n\r\n" - 1, &r) == 1 &&
          r.chunked);                                     /* any transfer coding is not read */
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 200 OK\r\nContent-Lengthy: 5\r\n\r\n", sizeof "HTTP/1.1 200 OK\r\nContent-Lengthy: 5\r\n\r\n" - 1, &r) == 1 &&
          r.content_length == -1);
    CHECK(http_resp_head((const uint8_t *)"HTTX/1.1 200 OK\r\n\r\n", sizeof "HTTX/1.1 200 OK\r\n\r\n" - 1, &r) == -1);
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.2 200 OK\r\n\r\n", sizeof "HTTP/1.2 200 OK\r\n\r\n" - 1, &r) == -1);
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 200 OK\r\nETag:  \r\n\r\n", sizeof "HTTP/1.1 200 OK\r\nETag:  \r\n\r\n" - 1, &r) == 1 &&
          r.etag[0] == '\0');                                   /* a value of blanks only is empty */
    CHECK(http_resp_head((const uint8_t *)"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n", sizeof "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n" - 1, &r) == -1);
    /* the end of the head exactly at the 16 KiB limit, and one byte beyond it */
    static char big[17000];
    size_t pre = 17;
    memcpy(big, "HTTP/1.1 200 OK\r\n", pre);
    memset(big + pre, 'a', sizeof big - pre);
    memcpy(big + pre, "X: ", 3);
    memcpy(big + 16384 - 4, "\r\n\r\n", 4);
    CHECK_EQ(http_resp_head((const uint8_t *)big, 16384, &r), 1);
    memset(big + 16384 - 4, 'a', 4);
    memcpy(big + 16384 - 3, "\r\n\r\n", 4);
    CHECK_EQ(http_resp_head((const uint8_t *)big, 16385, &r), -1);
    memset(big + pre + 3, 'a', sizeof big - pre - 3);         /* 16 KiB and no end yet: refused, not waited for */
    CHECK_EQ(http_resp_head((const uint8_t *)big, 16383, &r), 0);
    CHECK_EQ(http_resp_head((const uint8_t *)big, 16384, &r), -1);
}

static void classifier_answers(void)
{
    /* proves: F-CLASSIFIER */
    struct sockaddr_storage a;
    bool has;
    static const struct { const char *s; bool eof; int rc; bool has; } C[] = {
        { "web\t10.2.0.10\n", false, 1, true }, { "web\t10.2.0.10", false, 0, false }, { "web\t10.2.0.10", true, 1, true },
        { "web\t10.2.0.10\r\n", false, 1, true }, { "web\t10.2.0.10\tmore\n", false, 1, true },
        { "web\t0.0.0.0\n", false, 1, false }, { "web\t::\n", false, 1, false }, { "web\tfd02::10\n", false, 1, true },
        { "web\tnot-an-ip\n", false, 1, false }, { "noTab\n", false, 1, false }, { "\t10.0.0.1\n", false, 1, true },
        { "web\t\n", false, 1, false }, { "", true, -1, false }, { "", false, 0, false },
        { "\n", false, 1, false }, { "\n", true, 1, false },             /* an empty line is an answer */
        { "HTTP/1.0 200 OK\r\n\r\ncat\t10.0.0.1\n", false, 1, true }, { "HTTP/1.0 200 OK\r\n", false, 0, false },
        { "HTTP/1.0 200 OK\r\n", true, -1, false }, { "HTTP/1.0 200 OK\r\n\r\ncat\t10.0.0.1", false, 0, false },
        { "HTTP/1.0 200 OK\r\n\r\n", true, -1, false }, { "HTTP/1.0 200 OK\r\n\r\n", false, 0, false },
        { "HTTP/1.0 200 OK\r\n\r\ncat\t10.0.0.1", true, 1, true },
        { "web\t1111:2222:3333:4444:5555:6666:777.255.255.255\n", false, 1, false },
        { "web\t1111:2222:3333:4444:5555:6666:1.2.3.4\n", false, 1, true },
        { "web\t1111:2222:3333:4444:5555:6666:1.2.3.4x\n", false, 1, false },
        { "web\t1111:2222:3333:4444:5555:6666:1777.255.255.255\n", false, 1, false },   /* 46 characters */
        { "HTTP/1.0 200 OK\r\nX: y\r\n\r\ncat\t10.0.0.1\n", false, 1, true },          /* a head with a field */
        { "HTTP/1.0 200 OK\r\n\r", false, 0, false },          /* the end of the head not all there */
    };
    for (size_t i = 0; i < sizeof C / sizeof C[0]; i++) {
        size_t len = strlen(C[i].s);
        uint8_t *exact = malloc(len ? len : 1);                    /* nothing beyond n can be read unnoticed */
        memcpy(exact, C[i].s, len);
        int rc = classify_answer(exact, len, C[i].eof, &a, &has);
        free(exact);
        CHECK((rc == C[i].rc && (rc <= 0 || has == C[i].has)) ||
              (fprintf(stderr, "  answer %zu: rc %d has %d\n", i, rc, has), 0));
    }
    classify_answer((const uint8_t *)"x\tfd02::10\n", 11, false, &a, &has);
    CHECK(has && a.ss_family == AF_INET6);
}

/* ---- RESP replies in pieces (resp_scan_feed) ----------------------------------- */
/* The reply length the recursive way, reading the whole buffer each time (titer's reader until the
 * scanner): the reference the scanner is checked against. */
static long ref_line(const uint8_t *b, size_t n)
{
    size_t lim = n < 4096 ? n : 4096;
    for (size_t i = 0; i < lim; i++)
        if (b[i] == '\r')
            return i + 1 == n ? -2 : b[i + 1] == '\n' ? (long)i : RESP_BAD;
    return n >= 4096 ? RESP_BAD : -2;
}

static bool ref_int(const uint8_t *b, long len, long long *v)
{
    long i = len > 0 && b[0] == '-';
    if (i >= len || len - i > 18)
        return false;
    long long x = 0;
    for (long k = i; k < len; k++) {
        if (b[k] < '0' || b[k] > '9')
            return false;
        x = x * 10 + (b[k] - '0');
    }
    *v = i ? -x : x;
    return true;
}

static long ref_len(const uint8_t *b, size_t n, size_t max, int depth)
{
    if (n < 1)
        return RESP_MORE;
    long l = ref_line(b + 1, n - 1);
    if (l == -2)
        return RESP_MORE;
    if (l < 0)
        return RESP_BAD;
    long long v;
    switch (b[0]) {
    case '+': case '-':
        return l + 3;
    case ':':
        return ref_int(b + 1, l, &v) ? l + 3 : RESP_BAD;
    case '$':
        if (!ref_int(b + 1, l, &v) || v < -1 || v > (long long)max)
            return RESP_BAD;
        if (v == -1)
            return l + 3;
        if (n < (size_t)l + 3 + (size_t)v + 2)
            return RESP_MORE;
        return b[l + 3 + v] == '\r' && b[l + 3 + v + 1] == '\n' ? l + 3 + (long)v + 2 : RESP_BAD;
    case '*': {
        if (!ref_int(b + 1, l, &v) || v < -1 || v > (long long)max || depth >= 4)
            return RESP_BAD;
        size_t off = (size_t)l + 3;
        for (long long i = 0; i < v; i++) {
            long e = ref_len(b + off, n - off, max, depth + 1);
            if (e <= 0)
                return e;
            off += (size_t)e;
        }
        return (long)off;
    }
    default:
        return RESP_BAD;
    }
}

/* b fed to one scanner byte by byte (b's prefixes, as reads bring them): every answer is the
 * reference's for that prefix, up to the first that is not RESP_MORE; then the whole buffer at once */
static bool scan_matches(const uint8_t *b, size_t n, size_t max)
{
    resp_scan s = { 0 };
    for (size_t k = 0; k <= n; k++) {
        long got = resp_scan_feed(&s, b, k, max), want = ref_len(b, k, max, 0);
        if (got != want) {
            fprintf(stderr, "  scan of %zu bytes (prefix %zu): %ld, the reference %ld\n", n, k, got, want);
            return false;
        }
        if (got != RESP_MORE)
            break;
    }
    resp_scan w = { 0 };
    return resp_scan_feed(&w, b, n, max) == ref_len(b, n, max, 0) && resp_reply_len(b, n, max) == ref_len(b, n, max, 0);
}

static void resp_pieces(void)
{
    /* proves: F-SRC-REDIS */
    static const char *const R[] = {
        "+OK\r\n", "-ERR wrong\r\n", ":42\r\n", ":-7\r\n", "$5\r\nhello\r\n", "$0\r\n\r\n", "$-1\r\n", "*-1\r\n",
        "*0\r\n", "*2\r\n$1\r\na\r\n$2\r\nbc\r\n", "*2\r\n*1\r\n:1\r\n+x\r\n", "+\r\n", "*3\r\n*0\r\n*-1\r\n:5\r\n",
        "*2\r\n*2\r\n*1\r\n$1\r\nz\r\n:1\r\n*0\r\n", "*1\r\n*1\r\n*1\r\n*1\r\n:1\r\n", "*1\r\n*1\r\n*1\r\n*1\r\n*1\r\n:1\r\n",
        "*1\r\n*1\r\n*1\r\n*1\r\n*0\r\n", "?x\r\n", "$5\r\nhelloXY", "$-2\r\n", "*2\r\n:1\r\n?\r\n", "*1001\r\n",
        "$1001\r\n", "*2\r\n$1\r\na\r\n$1\r\nbXY", "+O\rK\r\n", "*2\r\n+a\r\n+b\r\nextra",
    };
    for (size_t i = 0; i < sizeof R / sizeof R[0]; i++)
        CHECK(scan_matches((const uint8_t *)R[i], strlen(R[i]), 1000) ||
              (fprintf(stderr, "  reply %zu: %s\n", i, R[i]), 0));
    /* replies built at random from the grammar, then with a byte changed: the same answers */
    uint32_t seed = 12345;
    uint8_t buf[512];
    for (int round = 0; round < 3000; round++) {
        size_t n = 0;
        int open[8] = { 0 }, depth = 0;
        do {
            seed = seed * 1103515245u + 12345u;
            uint32_t r = seed >> 8;
            const char *el[] = { "+a\r\n", ":12\r\n", "$2\r\nxy\r\n", "$-1\r\n", "*0\r\n", "$0\r\n\r\n" };
            if (r % 4 == 0 && depth < 5) {
                int cnt = 1 + (int)(r / 4 % 3);
                n += (size_t)snprintf((char *)buf + n, sizeof buf - n, "*%d\r\n", cnt);
                open[depth++] = cnt;
                continue;
            }
            const char *e = el[r / 4 % 6];
            memcpy(buf + n, e, strlen(e));
            n += strlen(e);
            while (depth && --open[depth - 1] == 0)
                depth--;
        } while (depth && n < sizeof buf - 32);
        CHECK(scan_matches(buf, n, 1000));
        seed = seed * 1103515245u + 12345u;
        buf[(seed >> 8) % n] = (uint8_t)"\r\n*$+:-0x"[(seed >> 20) % 9];
        CHECK(scan_matches(buf, n, 1000));
    }
    /* a set of 100000 members (about 1.4 MB) arriving in 7-byte pieces: each piece costs the
     * bytes it adds (whole-buffer reading took seconds: n/7 reads of up to n bytes), and the
     * length is the reference's */
    size_t cap = 1600000, n = 0;
    uint8_t *big = malloc(cap);
    n += (size_t)snprintf((char *)big, cap, "*100000\r\n");
    for (int i = 0; i < 100000; i++)
        n += (size_t)snprintf((char *)big + n, cap - n, "$6\r\nm%05d\r\n", i);
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    resp_scan s = { 0 };
    long got = RESP_MORE;
    for (size_t k = 7; got == RESP_MORE && k < n + 7; k += 7)
        got = resp_scan_feed(&s, big, k < n ? k : n, FETCH_MAX_TEST);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    CHECK_EQ(got, (long)n);
    CHECK_EQ(got, ref_len(big, n, FETCH_MAX_TEST, 0));
    CHECK(secs < 1.0 || (fprintf(stderr, "  1.4 MB in 7-byte pieces: %.2f s\n", secs), 0));
    free(big);
}

/* ---- a scripted server on 127.0.0.1 ------------------------------------------- */
typedef struct {
    int lfd;
    const char *reply;            /* sent in pieces of `piece` bytes (0 = at once) */
    size_t reply_len, piece;
    int delay_ms;                 /* before replying */
    int piece_ms;                 /* between pieces (0: 1 ms) */
    bool close_early;             /* close after half the reply */
    bool reset;                   /* reset the connection instead of replying */
    char got[2048];               /* what the client sent */
} script;

static void *serve_once(void *arg)
{
    script *s = arg;
    int c = accept(s->lfd, NULL, NULL);
    if (c < 0)
        return NULL;
    struct timeval tv = { 0, 200000 };
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    /* each piece sent when written: without it a piece waits for the ACK of the one before, which FreeBSD delays
     * by up to net.inet.tcp.delacktime (40 ms) on loopback as well, and the gaps the client sees pass its timeout */
    int one = 1;
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    ssize_t n = recv(c, s->got, sizeof s->got - 1, 0);
    s->got[n > 0 ? n : 0] = '\0';
    if (s->delay_ms)
        usleep((useconds_t)s->delay_ms * 1000);
    if (s->reset) {
        struct linger lg = { 1, 0 };
        setsockopt(c, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
        close(c);
        return NULL;
    }
    size_t len = s->close_early ? s->reply_len / 2 : s->reply_len;
    for (size_t off = 0; off < len;) {
        size_t k = s->piece && s->piece < len - off ? s->piece : len - off;
        if (send(c, s->reply + off, k, MSG_NOSIGNAL) < 0)
            break;
        off += k;
        if (s->piece)
            usleep(s->piece_ms ? (useconds_t)s->piece_ms * 1000 : 1000);
    }
    close(c);
    return NULL;
}

/* Run one fetch against a scripted reply; returns the text (or NULL) and fills err. A URL to [::1] gets its
 * server on the IPv6 loopback (without IPv6: NULL and "server socket: " in err). */
static char *run_fetch(const char *url, int want_set, script *s, char etag[128], bool *unchanged, uint64_t to_ms)
{
    bool v6 = strstr(url, "[::1]") != NULL;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct sockaddr_in6 a6 = { .sin6_family = AF_INET6, .sin6_addr = IN6ADDR_LOOPBACK_INIT };
    struct sockaddr *sa = v6 ? (struct sockaddr *)&a6 : (struct sockaddr *)&a;
    socklen_t al = v6 ? sizeof a6 : sizeof a;
    s->lfd = socket(sa->sa_family, SOCK_STREAM, 0);
    if (s->lfd < 0) {
        snprintf(err, sizeof err, "server socket: %s", strerror(errno));
        return NULL;
    }
    bind(s->lfd, sa, al);
    listen(s->lfd, 4);
    getsockname(s->lfd, sa, &al);
    char full[512];                         /* url with PORT replaced by the port */
    const char *ph = strstr(url, "PORT");
    snprintf(full, sizeof full, "%.*s%u%s", (int)(ph - url), url, ntohs(v6 ? a6.sin6_port : a.sin_port), ph + 4);
    src_url u;
    if (!src_url_parse(full, &u, err, sizeof err)) {
        close(s->lfd);
        return NULL;
    }
    pthread_t th;
    pthread_create(&th, NULL, serve_once, s);
    char *t = fetch_text(&u, want_set, etag, unchanged, to_ms, err, sizeof err);
    pthread_join(th, NULL);
    close(s->lfd);
    return t;
}

#define REPLY(sc, lit) do { (sc).reply = (lit); (sc).reply_len = sizeof(lit) - 1; } while (0)

static void network(void)
{
    /* proves: F-SRC-REDIS F-SRC-RIAK F-SRC-OUTAGE */
    char etag[128] = "";
    bool unch;
    char *t;
    script s;

    memset(&s, 0, sizeof s);
    REPLY(s, "+OK\r\n+OK\r\n$11\r\nhost a -> x\r\n");
    s.piece = 1;                                              /* one byte at a time */
    err[0] = '\0';
    t = run_fetch("redis://:pw@127.0.0.1:PORT/3/titer:rules", false, &s, etag, &unch, 1000);
    CHECK_STR(t, "host a -> x");
    CHECK(!err[0]);                                           /* no message when it worked */
    CHECK(strstr(s.got, "*2\r\n$4\r\nAUTH\r\n$2\r\npw\r\n*2\r\n$6\r\nSELECT\r\n$1\r\n3\r\n*2\r\n$3\r\nGET\r\n") != NULL);
    free(t);
    /* a server that sends a byte every 50 ms (each read well within the 100 ms source_timeout) is
     * cut off at the deadline of the whole fetch, 10 times source_timeout (1 s), not after the 2.4 s
     * of its reply */
    memset(&s, 0, sizeof s);
    REPLY(s, "$40\r\n0123456789012345678901234567890123456789\r\n");
    s.piece = 1;
    s.piece_ms = 50;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    t = run_fetch("redis://127.0.0.1:PORT/k", false, &s, etag, &unch, 100);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    CHECK((!t && strstr(err, "not complete within 10 times source_timeout")) ||
          (fprintf(stderr, "  trickle: %s\n", t ? t : err), 0));
    CHECK((secs >= 0.9 && secs < 1.6) || (fprintf(stderr, "  trickle: cut off after %.2f s\n", secs), 0));
    free(t);
    memset(&s, 0, sizeof s);
    REPLY(s, "+OK\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n");
    t = run_fetch("redis://u:pw@127.0.0.1:PORT/k", true, &s, etag, &unch, 1000);
    CHECK_STR(t, "a\nb\n");
    CHECK(strstr(s.got, "*3\r\n$4\r\nAUTH\r\n$1\r\nu\r\n$2\r\npw\r\n*2\r\n$8\r\nSMEMBERS\r\n$1\r\nk\r\n") != NULL);
    free(t);
    /* proxy_users and proxy_user_features in a hash: HGETALL, one "field:value" line per field (a
     * value may hold ':', a password does; a field may not) */
    memset(&s, 0, sizeof s);
    REPLY(s, "*4\r\n$5\r\nalice\r\n$5\r\np:w:1\r\n$3\r\nbob\r\n$2\r\nb2\r\n");
    s.piece = 2;
    t = run_fetch("redis://127.0.0.1:PORT/titer:users", FETCH_HASH, &s, etag, &unch, 1000);
    CHECK_STR(t, "alice:p:w:1\nbob:b2\n");
    CHECK(strstr(s.got, "*2\r\n$7\r\nHGETALL\r\n$11\r\ntiter:users\r\n") != NULL);
    free(t);
    memset(&s, 0, sizeof s);                  /* a hash in the server's order: sorted by field */
    REPLY(s, "*6\r\n$1\r\nc\r\n$2\r\nc1\r\n$1\r\na\r\n$2\r\na1\r\n$1\r\nb\r\n$2\r\nb1\r\n");
    t = run_fetch("redis://127.0.0.1:PORT/k", FETCH_HASH | FETCH_LOGINS, &s, etag, &unch, 1000);
    CHECK_STR(t, "a:a1\nb:b1\nc:c1\n");
    CHECK(strstr(s.got, "HGETALL") != NULL);
    free(t);
    memset(&s, 0, sizeof s);                  /* sorted by the field: "bob" before "bob1" (':' > '1') */
    REPLY(s, "*4\r\n$4\r\nbob1\r\n$1\r\nx\r\n$3\r\nbob\r\n$1\r\ny\r\n");
    t = run_fetch("redis://127.0.0.1:PORT/k", FETCH_HASH, &s, etag, &unch, 1000);
    CHECK_STR(t, "bob:y\nbob1:x\n");
    free(t);
    memset(&s, 0, sizeof s);                  /* an odd count: no field and value pairs */
    REPLY(s, "*3\r\n$1\r\na\r\n$1\r\nx\r\n$1\r\nb\r\n");
    t = run_fetch("redis://127.0.0.1:PORT/k", FETCH_HASH, &s, etag, &unch, 1000);
    CHECK((!t && strstr(err, "HGETALL k: a reply of 3 elements")) || (fprintf(stderr, "  odd: %s\n", t ? t : err), 0));
    memset(&s, 0, sizeof s);                  /* a missing key: an empty hash, an empty text */
    REPLY(s, "*0\r\n");
    t = run_fetch("redis://127.0.0.1:PORT/k", FETCH_HASH, &s, etag, &unch, 1000);
    CHECK_STR(t, "");
    free(t);
    memset(&s, 0, sizeof s);
    REPLY(s, "*2\r\n$3\r\na:b\r\n$1\r\nx\r\n");
    t = run_fetch("redis://127.0.0.1:PORT/k", FETCH_HASH, &s, etag, &unch, 1000);
    CHECK((!t && strstr(err, "HGETALL k: a field holds ':'")) || (fprintf(stderr, "  hgetall: %s\n", t ? t : err), 0));
    memset(&s, 0, sizeof s);
    REPLY(s, "-WRONGTYPE Operation against a key holding the wrong kind of value\r\n");
    t = run_fetch("redis://127.0.0.1:PORT/k", FETCH_HASH, &s, etag, &unch, 1000);
    CHECK(!t && strstr(err, "HGETALL: WRONGTYPE"));
    memset(&s, 0, sizeof s);
    REPLY(s, "$1\r\na\r\n");
    t = run_fetch("redis://127.0.0.1:PORT/k", FETCH_HASH, &s, etag, &unch, 1000);
    CHECK(!t && strstr(err, "HGETALL k: not a hash"));
#define LIT(x) x, sizeof x - 1
    static const struct { const char *url; bool set; const char *reply; size_t len; const char *err; } RE[] = {
        { "redis://:pw@127.0.0.1:PORT/k", false, LIT("-WRONGPASS bad\r\n"), "AUTH/SELECT: WRONGPASS bad" },
        { "redis://127.0.0.1:PORT/2/k", false, LIT("-ERR DB index out of range\r\n"), "AUTH/SELECT: ERR DB index" },
        { "redis://:pw@127.0.0.1:PORT/k", false, LIT(":1\r\n"), "unexpected reply to AUTH/SELECT" },
        { "redis://127.0.0.1:PORT/k", false, LIT("$-1\r\n"), "GET k: no such key" },
        { "redis://127.0.0.1:PORT/k", false, LIT(":5\r\n"), "GET k: not a string" },
        { "redis://127.0.0.1:PORT/k", false, LIT("-WRONGTYPE x\r\n"), "GET: WRONGTYPE x" },
        /* the server's text is logged: a line break or an escape sequence in it shows as \xHH */
        { "redis://127.0.0.1:PORT/k", false, LIT("-ERR a\nb\x1b[2J\x80\r\n"), "GET: ERR a\\x0ab\\x1b[2J\\x80" },
        { "redis://127.0.0.1:PORT/k", false, LIT("$3\r\na\0b\r\n"), "NUL byte" },
        { "redis://127.0.0.1:PORT/k", true, LIT("$1\r\na\r\n"), "SMEMBERS k: not a set" },
        { "redis://127.0.0.1:PORT/k", false, LIT("?\r\n"), "malformed reply" },
        { "redis://127.0.0.1:PORT/k", false, LIT("$10\r\nabc"), "the server closed the connection" },
    };
    for (size_t i = 0; i < sizeof RE / sizeof RE[0]; i++) {
        memset(&s, 0, sizeof s);
        s.reply = RE[i].reply;
        s.reply_len = RE[i].len;
        t = run_fetch(RE[i].url, RE[i].set, &s, etag, &unch, 1000);
        CHECK((!t && strstr(err, RE[i].err)) || (fprintf(stderr, "  redis %zu: %s '%s'\n", i, t ? "text" : "error", err), 0));
        CHECK(!t || (free(t), 0));
    }
    /* timeouts: a server that answers later than source_timeout */
    memset(&s, 0, sizeof s);
    REPLY(s, "$1\r\na\r\n");
    s.delay_ms = 300;
    t = run_fetch("redis://127.0.0.1:PORT/k", false, &s, etag, &unch, 100);
    CHECK(!t && strstr(err, "no answer within 100 ms"));

    /* Riak */
    memset(&s, 0, sizeof s);
    REPLY(s, "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nContent-Length: 5\r\n\r\nhello");
    s.piece = 3;
    etag[0] = '\0';
    t = run_fetch("riak://127.0.0.1:PORT/b/k", false, &s, etag, &unch, 1000);
    CHECK_STR(t, "hello");
    CHECK_STR(etag, "\"v1\"");
    CHECK(strstr(s.got, "GET /buckets/b/keys/k HTTP/1.1\r\n") && !strstr(s.got, "If-None-Match"));
    free(t);
    memset(&s, 0, sizeof s);
    REPLY(s, "HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n");
    err[0] = '\0';
    t = run_fetch("riak://127.0.0.1:PORT/b/k", false, &s, etag, &unch, 1000);
    CHECK(!t && unch && strstr(s.got, "If-None-Match: \"v1\"\r\n") && !err[0]);   /* unchanged is not an error */
    memset(&s, 0, sizeof s);
    REPLY(s, "HTTP/1.1 200 OK\r\nETag: \"v2\"\r\n\r\nto the end");            /* no length: until the close */
    t = run_fetch("riak://127.0.0.1:PORT/b/k", false, &s, etag, &unch, 1000);
    CHECK_STR(t, "to the end");
    CHECK_STR(etag, "\"v2\"");
    free(t);
    memset(&s, 0, sizeof s);
    REPLY(s, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA");      /* bytes after the body: not read */
    t = run_fetch("riak://127.0.0.1:PORT/b/k", false, &s, etag, &unch, 1000);
    CHECK_STR(t, "hello");
    CHECK_STR(etag, "");                                                  /* no ETag: none kept */
    free(t);
    memset(&s, 0, sizeof s);                                  /* an empty object: Content-Length 0 */
    REPLY(s, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    t = run_fetch("riak://127.0.0.1:PORT/b/k", false, &s, etag, &unch, 1000);
    CHECK_STR(t, "");
    free(t);
    memset(&s, 0, sizeof s);
    REPLY(s, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nEXTRA");
    t = run_fetch("riak://127.0.0.1:PORT/b/k", false, &s, etag, &unch, 1000);
    CHECK_STR(t, "");
    free(t);
    /* an IPv6 address goes in brackets in the Host header (not run on a machine without IPv6) */
    memset(&s, 0, sizeof s);
    REPLY(s, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    t = run_fetch("riak://[::1]:PORT/b/k", false, &s, etag, &unch, 1000);
    if (!t && strstr(err, "server socket: "))
        fprintf(stderr, "  riak to [::1] not run (%s)\n", err);
    else
        CHECK((t && !strcmp(t, "ok") && strstr(s.got, "\r\nHost: [::1]:")) ||
              (fprintf(stderr, "  riak to [::1]: '%s', the request: '%s'\n", t ? t : err, s.got), 0));
    free(t);
    char big[200];                                            /* exactly the largest size: allowed (it ends early here) */
    snprintf(big, sizeof big, "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\nabc", (unsigned)CFG_FILE_MAX);
    memset(&s, 0, sizeof s);
    s.reply = big;
    s.reply_len = strlen(big);
    t = run_fetch("riak://127.0.0.1:PORT/b/k", false, &s, etag, &unch, 1000);
    CHECK((!t && strstr(err, "ended early (3 of 268435456 bytes)")) || (fprintf(stderr, "  %s\n", err), 0));
    snprintf(big, sizeof big, "HTTP/1.1 200 OK\r\nContent-Length: %u\r\n\r\nabc", (unsigned)CFG_FILE_MAX + 1);
    memset(&s, 0, sizeof s);
    s.reply = big;
    s.reply_len = strlen(big);
    t = run_fetch("riak://127.0.0.1:PORT/b/k", false, &s, etag, &unch, 1000);
    CHECK(!t && strstr(err, "object larger than 268435456 bytes"));
    /* the server resets the connection */
    memset(&s, 0, sizeof s);
    s.reset = true;
    t = run_fetch("redis://127.0.0.1:PORT/k", false, &s, etag, &unch, 1000);
    CHECK((!t && strstr(err, "recv: Connection reset by peer")) || (fprintf(stderr, "  %s\n", err), 0));
    static const struct { const char *reply; size_t len; bool early; const char *err; } KE[] = {
        { LIT("HTTP/1.1 300 Multiple Choices\r\nContent-Length: 0\r\n\r\n"), false, "siblings" },
        { LIT("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"), false, "no such object" },
        { LIT("HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n"), false, "HTTP status 503" },
        { LIT("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"), false, "chunked" },
        { LIT("HTTP/1.1 200 OK\r\nContent-Length: 300000000\r\n\r\n"), false, "larger than" },
        { LIT("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshortbody"), false, "ended early (9 of 10 bytes)" },
        { LIT("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na\0b"), false, "NUL byte" },
        { LIT("HTTP/1.1 200 OK\r\nX-Head-Never-Ends: y\r\n"), false, "before the end of the head" },
        { LIT("NOT HTTP\r\n\r\n"), false, "malformed HTTP response" },
    };
    for (size_t i = 0; i < sizeof KE / sizeof KE[0]; i++) {
        memset(&s, 0, sizeof s);
        s.reply = KE[i].reply;
        s.reply_len = KE[i].len;
        s.close_early = KE[i].early;
        etag[0] = '\0';
        t = run_fetch("riak://127.0.0.1:PORT/b/k", false, &s, etag, &unch, 1000);
        CHECK((!t && !unch && strstr(err, KE[i].err)) || (fprintf(stderr, "  riak %zu: '%s'\n", i, err), 0));
        CHECK(!t || (free(t), 0));
    }
    /* proxy_users from Riak: 404 is a failure (Riak answers it during an outage too: the logins stay), an
     * empty object an empty text (no logins) */
    memset(&s, 0, sizeof s);
    REPLY(s, "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found");
    etag[0] = '\0';
    t = run_fetch("riak://127.0.0.1:PORT/b/k", FETCH_STRING | FETCH_LOGINS, &s, etag, &unch, 1000);
    CHECK(!t && strstr(err, "no such object"));
    memset(&s, 0, sizeof s);
    REPLY(s, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    t = run_fetch("riak://127.0.0.1:PORT/b/k", FETCH_STRING | FETCH_LOGINS, &s, etag, &unch, 1000);
    CHECK_STR(t, "");
    free(t);
    memset(&s, 0, sizeof s);                  /* a source of logins: at most 1 MiB (a file's bound) */
    REPLY(s, "HTTP/1.1 200 OK\r\nContent-Length: 1048577\r\n\r\n");
    t = run_fetch("riak://127.0.0.1:PORT/b/k", FETCH_STRING | FETCH_LOGINS, &s, etag, &unch, 1000);
    CHECK((!t && strstr(err, "object larger than 1048576 bytes")) || (fprintf(stderr, "  big: %s\n", err), 0));
    {
        /* without Content-Length (the body ends with the connection) the same limit holds for what was read */
        static const char head[] = "HTTP/1.1 200 OK\r\n\r\n";
        static char nolen[sizeof head - 1 + (1u << 20) + 1];
        memcpy(nolen, head, sizeof head - 1);
        memset(nolen + sizeof head - 1, 'x', (1u << 20) + 1);
        for (size_t extra = 0; extra < 2; extra++) {
            memset(&s, 0, sizeof s);
            s.reply = nolen;
            s.reply_len = sizeof head - 1 + (1u << 20) + extra;
            t = run_fetch("riak://127.0.0.1:PORT/b/k", FETCH_STRING | FETCH_LOGINS, &s, etag, &unch, 1000);
            CHECK(extra ? !t && strstr(err, "object larger than 1048576 bytes") : t && strlen(t) == 1u << 20);
            free(t);
        }
    }
    {
        static char hashbuf[(1u << 20) + 256];    /* a complete hash of a value of 1 MiB and 10: the text is over */
        int bn = snprintf(hashbuf, sizeof hashbuf, "*2\r\n$1\r\na\r\n$%u\r\n", (1u << 20) + 10);
        memset(hashbuf + bn, 'x', (1u << 20) + 10);
        memcpy(hashbuf + bn + (1u << 20) + 10, "\r\n", 2);
        memset(&s, 0, sizeof s);
        s.reply = hashbuf;
        s.reply_len = (size_t)bn + (1u << 20) + 12;
        t = run_fetch("redis://127.0.0.1:PORT/k", FETCH_HASH | FETCH_LOGINS, &s, etag, &unch, 1000);
        CHECK((!t && strstr(err, "HGETALL k: more than 1048576 bytes of field:value lines")) ||
              (fprintf(stderr, "  big hash: %s\n", t ? "text" : err), 0));
        free(t);
    }
    for (int what = 0; what < 2; what++) {      /* GET and SMEMBERS with logins: the text is bound by the limit too */
        static char bigbuf[(1u << 20) + 256];
        for (unsigned extra = 0; extra <= 1; extra++) {
            unsigned vl = (1u << 20) - (unsigned)what + extra;   /* a text of 1 MiB (a member adds its '\n'), then +1 */
            int bn = snprintf(bigbuf, sizeof bigbuf, what ? "*1\r\n$%u\r\n" : "$%u\r\n", vl);
            memset(bigbuf + bn, 'x', vl);
            memcpy(bigbuf + bn + vl, "\r\n", 2);
            memset(&s, 0, sizeof s);
            s.reply = bigbuf;
            s.reply_len = (size_t)bn + vl + 2;
            err[0] = '\0';
            t = run_fetch("redis://127.0.0.1:PORT/k", what ? FETCH_SET | FETCH_LOGINS : FETCH_STRING | FETCH_LOGINS,
                          &s, etag, &unch, 1000);
            if (extra)
                CHECK((!t && strstr(err, what ? "SMEMBERS k: more than 1048576 bytes of members"
                                              : "GET k: more than 1048576 bytes")) ||
                      (fprintf(stderr, "  big %s: %s\n", what ? "set" : "string", t ? "text" : err), 0));
            else
                CHECK((t && strlen(t) == 1u << 20) ||
                      (fprintf(stderr, "  limit %s: %s\n", what ? "set" : "string", t ? "text" : err), 0));
            free(t);
        }
    }
    memset(&s, 0, sizeof s);                  /* 304 to a request without If-None-Match: a failure with its text */
    REPLY(s, "HTTP/1.1 304 Not Modified\r\n\r\n");
    etag[0] = '\0';
    unch = true;
    err[0] = '\0';
    t = run_fetch("riak://127.0.0.1:PORT/b/k", FETCH_STRING | FETCH_LOGINS, &s, etag, &unch, 1000);
    CHECK((!t && !unch && strstr(err, "304 Not Modified to a request without If-None-Match")) ||
          (fprintf(stderr, "  304: unchanged %d '%s'\n", unch, err), 0));
    memset(&s, 0, sizeof s);                  /* a hash field starting with '#': refused, not a comment */
    REPLY(s, "*4\r\n$1\r\na\r\n$1\r\nx\r\n$4\r\n#bob\r\n$1\r\ny\r\n");
    t = run_fetch("redis://127.0.0.1:PORT/k", FETCH_HASH, &s, etag, &unch, 1000);
    CHECK((!t && strstr(err, "HGETALL k: a field starts with '#'")) || (fprintf(stderr, "  #: %s\n", t ? t : err), 0));
    memset(&s, 0, sizeof s);                  /* '#' inside a field or a value is no comment: kept */
    REPLY(s, "*2\r\n$3\r\na#b\r\n$2\r\n#x\r\n");
    t = run_fetch("redis://127.0.0.1:PORT/k", FETCH_HASH, &s, etag, &unch, 1000);
    CHECK_STR(t, "a#b:#x\n");
    free(t);
    memset(&s, 0, sizeof s);                  /* other failures stay failures */
    REPLY(s, "HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n");
    t = run_fetch("riak://127.0.0.1:PORT/b/k", FETCH_STRING | FETCH_LOGINS, &s, etag, &unch, 1000);
    CHECK(!t && strstr(err, "HTTP status 503"));
    /* connecting: nobody listens */
    src_url u;
    src_url_parse("redis://127.0.0.1:1/k", &u, err, sizeof err);
    t = fetch_text(&u, false, etag, &unch, 500, err, sizeof err);
    CHECK(!t && strstr(err, "redis://127.0.0.1:1/k: 127.0.0.1:1: Connection refused"));
    /* connect fails at once (no route to a broadcast address) */
    src_url_parse("redis://255.255.255.255:6379/k", &u, err, sizeof err);
    t = fetch_text(&u, false, etag, &unch, 500, err, sizeof err);
    char unreach[96];
#ifdef __linux__
    snprintf(unreach, sizeof unreach, "255.255.255.255:6379: %s", strerror(ENETUNREACH));   /* the C library's text */
#elif defined(__FreeBSD__)
    snprintf(unreach, sizeof unreach, "255.255.255.255:6379: %s", strerror(EACCES));        /* FreeBSD's errno */
#else
    snprintf(unreach, sizeof unreach, "255.255.255.255:6379: %s", strerror(EINVAL));        /* OpenBSD's errno */
#endif
    CHECK((!t && strstr(err, unreach)) || (fprintf(stderr, "  %s\n", err), 0));
    /* a name that cannot be resolved (a 64-character label is not a DNS name: no query is sent) */
    char bad[120];
    memset(bad, 0, sizeof bad);
    memcpy(bad, "redis://", 8);
    memset(bad + 8, 'q', 64);
    memcpy(bad + 72, ".invalid/k", 10);
    CHECK(src_url_parse(bad, &u, err, sizeof err));
    t = fetch_text(&u, false, etag, &unch, 500, err, sizeof err);
    CHECK((!t && strstr(err, "qqqq.invalid: ")) || (fprintf(stderr, "  %s\n", err), 0));
    /* a name with several addresses: the one that answers is used (here IPv6 ::1 refuses, if
     * localhost has it, and 127.0.0.1 answers) */
    memset(&s, 0, sizeof s);
    REPLY(s, "$2\r\nok\r\n");
    t = run_fetch("redis://localhost:PORT/k", false, &s, etag, &unch, 1000);
    CHECK_STR(t, "ok");
    free(t);
}

/* the text of an error reply for the log: within its length, at most 200 bytes, escaped */
static void error_texts(void)
{
    /* proves: F-SRC-REDIS */
    char out[1024];
    static const uint8_t r[] = "ERR x\r\n";
    resp_val v = { .type = RT_ERROR, .str = r, .len = 5 };
    resp_error_text(&v, out, sizeof out);
    CHECK_STR(out, "ERR x");                            /* not the CRLF after it */
    static const uint8_t d[] = { 'a', 0x7f, 0x1f, 0x20, 0x7e };
    v = (resp_val){ .type = RT_ERROR, .str = d, .len = sizeof d };
    resp_error_text(&v, out, sizeof out);
    CHECK_STR(out, "a\\x7f\\x1f ~");
    static uint8_t long_text[300];
    memset(long_text, 'e', sizeof long_text);
    v = (resp_val){ .type = RT_ERROR, .str = long_text, .len = sizeof long_text };
    resp_error_text(&v, out, sizeof out);
    CHECK_EQ(strlen(out), 200);
    resp_error_text(&v, out, 6);                        /* room for one escape at the end: two bytes */
    CHECK_STR(out, "ee");
}

/* a connection the server never completes (its accept queue full): the time-out, not success */
#ifdef __linux__
static void dial_pending(void)
{
    /* proves: F-SRC-REDIS */
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    int l = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), c = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(l >= 0 && c >= 0 && bind(l, (struct sockaddr *)&a, al) == 0 && listen(l, 0) == 0 &&
          getsockname(l, (struct sockaddr *)&a, &al) == 0 && connect(c, (struct sockaddr *)&a, al) == 0);
    src_url u = { .kind = SRC_REDIS, .port = ntohs(a.sin_port) };
    str_copy(u.host, "127.0.0.1");
    err[0] = '\0';
    int fd = fetch_dial(&u, 200, 0, err, sizeof err);
    CHECK(fd < 0 && strstr(err, "timed out"));
    if (fd >= 0)
        close(fd);
    close(c);
    close(l);
}
#endif

/* ---- a URL with a password_file whose host is a name: not looked up through titer's own dns listener ---- */
static int g_dns_fd = -1;
static uint8_t g_dns_addr[4];                   /* what the fake server answers for every A question */
static _Atomic int g_dns_queries;            /* counted by the server thread, read by the checks */

static void *dns_serve(void *arg)
{
    (void)arg;
    for (;;) {
        uint8_t m[512];
        struct sockaddr_storage from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(g_dns_fd, m, sizeof m, 0, (struct sockaddr *)&from, &fl);
        if (n < 17)
            return NULL;
        g_dns_queries++;
        size_t qe = 12;
        while (qe < (size_t)n && m[qe])
            qe += 1 + m[qe];
        qe += 5;
        uint16_t type = (uint16_t)((m[qe - 4] << 8) | m[qe - 3]);
        uint8_t r[600];
        memcpy(r, m, qe);
        /* a forged answer first (another id), then the real one */
        r[2] = 0x81, r[3] = 0x80, r[6] = 0, r[7] = type == 1 ? 1 : 0, r[8] = r[9] = r[10] = r[11] = 0;
        size_t o = qe;
        if (type == 1) {
            const uint8_t rr[] = { 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4 };
            memcpy(r + o, rr, sizeof rr);
            o += sizeof rr;
            memcpy(r + o, g_dns_addr, 4);
            o += 4;
        }
        uint8_t forged[600];
        memcpy(forged, r, o);
        forged[0] ^= 0x5A;
        forged[o - 1] = 99;
        sendto(g_dns_fd, forged, o, 0, (struct sockaddr *)&from, fl);
        sendto(g_dns_fd, r, o, 0, (struct sockaddr *)&from, fl);
    }
}

static void resolve_pwfile(void)
{
    if (!FEAT_netsrc || !FEAT_dns)
        return;
    char dir[] = "/tmp/titer-rs-XXXXXX", pw[64], resolv[64], hosts[64], text[512], e2[512];
    CHECK(mkdtemp(dir) != NULL);
    snprintf(pw, sizeof pw, "%s/redis.pw", dir);
    snprintf(resolv, sizeof resolv, "%s/resolv.conf", dir);
    snprintf(hosts, sizeof hosts, "%s/hosts", dir);
    put_file(pw, "pw-of-redis\n", 0600);
    put_file(hosts, "127.0.0.1 localhost\n", 0644);
    put_file(resolv, "nameserver 127.0.0.1\nnameserver ::1\n", 0644);    /* this machine only (titer could be it) */
    fetch_resolver_files(resolv, hosts);
    const char(*p)[CFG_PATH_MAX] = (const char(*)[CFG_PATH_MAX])pw;
    CHECK(fetch_pwfiles_load(p, 1, getuid(), e2, sizeof e2));
    /* the fake DNS server (dns_upstream), the "Redis" server it names */
    g_dns_fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    CHECK(bind(g_dns_fd, (struct sockaddr *)&a, sizeof a) == 0 && getsockname(g_dns_fd, (struct sockaddr *)&a, &al) == 0);
    uint16_t dport = ntohs(a.sin_port);
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in b = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(0x7F000000 | LAB_LO_LAST) };
    socklen_t bl = sizeof b;
    CHECK(bind(ls, (struct sockaddr *)&b, sizeof b) == 0 && listen(ls, 4) == 0 &&
          getsockname(ls, (struct sockaddr *)&b, &bl) == 0);
    memcpy(g_dns_addr, (uint8_t[]){ 127, 0, 0, LAB_LO_LAST }, 4);
    pthread_t th;
    pthread_create(&th, NULL, dns_serve, NULL);
    char url[256];
    snprintf(url, sizeof url, "redis://redis.lab.test:%u/0/k?password_file=%s", ntohs(b.sin_port), pw);
    src_url u;
    CHECK(src_url_parse(url, &u, e2, sizeof e2));
    config *c = calloc(1, sizeof *c);
    /* a configuration with a dns listener read from disk, without dns_upstream: resolv.conf names only this machine */
    snprintf(text, sizeof text, "listen 127.0.0.1:5399 dns\n");
    CHECK(c && config_parse(text, "c", c, e2, sizeof e2));
    fetch_resolver_plan(c, true);
    int fd = fetch_dial(&u, 2000, 0, e2, sizeof e2);
    CHECK(fd < 0 && strstr(e2, "redis.lab.test: a URL with a password_file is not resolved through titer's own dns "
                           "listener") && g_dns_queries == 0);
    /* dns_upstream of a text not read from disk: not taken */
    snprintf(text, sizeof text, "listen 127.0.0.1:5399 dns\ndns_upstream 127.0.0.1:%u\n", dport);
    CHECK(config_parse(text, "c", c, e2, sizeof e2));
    fetch_resolver_plan(c, false);
    fd = fetch_dial(&u, 2000, 0, e2, sizeof e2);
    CHECK(fd < 0 && strstr(e2, "not resolved through titer's own dns listener") && g_dns_queries == 0);
    /* dns_upstream of titer.conf read from disk: asked directly, its answer (the forged one with another id left) */
    fetch_resolver_plan(c, true);
    fd = fetch_dial(&u, 2000, 0, e2, sizeof e2);
    CHECK((fd >= 0 && g_dns_queries >= 1) || (fprintf(stderr, "  %s\n", e2), 0));
    if (fd >= 0) {
        int s = accept(ls, NULL, NULL);
        CHECK(s >= 0);
        if (s >= 0)
            close(s);
        close(fd);
    }
    /* the hosts file first: its address, no question asked */
    int q0 = g_dns_queries;
    put_file(hosts, "127.0.0.1 localhost\n" LAB_LO " other Redis.Lab.Test\n", 0644);
    fd = fetch_dial(&u, 2000, 0, e2, sizeof e2);
    CHECK(fd >= 0 && g_dns_queries == q0);
    if (fd >= 0) {
        int s = accept(ls, NULL, NULL);
        if (s >= 0)
            close(s);
        close(fd);
    }
    free(c);
    shutdown(g_dns_fd, SHUT_RDWR);                /* ends the server's recvfrom; closed once the thread is gone */
    pthread_join(th, NULL);
    close(g_dns_fd);
    close(ls);
    fetch_resolver_files("/etc/resolv.conf", "/etc/hosts");
    unlink(pw), unlink(resolv), unlink(hosts), rmdir(dir);
}

int main(void)
{
    urls();
    pwfile_urls();
    resolve_pwfile();
    url_bytes();
    resp();
    resp_edges();
    resp_pieces();
    http();
    http_edges();
    classifier_answers();
    network();
    error_texts();
#ifdef __linux__
    dial_pending();     /* OpenBSD's SYN cache completes a loopback connect whatever the listen queue holds */
#endif
    return T_DONE();
}
