/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * src/logfmt.c: the default access-log line byte for byte as titer always wrote it, JSON the same, a
 * chosen format in its order, fields without a value left out (and the positional ones as "-"),
 * values that cannot break the line or the JSON (a login with blanks, quotes, % and control bytes),
 * parse errors, a record too long for its buffer.
 * proves: F-LOGFMT
 */
#include <stdlib.h>
#include "logfmt.h"
#include "clientaddr.h"
#include "t.h"

static logrec rec(void)
{
    logrec r = { .time = "2026-11-05T10:15:02Z", .listener = "lan", .client = "10.1.0.2:51234",
                 .client_ip = "10.1.0.2", .dst = "10.2.0.2:443", .host = "www.example.com", .proto = "tls",
                 .result = "ok", .rule = 3, .up = 517, .down = 48211, .ms = 840, .conn = 7, .ech = -1 };
    return r;
}

static logfmt fmt(const char *words)
{
    char buf[256], *w[32];
    size_t n = 0;
    snprintf(buf, sizeof buf, "%s", words);
    for (char *t = strtok(buf, " "); t; t = strtok(NULL, " "))
        w[n++] = t;
    logfmt f;
    char err[256];
    CHECK(logfmt_parse(w, n, &f, err, sizeof err));
    return f;
}

int main(void)
{
    char out[1024], err[256];
    logfmt d;
    logfmt_access_default(&d);
    logrec r = rec();
    CHECK(logfmt_render(&d, &r, false, true, out, sizeof out) > 0);
    CHECK_STR(out, "2026-11-05T10:15:02Z lan 10.1.0.2:51234 10.2.0.2:443 www.example.com tls rule=3 ok up=517 "
                   "down=48211 ms=840\n");
    CHECK(logfmt_render(&d, &r, true, true, out, sizeof out) > 0);
    CHECK_STR(out, "{\"time\":\"2026-11-05T10:15:02Z\",\"listener\":\"lan\",\"client\":\"10.1.0.2:51234\",\"dst\":"
                   "\"10.2.0.2:443\",\"host\":\"www.example.com\",\"proto\":\"tls\",\"rule\":3,\"result\":\"ok\",\"up\":517,"
                   "\"down\":48211,\"ms\":840}\n");
    /* no listener name, no host: "-" in the text, "" in JSON (as always) */
    r.listener = "", r.host = "";
    logfmt_render(&d, &r, false, true, out, sizeof out);
    CHECK_STR(out, "2026-11-05T10:15:02Z - 10.1.0.2:51234 10.2.0.2:443 - tls rule=3 ok up=517 down=48211 ms=840\n");
    logfmt_render(&d, &r, true, false, out, sizeof out);
    CHECK(strstr(out, "\"listener\":\"\"") && strstr(out, "\"host\":\"\"") && out[strlen(out) - 1] == '}');
    /* a login, last as in the default */
    r = rec();
    r.user = "alice";
    logfmt_render(&d, &r, false, true, out, sizeof out);
    CHECK_STR(out, "2026-11-05T10:15:02Z lan 10.1.0.2:51234 10.2.0.2:443 www.example.com tls rule=3 ok up=517 "
               "down=48211 ms=840 user=alice\n");
    /* a login that would break a parser: %XX in the text, escapes in JSON */
    r.user = "a b%\"\\\x01\xc3\xa9";
    logfmt f = fmt("user");
    logfmt_render(&f, &r, false, true, out, sizeof out);
    CHECK_STR(out, "user=a%20b%25\"\\%01%C3%A9\n");
    logfmt_render(&f, &r, true, true, out, sizeof out);
    CHECK_STR(out, "{\"user\":\"a b%\\\"\\\\\\u0001\xc3\xa9\"}\n");
    /* a chosen format: no client at all, the TLS facts */
    r = rec();
    r.ja4 = "t13d1516h2_8daaf6152771_02713d6af862", r.alpn = "h2,http/1.1", r.tls = "1.3", r.ech = 0;
    f = fmt("time host ja4 alpn tls ech result conn");
    logfmt_render(&f, &r, false, true, out, sizeof out);
    CHECK_STR(out, "2026-11-05T10:15:02Z www.example.com ja4=t13d1516h2_8daaf6152771_02713d6af862 "
               "alpn=h2,http/1.1 tls=1.3 ech=no ok conn=7\n");
    logfmt_render(&f, &r, true, true, out, sizeof out);
    CHECK_STR(out, "{\"time\":\"2026-11-05T10:15:02Z\",\"host\":\"www.example.com\",\"ja4\":"
                   "\"t13d1516h2_8daaf6152771_02713d6af862\",\"alpn\":\"h2,http/1.1\",\"tls\":\"1.3\",\"ech\":false,"
                   "\"result\":\"ok\",\"conn\":7}\n");
    /* fields without a value are left out: no TLS, no login, no port (truncate/hash) */
    r = rec();
    f = fmt("client_ip client_port user ja4 alpn tls ech up");
    logfmt_render(&f, &r, false, true, out, sizeof out);
    CHECK_STR(out, "client_ip=10.1.0.2 up=517\n");
    r.client_port = 51234;
    logfmt_render(&f, &r, true, true, out, sizeof out);
    CHECK_STR(out, "{\"client_ip\":\"10.1.0.2\",\"client_port\":51234,\"up\":517}\n");
    /* every field: events */
    logfmt_all(&f);
    r = rec();
    CHECK(logfmt_render(&f, &r, true, false, out, sizeof out) > 0);
    CHECK(strstr(out, "\"conn\":7") && !strstr(out, "client_port") && out[strlen(out) - 1] == '}');
    /* too long for the buffer: nothing */
    CHECK_EQ(logfmt_render(&d, &r, false, true, out, 40), 0);
    CHECK_EQ(logfmt_render(&d, &r, true, true, out, 60), 0);
    /* parse errors */
    char w1[] = "time", w2[] = "nope", w3[] = "time";
    char *bad1[] = { w1, w2 }, *bad2[] = { w1, w3 };
    CHECK(!logfmt_parse(bad1, 2, &f, err, sizeof err) && strstr(err, "unknown field 'nope'"));
    CHECK(!logfmt_parse(bad2, 2, &f, err, sizeof err) && strstr(err, "given twice"));
    CHECK(!logfmt_parse(bad1, 0, &f, err, sizeof err) && strstr(err, "expected one or more fields"));
    f = fmt("time conn listener client client_ip client_port dst host proto rule result up down ms user alpn ja4 "
        "tls ech socks");
    CHECK_EQ(f.n, LF_N);
    logfmt_text(&d, out, sizeof out);
    CHECK_STR(out, "time listener client dst host proto rule result up down ms user");
    /* the SOCKS version: not in the default line, socks=4a (JSON "socks":"4a") when asked for, else nothing */
    logfmt sf = fmt("time socks");
    r.socks = "4a";
    CHECK(logfmt_render(&d, &r, false, true, out, sizeof out) > 0 && !strstr(out, "socks"));
    CHECK(logfmt_render(&sf, &r, false, true, out, sizeof out) > 0 && strstr(out, " socks=4a\n"));
    CHECK(logfmt_render(&sf, &r, true, true, out, sizeof out) > 0 && strstr(out, ",\"socks\":\"4a\"}"));
    r.socks = NULL;
    CHECK(logfmt_render(&sf, &r, false, true, out, sizeof out) > 0 && !strstr(out, "socks"));
    /* log_user: the name, a keyed hash (stable, not the name), nothing */
    static const uint8_t key[16] = { 1, 2, 3 };
    char u[64], u2[64];
    clientaddr_set_user(LU_FULL, NULL);
    clientaddr_user("alice", u, sizeof u);
    CHECK_STR(u, "alice");
    clientaddr_set_user(LU_HASH, key);
    clientaddr_user("alice", u, sizeof u);
    clientaddr_user("alice", u2, sizeof u2);
    CHECK(!strncmp(u, "h:", 2) && strlen(u) == 18 && !strcmp(u, u2) && !strstr(u, "alice"));
    clientaddr_user("bob", u2, sizeof u2);
    CHECK(strcmp(u, u2) != 0);
    clientaddr_set_user(LU_NONE, NULL);
    clientaddr_user("alice", u, sizeof u);
    CHECK_STR(u, "");
    clientaddr_set_user(LU_FULL, NULL);
    clientaddr_user("", u, sizeof u);
    CHECK_STR(u, "");
    return T_DONE();
}
