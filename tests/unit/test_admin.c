/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The admin side without a running titer: control-command parsing and its errors, the HTTP
 * request line, the Prometheus text (every family contiguous and declared once, values from
 * the counters, the host families limited to the largest 10000), the JSON stats, the login of
 * admin_users and the clamp of /stats?top=N, sbuf limits and escaping, webhook URLs, the
 * Redis commands for the accounting counters, and the deadline of an event delivery.
 */
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "t.h"
#include "account.h"
#include "admin.h"
#include "events.h"
#include "fetch.h"
#include "lb.h"
#include "metrics.h"
#include "sbuf.h"
#include "users.h"
#include "util.h"

static bool cmd(const char *line, sbuf *b)
{
    sbuf_free(b);
    sbuf_init(b, ADMIN_OUT_MAX);
    return admin_command(line, b);
}

static void commands(void)
{
    /* proves: F-CTL */
    sbuf b = { 0 };
    CHECK(cmd("help", &b) && strstr(b.p, "rules add RULE") && strstr(b.p, "drain [DURATION]") &&
          strstr(b.p, "top [hosts|clients] [N] [bytes|conns|denied]"));   /* every order top takes */
    CHECK(b.len == strlen(b.p));                                  /* no NUL byte in the answer */
    CHECK(!cmd("top a b c d e", &b) && strstr(b.p, "unknown command"));   /* a sixth word */
    sbuf_free(&b);
    sbuf_init(&b, 100);                                           /* an answer larger than allowed */
    CHECK(!admin_command("help", &b) && !strcmp(b.p, "the answer is too large or out of memory") && !b.failed);
    CHECK(!cmd("help me", &b) && strstr(b.p, "unknown command or wrong arguments: 'help me'"));
    CHECK(!cmd("", &b) && strstr(b.p, "unknown command"));
    CHECK(!cmd("bogus", &b) && strstr(b.p, "'bogus' (try help)"));
    CHECK(account_init(0, true));
    CHECK(cmd("top", &b) && !strcmp(b.p, "accounting is off (account_max 0)\n"));
    CHECK(account_init(8, false));                                /* proves: F-PRIV-ACCOUNT */
    account_add("a.example", "10.0.0.1", 10, 20, false);
    CHECK(cmd("top clients", &b) && !strcmp(b.p, "accounting per client is off (account_clients no)\n"));
    CHECK(cmd("top", &b) && strstr(b.p, "a.example"));
    CHECK(cmd("stats", &b) && strstr(b.p, "\"accounting\":true,\"account_clients\":false,") &&
          strstr(b.p, "\"clients\":[]") && !strstr(b.p, "10.0.0.1"));
    CHECK(account_init(8, true));
    account_add("a.example", "10.0.0.1", 10, 20, false);
    account_add("b.example", "10.0.0.2", 1, 1, true);
    account_add("b.example", "10.0.0.2", 1, 1, false);
    CHECK(cmd("top", &b) && strstr(b.p, "HOST ") && strstr(b.p, "a.example") < strstr(b.p, "b.example"));
    CHECK(cmd("top conns", &b) && strstr(b.p, "b.example") < strstr(b.p, "a.example"));
    account_add("c.example", "10.0.0.3", 0, 0, true);
    account_add("c.example", "10.0.0.3", 0, 0, true);
    CHECK(cmd("top denied", &b) && strstr(b.p, "c.example") && strstr(b.p, "c.example") < strstr(b.p, "b.example") &&
          strstr(b.p, "b.example") < strstr(b.p, "a.example"));
    CHECK(cmd("top", &b) && strstr(b.p, "a.example") < strstr(b.p, "c.example"));
    CHECK(cmd("top clients 1", &b) && strstr(b.p, "CLIENT") && strstr(b.p, "10.0.0.1") && !strstr(b.p, "10.0.0.2"));
    CHECK(cmd("  top \t hosts  2 bytes", &b) && strstr(b.p, "a.example"));        /* blanks between words */
    CHECK(!cmd("top 0", &b) && strstr(b.p, "top: unknown argument '0'"));
    CHECK(!cmd("top 100001", &b) && strstr(b.p, "unknown argument '100001'"));
    CHECK(!cmd("top x", &b) && strstr(b.p, "unknown argument 'x'"));
    CHECK(!cmd("top x", &b) && strstr(b.p, "(hosts, clients, bytes, conns, denied or 1-"));
    CHECK(!cmd("top hosts 1 bytes extra", &b) && strstr(b.p, "unknown command"));
    CHECK(cmd("stats 1", &b) && strstr(b.p, "\"hosts\":[{\"host\":\"a.example\"") && !strstr(b.p, "b.example"));
    CHECK(cmd("stats 0", &b) && strstr(b.p, "\"hosts\":[]") && strstr(b.p, "\"accounting\":true,\"account_clients\":true,"));
    CHECK(!cmd("stats -1", &b) && strstr(b.p, "stats: N must be 0-100000"));
    CHECK(!cmd("stats 1 2", &b));
    CHECK(cmd("metrics", &b) && strstr(b.p, "titer_host_connections_total{host=\"b.example\"} 2\n"));
    CHECK(!cmd("kill", &b) && strstr(b.p, "unknown command"));
    CHECK(!cmd("kill x", &b) && strstr(b.p, "kill: expected a connection ID"));
    CHECK(!cmd("kill 0", &b) && strstr(b.p, "kill: expected a connection ID"));
    CHECK(!cmd("kill 5", &b) && strstr(b.p, "no connection 5"));             /* no titer running here */
    CHECK(!cmd("conns", &b) && strstr(b.p, "cannot list the connections"));
    CHECK(!cmd("drain soon", &b) && strstr(b.p, "drain: expected a duration"));
    CHECK(!cmd("rules", &b) && !cmd("rules show x", &b) && !cmd("rules del", &b) && !cmd("rules add", &b));
    CHECK(!cmd("rules del x", &b) && strstr(b.p, "rule not removed: expected a number"));
    CHECK(cmd("rules show", &b) && b.len == 0);                               /* no rules published */
    sbuf_free(&b);
    account_free();
}

static void http_req_u(const char *req, const px_users *users, sbuf *b)
{
    sbuf_free(b);
    sbuf_init(b, ADMIN_OUT_MAX);
    size_t n = strlen(req);
    char *exact = malloc(n ? n : 1);                        /* nothing beyond the head can be read unnoticed */
    memcpy(exact, req, n);
    admin_http(exact, n, users, b);
    free(exact);
}

static void http_req(const char *req, sbuf *b) { http_req_u(req, NULL, b); }

/* admin_http_route: its result and the N of /stats?top=N */
static int route(const char *req, const px_users *users, size_t *top)
{
    sbuf b;
    sbuf_init(&b, ADMIN_OUT_MAX);
    *top = (size_t)-1;
    int r = admin_http_route(req, strlen(req), users, top, &b);
    sbuf_free(&b);
    return r;
}

static void http(void)
{
    /* proves: F-ADMIN */
    sbuf b = { 0 };
    http_req("GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n", &b);
    static const char ok200[] = "HTTP/1.0 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\n";
    CHECK(!strncmp(b.p, ok200, sizeof ok200 - 1));
    char *body = strstr(b.p, "\r\n\r\n");
    char want[64];
    snprintf(want, sizeof want, "Content-Length: %zu\r\n", body ? strlen(body + 4) : 0);
    CHECK(body && strstr(b.p, want) && strstr(body, "titer_build_info{version="));
    http_req("GET /stats HTTP/1.0\r\n\r\n", &b);
    CHECK(strstr(b.p, "200 OK") && strstr(b.p, "application/json") && strstr(b.p, "\"connections\":{"));
    http_req("GET /stats?top=3 HTTP/1.0\r\n\r\n", &b);
    CHECK(strstr(b.p, "200 OK"));
    static const struct { const char *req, *status; } E[] = {
        { "POST /metrics HTTP/1.1\r\n\r\n", "405 Method Not Allowed" }, { "GETX /metrics HTTP/1.1\r\n\r\n", "405" },
        { "HEAD /metrics HTTP/1.1\r\n\r\n", "405" }, { "GET /metric HTTP/1.1\r\n\r\n", "404 Not Found" },
        { "GET /stats?top=x HTTP/1.1\r\n\r\n", "404" }, { "GET /stats?top=1x HTTP/1.1\r\n\r\n", "404" },
        { "GET /stats?top=123456789012345678901 HTTP/1.1\r\n\r\n", "404" },
        { "GET /stats/ HTTP/1.1\r\n\r\n", "404" }, { "GET /metrics HTTP/2.0\r\n\r\n", "400 Bad Request" },
        { "GET /metrics HTTP/1.10\r\n\r\n", "400" }, { "GET /metrics\r\n\r\n", "400" }, { "GET\r\n\r\n", "400" },
        { "", "400" }, { "GET  /metrics HTTP/1.1\r\n\r\n", "400" },
    };
    for (size_t i = 0; i < sizeof E / sizeof E[0]; i++) {
        http_req(E[i].req, &b);
        CHECK((!strncmp(b.p, "HTTP/1.0 ", 9) && strstr(b.p, E[i].status) == b.p + 9) ||
              (fprintf(stderr, "  '%s': %.40s\n", E[i].req, b.p), 0));
    }
    char lt[600];                                           /* a target longer than 255 bytes */
    snprintf(lt, sizeof lt, "GET /%0300d HTTP/1.1\r\n\r\n", 0);
    http_req(lt, &b);
    CHECK(strstr(b.p, "404"));
    snprintf(lt, sizeof lt, "GET /%0255d HTTP/1.1\r\n\r\n", 0);   /* 256 bytes: one too many */
    http_req(lt, &b);
    CHECK(strstr(b.p, "404"));
    snprintf(lt, sizeof lt, "GET /%0254d HTTP/1.1\r\n\r\n", 0);   /* 255 bytes: read, and not found */
    http_req(lt, &b);
    CHECK(strstr(b.p, "404"));
    /* /stats?top=N: N above ADMIN_HTTP_TOP_MAX is clamped (it was up to 100000 rows per list) */
    size_t top;
    CHECK(route("GET /stats?top=100001 HTTP/1.1\r\n\r\n", NULL, &top) == ADMIN_HTTP_STATS && top == 1000);
    CHECK(route("GET /stats?top=18446744073709551615 HTTP/1.1\r\n\r\n", NULL, &top) == ADMIN_HTTP_STATS && top == 1000);
    CHECK(route("GET /stats?top=1001 HTTP/1.1\r\n\r\n", NULL, &top) == ADMIN_HTTP_STATS && top == 1000);
    CHECK(route("GET /stats?top=1000 HTTP/1.1\r\n\r\n", NULL, &top) == ADMIN_HTTP_STATS && top == 1000);
    CHECK(route("GET /stats?top=999 HTTP/1.1\r\n\r\n", NULL, &top) == ADMIN_HTTP_STATS && top == 999);
    CHECK(route("GET /stats HTTP/1.1\r\n\r\n", NULL, &top) == ADMIN_HTTP_STATS && top == 20);
    CHECK(route("GET /metrics HTTP/1.1\r\n\r\n", NULL, &top) == ADMIN_HTTP_METRICS);
    sbuf_free(&b);
}

/* Basic "user:password" as a request head with one Authorization header */
static void basic_req(char *out, size_t cap, const char *method_target, const char *hdr, const char *cred)
{
    static const char A[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char enc[400];
    size_t n = strlen(cred), o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)(uint8_t)cred[i] << 16 | (i + 1 < n ? (uint32_t)(uint8_t)cred[i + 1] << 8 : 0) |
                     (i + 2 < n ? (uint8_t)cred[i + 2] : 0);
        enc[o++] = A[v >> 18 & 63];
        enc[o++] = A[v >> 12 & 63];
        enc[o++] = i + 1 < n ? A[v >> 6 & 63] : '=';
        enc[o++] = i + 2 < n ? A[v & 63] : '=';
    }
    enc[o] = '\0';
    snprintf(out, cap, "%s HTTP/1.1\r\nHost: x\r\n%s%s\r\n\r\n", method_target, hdr, enc);
}

static void login(void)
{
    /* proves: F-ADMIN-LOGIN */
    char path[] = "/tmp/titer-admin-users-XXXXXX", err[256];
    int fd = mkstemp(path);
    static const char U[] = "# admin endpoint\nprom:scrape-pw\nops:p:w:2\n";
    char longest[PX_USER_MAX + PX_PASS_MAX + 2];        /* the largest login: user 63, password 127 */
    memset(longest, 'u', PX_USER_MAX - 1);
    longest[PX_USER_MAX - 1] = ':';
    memset(longest + PX_USER_MAX, 'p', PX_PASS_MAX - 1);
    longest[PX_USER_MAX + PX_PASS_MAX - 1] = '\0';
    CHECK(fd >= 0 && write(fd, U, sizeof U - 1) == (ssize_t)(sizeof U - 1) &&
          write(fd, longest, strlen(longest)) == (ssize_t)strlen(longest) && write(fd, "\n", 1) == 1);
    close(fd);
    px_users *u = px_users_load(path, PX_USERS_MAX, err, sizeof err);
    unlink(path);
    CHECK(u != NULL);
    sbuf b = { 0 };
    char req[800];
    static const char ask[] = "HTTP/1.0 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"titer\"\r\n";
    size_t top;
    /* no login, a wrong one, an unknown user, a malformed header: 401 and nothing else */
    http_req_u("GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n", u, &b);
    CHECK(!strncmp(b.p, ask, sizeof ask - 1) && !strstr(b.p, "titer_"));
    static const char no[] = "\r\n\r\nauthorization required\n";         /* the whole body, no NUL after it */
    CHECK(b.len == strlen(b.p) && b.len > sizeof no && !strcmp(b.p + b.len - (sizeof no - 1), no));
    static const struct { const char *hdr, *cred; } BAD[] = {
        { "Authorization: Basic ", "prom:scrape-pX" }, { "Authorization: Basic ", "prom:scrape-pw " },
        { "Authorization: Basic ", "prom:" }, { "Authorization: Basic ", "nobody:scrape-pw" },
        { "Authorization: Basic ", "prom" }, { "Authorization: Basic ", ":scrape-pw" },
        { "Authorization: Bearer ", "prom:scrape-pw" }, { "Proxy-Authorization: Basic ", "prom:scrape-pw" },
        { "X-Authorization: Basic ", "prom:scrape-pw" }, { "Authorization: Basic ", "ops:p:w:" },
    };
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) {
        basic_req(req, sizeof req, "GET /metrics", BAD[i].hdr, BAD[i].cred);
        http_req_u(req, u, &b);
        /* an Authorization header that is not a login of the file: a failed login (backoff);
         * none at all (another header's name): asked for one, no failure */
        int want = !strncmp(BAD[i].hdr, "Authorization:", 14) ? ADMIN_HTTP_DENIED : ADMIN_HTTP_LOGIN;
        const char *body = want == ADMIN_HTTP_DENIED ? "\r\n\r\nlogin failed\n" : "\r\n\r\nauthorization required\n";
        CHECK((!strncmp(b.p, ask, sizeof ask - 1) && route(req, u, &top) == want && strstr(b.p, body)) ||
              (fprintf(stderr, "  login '%s%s': %.40s\n", BAD[i].hdr, BAD[i].cred, b.p), 0));
    }
    http_req_u("GET /metrics HTTP/1.1\r\nAuthorization: Basic cHJvbTpzY3JhcGUtcHc\r\n\r\n", u, &b);   /* no padding */
    CHECK(!strncmp(b.p, ask, sizeof ask - 1));
    /* the right login: the answer; the header name and scheme in any case; a password with ':' */
    basic_req(req, sizeof req, "GET /metrics", "Authorization: Basic ", "prom:scrape-pw");
    http_req_u(req, u, &b);
    CHECK(!strncmp(b.p, "HTTP/1.0 200 OK\r\n", 17) && strstr(b.p, "titer_build_info{version="));
    basic_req(req, sizeof req, "GET /stats?top=2", "aUTHORIZATION:   bAsIc   ", "ops:p:w:2");
    CHECK(route(req, u, &top) == ADMIN_HTTP_STATS && top == 2);
    basic_req(req, sizeof req, "GET /metrics", "Authorization: Basic ", longest);
    CHECK(route(req, u, &top) == ADMIN_HTTP_METRICS);
    /* the header line may end with a bare LF (RFC 9112 2.2); spaces and tabs after the value are
     * not part of it (RFC 9110 5.5) */
    char *crlf;
    basic_req(req, sizeof req, "GET /metrics", "Authorization: Basic ", "prom:scrape-pw");
    crlf = strstr(strstr(req, "Authorization"), "\r\n");
    memmove(crlf, crlf + 1, strlen(crlf + 1) + 1);
    CHECK(route(req, u, &top) == ADMIN_HTTP_METRICS);
    basic_req(req, sizeof req, "GET /metrics", "Authorization: Basic ", "prom:scrape-pw");
    crlf = strstr(strstr(req, "Authorization"), "\r\n");
    memmove(crlf + 3, crlf, strlen(crlf) + 1);
    memcpy(crlf, " \t ", 3);
    CHECK(route(req, u, &top) == ADMIN_HTTP_METRICS);
    /* two Authorization headers: refused, even when one is right (one guess per request) */
    basic_req(req, sizeof req, "GET /metrics", "Authorization: Basic eDp5\r\nAuthorization: Basic ", "prom:scrape-pw");
    CHECK(route(req, u, &top) == ADMIN_HTTP_DENIED);
    basic_req(req, sizeof req, "GET /metrics", "Authorization: Basic cHJvbTpzY3JhcGUtcHc=\r\nAuthorization: Basic ",
              "prom:scrape-pw");
    CHECK(route(req, u, &top) == ADMIN_HTTP_DENIED);
    /* the login comes before the method and the path: nothing is told without it */
    CHECK(route("POST /metrics HTTP/1.1\r\n\r\n", u, &top) == ADMIN_HTTP_LOGIN);
    CHECK(route("GET /nothing HTTP/1.1\r\n\r\n", u, &top) == ADMIN_HTTP_LOGIN);
    CHECK(route("GET /nothing HTTP/1.1\r\nAuthorization: Basic eDp5\r\n\r\n", u, &top) == ADMIN_HTTP_DENIED);
    basic_req(req, sizeof req, "POST /metrics", "Authorization: Basic ", "prom:scrape-pw");
    http_req_u(req, u, &b);
    CHECK(strstr(b.p, "405 Method Not Allowed") == b.p + 9);
    basic_req(req, sizeof req, "GET /nothing", "Authorization: Basic ", "prom:scrape-pw");
    http_req_u(req, u, &b);
    CHECK(strstr(b.p, "404 Not Found") == b.p + 9);
    /* without admin_users no login is asked for, and one given is ignored */
    basic_req(req, sizeof req, "GET /metrics", "Authorization: Basic ", "x:y");
    CHECK(route(req, NULL, &top) == ADMIN_HTTP_METRICS);
    sbuf_free(&b);
    px_users_free(u);
}

/* /metrics names the 10000 host names with the most bytes, however many rows there are: all of
 * account_max (up to 1000000) did not fit the 64 MiB of an answer, and every scrape failed */
static bool prom_valid(const char *t, char *why, size_t wl);

static void metrics_hosts(void)
{
    /* proves: F-METRICS F-ADMIN-LIMITS */
    enum { ROWS = 25000 };
    CHECK(account_init(ROWS + 10, false));
    char host[256];
    for (int i = 0; i < ROWS; i++) {
        snprintf(host, sizeof host, "h%06d.%043d", i, 0);              /* 51 bytes */
        account_add(host, NULL, (uint64_t)i + 1, 0, false);
    }
    /* denied hosts move no bytes: the denied family takes the hosts with the most denials, else these
     * three were missing (the 10000 largest by bytes have none) and the dashboard's denied hosts empty */
    for (int i = 0; i < 3; i++)
        for (int k = 0; k <= i; k++)
            account_add(i == 0 ? "d0.denied" : i == 1 ? "d1.denied" : "d2.denied", NULL, 0, 0, true);
    sbuf b;
    sbuf_init(&b, ADMIN_OUT_MAX);
    metrics_prometheus(&b);
    size_t fam[4] = { 0 };
    static const char *const F[] = { "titer_host_connections_total{", "titer_host_denied_total{",
                                     "titer_host_up_bytes_total{", "titer_host_down_bytes_total{" };
    for (const char *l = b.p; !b.failed && l && *l; l = strchr(l, '\n'), l = l ? l + 1 : NULL)
        for (int f = 0; f < 4; f++)
            fam[f] += !strncmp(l, F[f], strlen(F[f]));
    char top[400], cut[400];
    snprintf(top, sizeof top, "titer_host_up_bytes_total{host=\"h%06d.%043d\"} %d\n", ROWS - 1, 0, ROWS);
    snprintf(cut, sizeof cut, "{host=\"h%06d.%043d\"}", ROWS - 10001, 0);   /* the 10001st largest */
    char last[400];
    snprintf(last, sizeof last, "titer_host_up_bytes_total{host=\"h%06d.%043d\"} %d\n", ROWS - 10000, 0, ROWS - 9999);
    CHECK(!b.failed || (fprintf(stderr, "  /metrics with %d host rows: too large\n", ROWS), 0));
    CHECK(fam[0] == 10000 && fam[1] == 3 && fam[2] == 10000 && fam[3] == 10000);
    CHECK(!b.failed && strstr(b.p, "titer_host_denied_total{host=\"d2.denied\"} 3\n") &&
          strstr(b.p, "titer_host_denied_total{host=\"d1.denied\"} 2\n") &&
          strstr(b.p, "titer_host_denied_total{host=\"d0.denied\"} 1\n") &&
          !strstr(b.p, "titer_host_up_bytes_total{host=\"d0.denied\"}"));
    CHECK(!b.failed && strstr(b.p, top) && strstr(b.p, last) && !strstr(b.p, cut));
    char why[600] = "";
    CHECK(!b.failed && (prom_valid(b.p, why, sizeof why) || (fprintf(stderr, "  %s\n", why), 0)));
    sbuf_free(&b);
    /* /stats keeps every row up to its N */
    sbuf_init(&b, ADMIN_OUT_MAX);
    metrics_json(&b, 20000);
    size_t n = 0;
    for (const char *p = b.p; (p = strstr(p, "{\"host\":")); p++)
        n++;
    CHECK(!b.failed && n == 20000);
    sbuf_free(&b);
    account_free();
}

/* Prometheus text format: each family's # TYPE once, before its samples, and its samples together (a
 * histogram's as NAME_bucket, NAME_sum and NAME_count). */
static bool prom_valid(const char *t, char *why, size_t wl)
{
    char fam[256][64];
    bool hist[256] = { false };
    int nf = 0, cur = -1;
    for (const char *l = t; *l;) {
        size_t len = strcspn(l, "\n");
        char line[512];
        snprintf(line, sizeof line, "%.*s", (int)len, l);
        l += len + (l[len] == '\n');
        char name[64];
        if (!strncmp(line, "# HELP ", 7))
            continue;
        if (sscanf(line, "# TYPE %63s", name) == 1) {
            for (int i = 0; i < nf; i++)
                if (!strcmp(fam[i], name))
                    return snprintf(why, wl, "TYPE %s twice", name), false;
            if (nf == 256)
                return snprintf(why, wl, "more than 256 families"), false;
            snprintf(fam[nf], sizeof fam[nf], "%s", name);
            hist[nf] = strstr(line, " histogram") != NULL;
            cur = nf++;
            continue;
        }
        size_t nl = strcspn(line, "{ ");
        snprintf(name, sizeof name, "%.*s", (int)nl, line);
        if (cur >= 0 && hist[cur]) {                /* NAME_bucket, NAME_sum, NAME_count */
            size_t fl = strlen(fam[cur]);
            if (!strncmp(name, fam[cur], fl) && (!strcmp(name + fl, "_bucket") || !strcmp(name + fl, "_sum") ||
                                                  !strcmp(name + fl, "_count")))
                snprintf(name, sizeof name, "%.63s", fam[cur]);
        }
        if (cur < 0 || strcmp(name, fam[cur]))
            return snprintf(why, wl, "sample '%s' outside its family", line), false;
        const char *v = strrchr(line, ' ');
        /* an integer, or digits with one fraction (a histogram's sum in seconds) */
        size_t d = v && v[1] ? strspn(v + 1, "0123456789") : 0;
        bool ok = d && (!v[1 + d] || (v[1 + d] == '.' && v[2 + d] && strspn(v + 2 + d, "0123456789") == strlen(v + 2 + d)));
        if (!ok)
            return snprintf(why, wl, "value of '%s'", line), false;
    }
    return true;
}

static void metrics(void)
{
    /* proves: F-METRICS F-ACCOUNT */
    lb_params p = { 2, 3, 1000, true };
    lb_init(&p);
    struct sockaddr_storage a1, a2;
    socklen_t l;
    parse_sockaddr("10.0.0.1:443", &a1, &l);
    parse_sockaddr("[fd00::1]:8443", &a2, &l);
    backend *b1 = lb_backend(&a1), *b2 = lb_backend(&a2);
    /* the rules in force name both (GET /stats and /metrics list only the upstreams of those) */
    char rerr[256];
    ruleset *rs = rules_parse("* -> upstream 10.0.0.1:443,[fd00::1]:8443\n", "t", rerr, sizeof rerr);
    CHECK(rs || (fprintf(stderr, "  %s\n", rerr), 0));
    if (rs)
        rules_publish(rs);
    atomic_store(&b2->down, true);
    atomic_store(&b1->active, 7);
    CHECK(account_init(8, true));
    account_add("a.example", "10.0.0.1", 100, 200, false);
    account_add(NULL, "10.0.0.1", 1, 2, true);
    sbuf b;
    sbuf_init(&b, ADMIN_OUT_MAX);
    metrics_prometheus(&b);
    char why[600] = "";
    CHECK(prom_valid(b.p, why, sizeof why) || (fprintf(stderr, "  %s\n", why), 0));
    CHECK(strstr(b.p, "titer_backend_up{backend=\"10.0.0.1:443\"} 1\n") &&
          strstr(b.p, "titer_backend_up{backend=\"[fd00::1]:8443\"} 0\n") &&
          strstr(b.p, "titer_backend_active{backend=\"10.0.0.1:443\"} 7\n"));
    CHECK(strstr(b.p, "titer_host_up_bytes_total{host=\"a.example\"} 100\n") &&
          strstr(b.p, "titer_host_down_bytes_total{host=\"a.example\"} 200\n") &&
          strstr(b.p, "titer_host_denied_total{host=\"(none)\"} 1\n"));
    CHECK(strstr(b.p, "# TYPE titer_connections_active gauge\n") && strstr(b.p, "# TYPE titer_bytes_total counter\n"));
    sbuf_free(&b);
    sbuf_init(&b, ADMIN_OUT_MAX);
    metrics_json(&b, 5);
    const char *be = strstr(b.p, "\"backends\":[");          /* both, in table order, one comma between */
    CHECK(be && (!strncmp(be, "\"backends\":[{\"addr\":\"[fd00::1]:8443\",\"up\":false,\"active\":0},"
                              "{\"addr\":\"10.0.0.1:443\",\"up\":true,\"active\":7}],", 106) ||
                 !strncmp(be, "\"backends\":[{\"addr\":\"10.0.0.1:443\",\"up\":true,\"active\":7},"
                              "{\"addr\":\"[fd00::1]:8443\",\"up\":false,\"active\":0}],", 106)));
    CHECK(strstr(b.p, "\"hosts\":[{\"host\":\"a.example\",\"conns\":1,\"denied\":0,\"up\":100,\"down\":200},"
                      "{\"host\":\"(none)\",\"conns\":1,\"denied\":1,\"up\":1,\"down\":2}]"));
    CHECK(strstr(b.p, "\"clients\":[{\"client\":\"10.0.0.1\",\"conns\":2,\"denied\":1,\"up\":101,\"down\":202}]"));
    CHECK(b.len && b.p[b.len - 1] == '\n' && b.p[0] == '{');
    sbuf_free(&b);
    /* without accounting: no host families, and the JSON says so */
    account_free();
    sbuf_init(&b, ADMIN_OUT_MAX);
    metrics_prometheus(&b);
    CHECK(prom_valid(b.p, why, sizeof why) && !strstr(b.p, "titer_host_"));
    sbuf_free(&b);
    sbuf_init(&b, ADMIN_OUT_MAX);
    metrics_json(&b, 5);
    CHECK(strstr(b.p, "\"accounting\":false,\"account_clients\":false,\"hosts\":[],\"clients\":[]"));
    sbuf_free(&b);
    lb_reset();
}

static void buffers(void)
{
    /* proves: F-ADMIN */
    sbuf b;
    sbuf_init(&b, 10);
    sbuf_add(&b, "0123456789", 10);
    CHECK(!b.failed && b.len == 10 && !strcmp(b.p, "0123456789"));
    sbuf_add(&b, "x", 1);                                   /* past max: failed, the text kept */
    CHECK(b.failed && b.len == 10);
    sbuf_printf(&b, "%d", 1);
    CHECK(b.len == 10);
    sbuf_free(&b);
    sbuf_init(&b, 1 << 20);
    for (int i = 0; i < 3000; i++)                          /* grows across several sizes */
        sbuf_printf(&b, "%04d", i);
    CHECK(!b.failed && b.len == 12000 && !strncmp(b.p + 11996, "2999", 4) && b.p[12000] == '\0');
    sbuf_free(&b);
    sbuf_init(&b, 1 << 20);
    char big[600];
    memset(big, 'y', sizeof big - 1);
    big[sizeof big - 1] = '\0';
    sbuf_printf(&b, "%s", big);                             /* one piece longer than 511: refused */
    CHECK(b.failed);
    sbuf_free(&b);
    sbuf_init(&b, 1 << 20);
    big[511] = '\0';
    sbuf_printf(&b, "%s", big);                             /* 511 fit, 512 do not */
    CHECK(!b.failed && b.len == 511);
    big[511] = 'y';
    big[512] = '\0';
    sbuf_printf(&b, "%s", big);
    CHECK(b.failed && b.len == 511);
    sbuf_free(&b);
    sbuf_init(&b, 1 << 20);
    sbuf_printf(&b, "%s", "");                              /* nothing to add is not a failure */
    CHECK(!b.failed && b.len == 0);
    sbuf_free(&b);
    sbuf_init(&b, 1 << 20);
    sbuf_json_str(&b, "a\"b\\c\n\x01\x7f\xc3\xa9 \x1f");
    CHECK_STR(b.p, "a\\\"b\\\\c\\u000a\\u0001\x7f\xc3\xa9 \\u001f");
    sbuf_free(&b);
}

static void urls(void)
{
    /* proves: F-EVENTS */
    src_url u;
    char err[256], name[700];
    CHECK(http_url_parse("http://events.example/titer/deny?k=1&x=%20", &u, err, sizeof err));
    CHECK(u.kind == SRC_HTTP && u.port == 80 && !strcmp(u.host, "events.example") && !strcmp(u.key, "/titer/deny?k=1&x=%20"));
    CHECK(http_url_parse("http://[fd00::5]:8080/", &u, err, sizeof err) && u.port == 8080 && !strcmp(u.key, "/"));
    src_url_name(&u, name, sizeof name);
    CHECK_STR(name, "http://[fd00::5]:8080/");
    static const struct { const char *u, *e; } BAD[] = {
        { "https://h/x", "expected http://" }, { "http://h", "expected a path" }, { "http:///x", "missing or too long host" },
        { "http://h/a b", "path" }, { "http://h/a#b", "path" }, { "http://u@h/x", "host" }, { "http://h:0/x", "port" },
    };
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++)
        CHECK((!http_url_parse(BAD[i].u, &u, err, sizeof err) && strstr(err, BAD[i].e)) ||
              (fprintf(stderr, "  '%s': '%s'\n", BAD[i].u, err), 0));
    char lp[600] = "http://h/";
    memset(lp + 9, 'a', 510);                               /* "/" and 510: a path of 511 accepted, 512 refused */
    CHECK(http_url_parse(lp, &u, err, sizeof err) && strlen(u.key) == 511);
    lp[9 + 510] = 'a';
    CHECK(!http_url_parse(lp, &u, err, sizeof err));
}

static void redis_commands(void)
{
    /* proves: F-ACCOUNT-REDIS */
    char out[2048];
    size_t len = 0;
    int n = events_account_commands("titer:acct", "host", "a.example", 3, 0, 100, 7, out, sizeof out, &len);
    CHECK_EQ(n, 3);                                         /* denied 0: no command for it */
    out[len] = '\0';
    CHECK_STR(out, "*4\r\n$7\r\nHINCRBY\r\n$25\r\ntiter:acct:host:a.example\r\n$5\r\nconns\r\n$1\r\n3\r\n"
                   "*4\r\n$7\r\nHINCRBY\r\n$25\r\ntiter:acct:host:a.example\r\n$2\r\nup\r\n$3\r\n100\r\n"
                   "*4\r\n$7\r\nHINCRBY\r\n$25\r\ntiter:acct:host:a.example\r\n$4\r\ndown\r\n$1\r\n7\r\n");
    len = 0;
    CHECK_EQ(events_account_commands("p", "client", "fd00::1", 0, 0, 0, 0, out, sizeof out, &len), 0);
    CHECK_EQ(len, 0);
    len = 0;                                                /* the largest counter */
    CHECK_EQ(events_account_commands("p", "host", "h", 0, UINT64_MAX, 0, 0, out, sizeof out, &len), 1);
    out[len] = '\0';
    CHECK(strstr(out, "$20\r\n18446744073709551615\r\n") != NULL);
    char key[ACCT_HKEY_MAX + 8];                            /* a hash key that would be cut short: refused */
    memset(key, 'k', sizeof key - 1);
    key[sizeof key - 1] = '\0';
    len = 0;
    CHECK(events_account_commands("p", "host", key, 1, 0, 0, 0, out, sizeof out, &len) == -1 && len == 0);
    len = 0;                                                /* no room: refused, nothing half written counted */
    CHECK_EQ(events_account_commands("p", "host", "h", 1, 1, 1, 1, out, 60, &len), -1);
    /* the longest prefix (511) and host name (253): the hash key whole, and the four commands
     * fit the buffer the push uses; a key cut short would add to another host's hash */
    char pre[512], host[254], want[1000], big[4 * (ACCT_HKEY_MAX + 100)];
    memset(pre, 'p', 511);
    pre[511] = '\0';
    memset(host, 'h', 253);
    host[253] = '\0';
    snprintf(want, sizeof want, "$772\r\n%s:client:%s\r\n", pre, host);
    len = 0;
    CHECK_EQ(events_account_commands(pre, "client", host, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, big,
                                     sizeof big, &len), 4);
    big[len < sizeof big ? len : sizeof big - 1] = '\0';
    CHECK(strstr(big, want) != NULL && len == 3337);
}

/* An event destination that takes the request and answers one byte every 50 ms for 4 s, then
 * closes: each read is well within a source_timeout of 100 ms. */
typedef struct {
    int lfd;
    const char *first;          /* sent at once */
    atomic_int answering;       /* set once the request has arrived and the answer began */
} trickler;

static void *trickle(void *arg)
{
    trickler *t = arg;
    int c = accept(t->lfd, NULL, NULL);
    if (c < 0)
        return NULL;
    char got[4096];
    struct timeval tv = { 1, 0 };
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    (void)!recv(c, got, sizeof got, 0);
    send(c, t->first, strlen(t->first), MSG_NOSIGNAL);
    atomic_store(&t->answering, 1);
    for (int i = 0; i < 80 && send(c, "x", 1, MSG_NOSIGNAL) == 1; i++)
        usleep(50000);
    close(c);
    return NULL;
}

/* One event to a destination that trickles its answer: the delivery fails at 10 times
 * source_timeout (1 s), so events_stop (titer's stop) returns then, not after the 4 s of the
 * answer. */
static void slow_sink(const char *scheme, const char *path, const char *first)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    trickler t = { socket(AF_INET, SOCK_STREAM, 0), first, 0 };
    CHECK(t.lfd >= 0 && bind(t.lfd, (struct sockaddr *)&a, sizeof a) == 0 && listen(t.lfd, 4) == 0 &&
          getsockname(t.lfd, (struct sockaddr *)&a, &al) == 0);
    static config c;
    config_defaults(&c);
    c.source_timeout_ms = 100;
    snprintf(c.events[0], sizeof c.events[0], "%s://127.0.0.1:%u/%s", scheme, ntohs(a.sin_port), path);
    c.n_events = 1;
    pthread_t th;
    CHECK(pthread_create(&th, NULL, trickle, &t) == 0);
    char err[300];
    events_stats_t before, after;
    events_stats(&before);
    CHECK(events_start(&c, err, sizeof err));
    events_push("{\"result\":\"denied\"}", 19);
    for (int i = 0; i < 200 && !atomic_load(&t.answering); i++)   /* the delivery is under way: at most 2 s */
        usleep(10000);
    CHECK(atomic_load(&t.answering));
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    events_stop();
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double secs = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    CHECK(secs < 2.0 || (fprintf(stderr, "  %s: events_stop took %.2f s\n", scheme, secs), 0));
    events_stats(&after);
    CHECK_EQ(after.failed - before.failed, 1);
    pthread_join(th, NULL);
    close(t.lfd);
}

static void delivery_deadline(void)
{
    /* proves: F-EVENTS */
    slow_sink("redis", "titer-events", "$8000\r\n");
    slow_sink("http", "deny", "HTTP/1.1 200 OK\r\n");
}

int main(void)
{
    commands();
    http();
    login();
    metrics();
    metrics_hosts();
    buffers();
    urls();
    redis_commands();
    delivery_deadline();
    return T_DONE();
}
