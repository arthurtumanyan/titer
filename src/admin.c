/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <ctype.h>
#include <ifaddrs.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stddef.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#if defined(__OpenBSD__) || defined(__FreeBSD__)
#include <pwd.h>
#endif
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#ifdef __FreeBSD__
#include <sys/param.h>
#include <sys/ucred.h>                          /* struct xucred: LOCAL_PEERCRED */
#endif
#include <time.h>
#include <unistd.h>

#include "priv.h"
#include "account.h"
#include "admin.h"
#include "clientaddr.h"
#include "evq.h"
#include "feature.h"
#include "titer.h"
#include "live.h"
#include "log.h"
#include "metrics.h"
#include "proxy.h"
#include "handover.h"
#include "quicrelay.h"
#include "sources.h"
#include "upgrade.h"
#include "users.h"
#include "util.h"

#define TOP_DEFAULT 20
#define TOP_MAX 100000                  /* titerctl; the HTTP endpoint: ADMIN_HTTP_TOP_MAX */

static int g_tcp = -1, g_unix = -1, g_ev = -1, g_ev_r = -1;   /* g_ev written once at the stop, g_ev_r polled */
static char g_unix_path[CFG_PATH_MAX];
static bool g_unix_handed;                  /* the previous titer's socket: its path until this one serves */
static pthread_t g_th_ctl, g_th_http;
static bool g_ctl_running, g_http_running;

/* ---- commands ------------------------------------------------------------------ */
static bool num_arg(const char *s, uint64_t max, uint64_t *v)
{
    return s && parse_uint(s, max, v);
}

static void top_text(sbuf *out, enum acc_table t, size_t n, enum acc_order by)
{
    if (!account_enabled()) {
        sbuf_printf(out, "accounting is off (account_max 0)\n");
        return;
    }
    if (t == ACC_CLIENTS && !account_clients_enabled()) {
        sbuf_printf(out, "accounting per client is off (account_clients no)\n");
        return;
    }
    acc_row *r = malloc(n * sizeof *r);
    if (!r) {
        out->failed = true;
        return;
    }
    size_t got = account_top(t, by, r, n);
    sbuf_printf(out, "%-40s %12s %10s %16s %16s\n", t == ACC_HOSTS ? "HOST" : "CLIENT", "CONNS", "DENIED", "UP", "DOWN");
    for (size_t i = 0; i < got; i++)
        sbuf_printf(out, "%-40s %12llu %10llu %16llu %16llu\n", r[i].key, (unsigned long long)r[i].conns,
                    (unsigned long long)r[i].denied, (unsigned long long)r[i].up, (unsigned long long)r[i].down);
    free(r);
}

static const char HELP[] =
    "stats [N]                         counters and the top N hosts and clients, as JSON\n"
    "metrics                           counters in the Prometheus text format\n"
    "top [hosts|clients] [N] [bytes|conns|denied]  the N largest (default: hosts, 20, bytes)\n"
    "conns                             open connections and QUIC flows: ID LISTENER CLIENT DST HOST STATE ...\n"
    "kill ID                           close one connection (reset both sides) or end one QUIC flow\n"
    "reload                            read titer.conf and every rule source again (as SIGHUP)\n"
    "drain [DURATION]                  stop accepting; exit when the open connections end (or after DURATION)\n"
    "upgrade                           start the binary again, hand the sockets over and drain (as SIGUSR2)\n"
    "rules show                        every rule in use, as written, with its origin\n"
    "rules add RULE                    add a rule ahead of all others (kept until titer stops)\n"
    "rules del N                       remove the N-th rule added with 'rules add'\n"
    "lists                             every list: its source, format and the entries added with 'list add'\n"
    "list add NAME PATTERN             add a host pattern to list NAME (kept until titer stops)\n"
    "list del NAME PATTERN             remove a pattern added with 'list add'\n"
    "status                            the version\n"
    "help                              this list\n";

bool admin_command(const char *line, sbuf *out)
{
    char buf[ADMIN_REQ_MAX], *w[5] = { 0 };
    int n = 0;
    snprintf(buf, sizeof buf, "%s", line);
    const char *rest = NULL;                    /* "rules add": the rule, as written */
    for (char *p = buf; n < 5;) {
        p += strspn(p, " \t");
        if (!*p)
            break;
        if (n == 2 && w[0] && !strcmp(w[0], "rules") && !strcmp(w[1], "add")) {
            rest = line + (p - buf);
            break;
        }
        w[n++] = p;
        p += strcspn(p, " \t");
        if (*p)
            *p++ = '\0';
    }
    const char *c = w[0] ? w[0] : "";
    uint64_t v;
    char err[1024];
    if (!strcmp(c, "help") && n == 1) {
        sbuf_add(out, HELP, sizeof HELP - 1);
    } else if (!strcmp(c, "stats") && n <= 2) {
        if (n == 2 && !num_arg(w[1], TOP_MAX, &v)) {
            sbuf_printf(out, "stats: N must be 0-%d", TOP_MAX);
            return false;
        }
        metrics_json(out, n == 2 ? (size_t)v : TOP_DEFAULT);
    } else if (!strcmp(c, "metrics") && n == 1) {
        metrics_prometheus(out);
    } else if (!strcmp(c, "top") && n <= 4) {
        enum acc_table t = ACC_HOSTS;
        enum acc_order by = ACC_BY_BYTES;
        size_t cnt = TOP_DEFAULT;
        for (int i = 1; i < n; i++) {
            if (!strcmp(w[i], "hosts")) t = ACC_HOSTS;
            else if (!strcmp(w[i], "clients")) t = ACC_CLIENTS;
            else if (!strcmp(w[i], "bytes")) by = ACC_BY_BYTES;
            else if (!strcmp(w[i], "conns")) by = ACC_BY_CONNS;
            else if (!strcmp(w[i], "denied")) by = ACC_BY_DENIED;
            else if (num_arg(w[i], TOP_MAX, &v) && v) cnt = (size_t)v;
            else {
                sbuf_printf(out, "top: unknown argument '%.64s' (hosts, clients, bytes, conns, denied or 1-%d)", w[i],
                            TOP_MAX);
                return false;
            }
        }
        top_text(out, t, cnt, by);
    } else if (!strcmp(c, "conns") && n == 1) {
        /* the workers' connections, then the QUIC flows and those the kernel carries */
        if (!proxy_conns(out, false) || !quic_conns(out, false) || !handover_conns(out)) {
            sbuf_printf(out, "cannot list the connections");
            return false;
        }
    } else if (!strcmp(c, "kill") && n == 2) {
        if (!num_arg(w[1], UINT64_MAX, &v) || !v) {
            sbuf_printf(out, "kill: expected a connection ID (see conns)");
            return false;
        }
        if (!proxy_kill(v) && !quic_kill(v) && !handover_kill(v)) {              /* one counter: the id is in one place at most */
            sbuf_printf(out, "no connection %llu", (unsigned long long)v);
            return false;
        }
        sbuf_printf(out, "connection %llu closed\n", (unsigned long long)v);
    } else if (!strcmp(c, "reload") && n == 1) {
        int r = sources_reload_now(err, sizeof err);
        if (r < 0) {                                /* the admin thread does not wait for a slow source */
            sbuf_printf(out, "%.400s", err);
            return false;
        }
        if (!r) {
            sbuf_printf(out, "not reloaded, the configuration and rules in use stay: %.400s", err);
            return false;
        }
        if (err[0])
            sbuf_printf(out, "reloaded; changed but kept until titerctl upgrade: %.400s\n", err);
        else
            sbuf_printf(out, "reloaded\n");
    } else if (!strcmp(c, "drain") && n <= 2) {
        if (n == 2 && !parse_duration_ms(w[1], &v)) {
            sbuf_printf(out, "drain: expected a duration such as 30s or 5m");
            return false;
        }
        if (n == 1) {
            const config *lc = live_acquire();      /* drain_timeout as reloaded */
            v = lc ? lc->drain_timeout_ms : 0;
            live_release(lc);
        }
        proxy_drain(v);
        sbuf_printf(out, "draining\n");
    } else if (!strcmp(c, "upgrade") && n == 1) {
        if (!FEAT_upgrade) {
            sbuf_printf(out, "upgrade: %s", FEAT_MISSING("upgrade"));
            return false;
        }
        proxy_upgrade();
        sbuf_printf(out, "upgrade started; the log has the outcome\n");
    } else if (!strcmp(c, "rules") && n == 2 && !strcmp(w[1], "show")) {
        sources_rules_show(out);
    } else if (!strcmp(c, "rules") && n == 2 && !strcmp(w[1], "add") && rest) {
        if (!sources_overlay_add(rest, err, sizeof err)) {
            sbuf_printf(out, "rule not added: %.400s", err);
            return false;
        }
        sbuf_printf(out, "rule added\n");
    } else if (!strcmp(c, "lists") && n == 1) {
        sources_lists_show(out);
    } else if (!strcmp(c, "list") && n == 4 && (!strcmp(w[1], "add") || !strcmp(w[1], "del"))) {
        bool add = !strcmp(w[1], "add");
        if (!sources_list_change(w[2], w[3], add, err, sizeof err)) {
            sbuf_printf(out, "not %s: %.400s", add ? "added" : "removed", err);
            return false;
        }
        sbuf_printf(out, "%s\n", add ? "added" : "removed");
    } else if (!strcmp(c, "status") && n == 1) {
        sbuf_printf(out, "version      titer %s\n", TITER_VERSION);
        if (*titer_build_note())
            sbuf_printf(out, "build        %s\n", titer_build_note());
    } else if (!strcmp(c, "rules") && n == 3 && !strcmp(w[1], "del")) {
        if (!num_arg(w[2], UINT32_MAX, &v) || !sources_overlay_del((uint32_t)v, err, sizeof err)) {
            sbuf_printf(out, "rule not removed: %.400s", num_arg(w[2], UINT32_MAX, &v) ? err : "expected a number");
            return false;
        }
        sbuf_printf(out, "rule removed\n");
    } else {
        sbuf_printf(out, "unknown command or wrong arguments: '%.64s' (try help)", line);
        return false;
    }
    if (out->failed) {
        out->failed = false;
        out->len = 0;
        if (out->p)
            out->p[0] = '\0';
        sbuf_printf(out, "the answer is too large or out of memory");
        return false;
    }
    return true;
}

/* ---- HTTP ------------------------------------------------------------------------- */
static atomic_uint_fast64_t g_refused[ADMIN_REFUSED_KINDS], g_renders[2];

void admin_get_stats(admin_stats *s)
{
    for (int i = 0; i < ADMIN_REFUSED_KINDS; i++)
        s->refused[i] = atomic_load(&g_refused[i]);
    s->renders_metrics = atomic_load(&g_renders[0]);
    s->renders_stats = atomic_load(&g_renders[1]);
}

const char *const admin_refused_name[ADMIN_REFUSED_KINDS] = { "auth", "limit", "rate", "backoff", "auth-rate",
};

static void http_head(sbuf *out, const char *status, const char *type, size_t blen, const char *extra)
{
    sbuf_printf(out, "HTTP/1.0 %s\r\n%sContent-Type: %s\r\nContent-Length: %zu\r\nCache-Control: no-store\r\n"
                "Connection: close\r\n\r\n", status, extra, type, blen);
}

static void http_reply(sbuf *out, const char *status, const char *type, const char *body, size_t blen)
{
    http_head(out, status, type, blen, "");
    sbuf_add(out, body, blen);
}

static bool name_is(const char *p, size_t n, const char *lower)
{
    return n == strlen(lower) && !strncasecmp(p, lower, n);
}

/* The login of a request: 1 for exactly one "Authorization: Basic BASE64(user:password)" (RFC 7617)
 * with a login of users, 0 without an Authorization header (a browser's first request), -1 for any
 * other (a wrong login, another scheme; a second Authorization header: one guess per request).
 * users NULL: only whether the request has an Authorization header (1) or not (0). */
static int authorized(const char *head, size_t len, const px_users *users)
{
    const char *p = memchr(head, '\n', len), *end = head + len;
    int seen = 0;
    bool ok = false;
    for (p = p ? p + 1 : end; p < end;) {
        const char *eol = memchr(p, '\n', (size_t)(end - p));
        const char *le = eol ? eol : end;
        if (le > p && le[-1] == '\r')
            le--;
        if (le == p)
            break;                              /* the empty line: end of the head */
        const char *c = memchr(p, ':', (size_t)(le - p));
        if (c && name_is(p, (size_t)(c - p), "authorization")) {
            const char *v = c + 1, *ve = le;
            while (v < ve && (*v == ' ' || *v == '\t'))
                v++;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t'))
                ve--;
            char cred[PX_USER_MAX + PX_PASS_MAX + 2];
            const char *tok = v + 6;            /* "Basic" 1*SP token68 (RFC 7235) */
            ok = false;
            if (users && ve - v > 6 && name_is(v, 6, "basic ")) {
                while (tok < ve && *tok == ' ')
                    tok++;
                char *colon = NULL;
                if (px_base64_decode(tok, (size_t)(ve - tok), cred, sizeof cred) && (colon = strchr(cred, ':')) &&
                    (size_t)(colon - cred) < PX_USER_MAX && strlen(colon + 1) < PX_PASS_MAX) {
                    *colon = '\0';
                    ok = px_users_check(users, cred, colon + 1);
                }
            }
            explicit_bzero(cred, sizeof cred);
            seen++;
        }
        p = eol ? eol + 1 : end;
    }
    if (!users)
        return seen > 0;
    return seen == 0 ? 0 : seen == 1 && ok ? 1 : -1;
}

/* The login a request sends, for the login backoff (login_counted): "b:USER" for one Basic login (USER as sent), "t"
 * for one login of another scheme (a token or a session: random, not found by guessing), "-" for none, "x" for
 * several or a Basic one that does not decode. Only the head is read. */
static void login_who(const char *head, size_t len, char *who, size_t cap)
{
    const char *p = memchr(head, '\n', len), *end = head + len;
    int seen = 0;
    snprintf(who, cap, "-");
    for (p = p ? p + 1 : end; p < end;) {
        const char *eol = memchr(p, '\n', (size_t)(end - p));
        const char *le = eol ? eol : end;
        if (le > p && le[-1] == '\r')
            le--;
        if (le == p)
            break;
        const char *c = memchr(p, ':', (size_t)(le - p));
        if (c && name_is(p, (size_t)(c - p), "authorization")) {
            const char *v = c + 1, *ve = le;
            while (v < ve && (*v == ' ' || *v == '\t'))
                v++;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t'))
                ve--;
            snprintf(who, cap, "t");
            if (ve - v > 6 && name_is(v, 6, "basic ")) {
                char cred[PX_USER_MAX + PX_PASS_MAX + 2];
                const char *tok = v + 6;
                char *colon = NULL;
                while (tok < ve && *tok == ' ')
                    tok++;
                if (px_base64_decode(tok, (size_t)(ve - tok), cred, sizeof cred) && (colon = strchr(cred, ':')) &&
                    (size_t)(colon - cred) + 3 <= cap) {
                    memcpy(who, "b:", 2);       /* a longer user is no login of admin_users: "x" */
                    memcpy(who + 2, cred, (size_t)(colon - cred));
                    who[2 + (colon - cred)] = '\0';
                } else {
                    snprintf(who, cap, "x");
                }
                explicit_bzero(cred, sizeof cred);
            }
            seen++;
        }
        p = eol ? eol + 1 : end;
    }
    if (seen > 1)
        snprintf(who, cap, "x");
}

int admin_http_route(const char *head, size_t len, const px_users *users, size_t *top, sbuf *out)
{
    /* request line: METHOD SP TARGET SP HTTP/1.x CRLF */
    const char *eol = memchr(head, '\r', len), *sp1 = memchr(head, ' ', len);
    const char *sp2 = sp1 ? memchr(sp1 + 1, ' ', (size_t)(head + len - sp1 - 1)) : NULL;
    if (!eol || !sp1 || !sp2 || sp2 > eol || (size_t)(eol - sp2 - 1) != 8 || memcmp(sp2 + 1, "HTTP/1.", 7)) {
        http_reply(out, "400 Bad Request", "text/plain", "bad request\n", 12);
        return ADMIN_HTTP_REPLY;
    }
    int login = users ? authorized(head, len, users) : 1;     /* every request, before anything is revealed */
    if (login <= 0) {
        static const char none[] = "authorization required\n", bad[] = "login failed\n";
        const char *no = login ? bad : none;
        http_head(out, "401 Unauthorized", "text/plain", strlen(no), "WWW-Authenticate: Basic realm=\"titer\"\r\n");
        sbuf_add(out, no, strlen(no));
        return login ? ADMIN_HTTP_DENIED : ADMIN_HTTP_LOGIN;
    }
    if (sp1 - head != 3 || memcmp(head, "GET", 3)) {
        http_reply(out, "405 Method Not Allowed", "text/plain", "only GET\n", 9);
        return ADMIN_HTTP_REPLY;
    }
    char target[256];
    size_t tl = (size_t)(sp2 - sp1 - 1);
    uint64_t v = TOP_DEFAULT;
    if (tl < sizeof target) {
        memcpy(target, sp1 + 1, tl);
        target[tl] = '\0';
        if (!strcmp(target, "/metrics"))
            return ADMIN_HTTP_METRICS;
        if (!strcmp(target, "/stats") || (!strncmp(target, "/stats?top=", 11) && parse_uint(target + 11, UINT64_MAX, &v))) {
            *top = v > ADMIN_HTTP_TOP_MAX ? ADMIN_HTTP_TOP_MAX : (size_t)v;    /* larger values: clamped */
            return ADMIN_HTTP_STATS;
        }
    }
    http_reply(out, "404 Not Found", "text/plain", "not found\n", 10);
    return ADMIN_HTTP_REPLY;
}

static void render(int kind, size_t top, sbuf *body)
{
    if (kind == ADMIN_HTTP_METRICS) {
        atomic_fetch_add(&g_renders[0], 1);     /* counted first: the body counts itself */
        metrics_prometheus(body);
    } else {
        atomic_fetch_add(&g_renders[1], 1);
        metrics_json(body, top);
    }
}

static const char *type_of(int kind)
{
    return kind == ADMIN_HTTP_METRICS ? "text/plain; version=0.0.4" : "application/json";
}

static void body_reply(sbuf *out, int kind, const sbuf *body)
{
    if (body->failed) {
        http_reply(out, "500 Internal Server Error", "text/plain", "too large\n", 10);
        return;
    }
    http_head(out, "200 OK", type_of(kind), body->len, "");
}

void admin_http(const char *head, size_t len, const px_users *users, sbuf *out)
{
    size_t top = 0;
    int kind = admin_http_route(head, len, users, &top, out);
    if (kind != ADMIN_HTTP_METRICS && kind != ADMIN_HTTP_STATS)
        return;
    sbuf body;
    sbuf_init(&body, ADMIN_OUT_MAX);
    render(kind, top, &body);
    body_reply(out, kind, &body);
    if (!body.failed)
        sbuf_add(out, body.p ? body.p : "", body.len);
    sbuf_free(&body);
}

/* The length of the head (with its empty line) of a request in req[0..len), 0 while incomplete */
static size_t head_len(const char *req, size_t len)
{
    const char *e = memmem(req, len, "\r\n\r\n", 4);
    return e ? (size_t)(e - req) + 4 : 0;
}

/* ---- the threads -------------------------------------------------------------------- */
static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* Read until the end mark (a newline), within the deadline. */
static ssize_t read_request(int fd, char *buf, size_t cap, uint64_t deadline)
{
    size_t len = 0;
    for (;;) {
        buf[len] = '\0';
        if (memchr(buf, '\n', len) != NULL)
            return (ssize_t)len;
        uint64_t now = mono_ms();
        if (len == cap - 1 || now >= deadline)
            return -1;
        struct pollfd pf = { .fd = fd, .events = POLLIN };
        int left = now < deadline ? (int)(deadline - now) : 0;    /* never negative (= no limit) */
        if (poll(&pf, 1, left) != 1)
            return -1;
        ssize_t k = recv(fd, buf + len, cap - 1 - len, MSG_DONTWAIT);
        if (k == 0 || (k < 0 && errno != EAGAIN && errno != EINTR))
            return -1;
        if (k > 0)
            len += (size_t)k;
    }
}

static void write_all(int fd, const char *p, size_t n, uint64_t deadline)
{
    while (n) {
        uint64_t now = mono_ms();
        struct pollfd pf = { .fd = fd, .events = POLLOUT };
        if (now >= deadline || poll(&pf, 1, (int)(deadline - now)) != 1)
            return;
        ssize_t k = send(fd, p, n, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (k > 0) {
            p += k;
            n -= (size_t)k;
        } else if (errno != EAGAIN && errno != EINTR) {
            return;
        }
    }
}

/* input left unread would make the close a reset, and the client could lose the answer: end the
 * answer, then drop what is already there (at most 64 KiB) */
static void close_conn(int fd)
{
    shutdown(fd, SHUT_WR);
    char junk[4096];
    for (int k = 0; k < 16 && recv(fd, junk, sizeof junk, MSG_DONTWAIT) > 0; k++)
        ;
    close(fd);
}

/* Commands that change something are logged with who asked (an audit trail). */
static bool changes(const char *line)
{
    static const char *const ro[] = { "stats", "metrics", "top", "conns", "help", "rules show", "lists" };
    line += strspn(line, " \t");
    for (size_t i = 0; i < sizeof ro / sizeof ro[0]; i++) {
        size_t l = strlen(ro[i]);
        if (!strncmp(line, ro[i], l) && (!line[l] || line[l] == ' ' || line[l] == '\t'))
            return false;
    }
    return true;
}

/* The user of the process at the other end of the control socket, and its pid where the kernel tells it
 * (SO_PEERCRED on Linux and OpenBSD, LOCAL_PEERCRED on FreeBSD; getpeereid(2) elsewhere gives the user only: -1). */
static bool peer_user(int fd, uid_t *uid, long *pid)
{
    *pid = -1;
#ifdef SO_PEERCRED
#ifdef __OpenBSD__
    struct sockpeercred cr = { 0 };             /* OpenBSD's SO_PEERCRED: uid, gid and pid */
#else
    struct ucred cr = { 0 };
#endif
    socklen_t cl = sizeof cr;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &cl) != 0)
        return false;
    *uid = cr.uid;
    *pid = cr.pid;
    return true;
#elif defined(__FreeBSD__) && defined(LOCAL_PEERCRED)
    struct xucred xu;                           /* its cr_pid: the process that connected */
    socklen_t xl = sizeof xu;
    memset(&xu, 0, sizeof xu);
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &xu, &xl) != 0 || xu.cr_version != XUCRED_VERSION)
        return false;
    *uid = xu.cr_uid;
    *pid = xu.cr_pid > 0 ? (long)xu.cr_pid : -1;
    return true;
#else
    gid_t gid;
    return getpeereid(fd, uid, &gid) == 0;
#endif
}

static void serve(int fd)
{
    static char req[ADMIN_REQ_MAX + 1];
    uid_t uid = (uid_t)-1;
    long pid;
    uint64_t deadline = mono_ms() + ADMIN_TIMEOUT_MS;
    sbuf out, ans;
    sbuf_init(&out, ADMIN_OUT_MAX);
    sbuf_init(&ans, ADMIN_OUT_MAX + 256);
    bool refused = !peer_user(fd, &uid, &pid) || (uid != 0 && uid != geteuid());
    /* the request is read first, also from a peer that is refused: answering and closing while
     * it is still writing would make its write fail, and it would not see the answer */
    ssize_t n = read_request(fd, req, sizeof req, deadline);
    if (refused) {
        static const char no[] = "ERR permission denied: only root and titer's user may use this socket\n";
        log_warn("admin_socket: uid %u (pid %ld) refused: only root and titer's user may use it",
                 (unsigned)uid, pid);
        write_all(fd, no, sizeof no - 1, n < 0 ? mono_ms() + ADMIN_TIMEOUT_MS : deadline);
        goto done;
    }
    if (n < 0) {
        static const char bad[] = "ERR no complete request line within 2 s (at most 8191 bytes)\n";
        write_all(fd, bad, sizeof bad - 1, mono_ms() + ADMIN_TIMEOUT_MS);   /* the read's deadline is over */
        goto done;
    }
    req[strcspn(req, "\r\n")] = '\0';
    bool ok = admin_command(req, &out);
    if (changes(req))
        log_info("titerctl (uid %u, pid %ld): %.200s: %s%.300s", (unsigned)uid, pid, req,
                 ok ? "done" : "refused: ", ok ? "" : (out.p ? out.p : ""));
    if (ok)
        sbuf_add(&ans, "OK\n", 3);
    else
        sbuf_add(&ans, "ERR ", 4);
    sbuf_add(&ans, out.p ? out.p : "", out.len);
    if (!ok)
        sbuf_add(&ans, "\n", 1);
    if (!ans.failed)
        write_all(fd, ans.p, ans.len, mono_ms() + ADMIN_TIMEOUT_MS);
done:
    sbuf_free(&out);
    sbuf_free(&ans);
}

/* The control socket's thread: one titerctl request at a time, each within 2 s. HTTP clients
 * are served by a thread of their own and cannot delay it. */
static void *ctl_main(void *arg)
{
    (void)arg;
    thread_signals();
    struct pollfd pf[2] = { { .fd = g_ev_r, .events = POLLIN }, { .fd = g_unix, .events = POLLIN } };
    for (;;) {
        /* after accept ran out of descriptors or memory the socket is left out of one poll of ACCEPT_PAUSE_MS */
        if (poll(pf, 2, pf[1].fd < 0 ? ACCEPT_PAUSE_MS : -1) < 0 && errno != EINTR)
            break;
        if (pf[0].revents)
            break;
        if (pf[1].fd < 0) {
            pf[1].fd = g_unix;
            continue;
        }
        if (pf[1].revents & POLLIN) {
            int fd = accept4(g_unix, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (fd < 0 && accept_exhausted(errno))
                pf[1].fd = -1;
            if (fd >= 0) {
                serve(fd);
                close_conn(fd);
            }
        }
    }
    return NULL;
}

/* ---- the HTTP thread: every connection non-blocking in one poll loop -------------------- */
typedef struct {
    unsigned refs;                              /* the cache's and the connections' */
    sbuf     b;
} body_t;

typedef struct {
    int      kind;                              /* ADMIN_HTTP_METRICS or _STATS; 0: unused */
    size_t   top;
    uint64_t at;                                /* rendered (monotonic ms) */
    body_t  *body;
} cache_ent;

typedef struct {
    bool     used;
    uint8_t  key[17];                           /* family, then the IPv4 address or the IPv6 /64 */
    unsigned conns;                             /* open now */
    uint64_t seen;                              /* last connection (monotonic ms) */
    uint64_t tokens, refill;                    /* the request bucket, in thousandths of a request */
    unsigned fails;                             /* failed logins in a row */
    uint64_t last_fail, blocked_until;
    uint64_t last_ok;                           /* the last good login (0: none) */
    uint64_t fail_who;                          /* the login (login_who, hashed) of its failures since the first ... */
    bool     fail_mixed;                        /* ... and whether they were of more than one login */
    uint64_t net_row;                           /* the row of its network's failures it counts in (prefix_ent.row) */
} client_ent;

/* The failed logins of a network (IPv4 /24, IPv6 /48) together: an attacker with many addresses of one
 * network (a /48 holds 65536 /64s) shares one backoff, which a client that logged in well lately does
 * not wait for. */
typedef struct {
    bool     used;
    uint8_t  key[17];                           /* family, then the IPv4 /24 or the IPv6 /48 */
    uint64_t seen;
    unsigned fails;
    uint64_t last_fail, blocked_until;
    unsigned addrs;                             /* distinct addresses failing in this row of failures */
    uint64_t row;                               /* the row's number (hstate.rows; 0: none yet) */
    unsigned checks;                            /* logins of untrusted addresses still checked in this backoff */
} prefix_ent;

typedef struct {
    int      fd;
    int      client;                            /* index in the client table */
    uint8_t  pkey[17];                          /* the network's key (prefix_key), looked up again at the request */
    uint64_t deadline;
    char    *req;                               /* while the request is read: cap bytes */
    size_t   len, cap;
    char     addr[64];                          /* the client's address, for the log */
    sbuf     out;                               /* the reply head, or a whole short reply */
    body_t  *body;                              /* then this body (NULL: none) */
    size_t   off;                               /* sent of out and body together */
    uint64_t who;                               /* the login it sends, hashed (who_hash): its failure or success is
                                                 * counted for this login */
} hconn;

/* The request read so far, overwritten and freed: it may hold a password (a login) or a token. */
static void req_free(hconn *c)
{
    if (c->req)
        explicit_bzero(c->req, c->cap);
    free(c->req);
    c->req = NULL;
}

/* recv() on a connection, through its TLS session when it has one: bytes, 0 at the end, -1 with errno (EAGAIN:
 * again when the socket allows what tls_ev names, or anything for a plain connection) */
static ssize_t hc_recv(hconn *c, void *buf, size_t n)
{
    return recv(c->fd, buf, n, MSG_DONTWAIT);
}

/* send() on a connection, through its TLS session when it has one (a record's worth at most at a time) */
static ssize_t hc_send(hconn *c, const void *p, size_t n, int flags)
{
    return send(c->fd, p, n, flags);
}

typedef struct {
    int        lfd;                             /* the listening socket */
    hconn      c[ADMIN_HTTP_CONNS];
    size_t     n;
    client_ent cl[ADMIN_CLIENTS];
    prefix_ent pf[ADMIN_PREFIXES + ADMIN_SIDE]; /* after ADMIN_PREFIXES: the side table of the networks that
                                                 * found no place, a slot each by a keyed hash */
    uint8_t    side_key[16];                    /* the hash's key (random_bytes at the first use), also of logins */
    bool       side_keyed;
    uint64_t   rows;                            /* the rows of networks' failures numbered so far */
    cache_ent  cache[ADMIN_CACHE_N];
    uint64_t   window;                          /* the second the render count belongs to */
    unsigned   renders;
    uint64_t   accept_after;                    /* accept ran out of descriptors or memory: not watched until then */
    uint64_t   accept_warn;                     /* the last warning about it */
    struct { uint64_t tokens, refill; bool init; } auth[2];  /* checked logins of untrusted addresses:
                                                 * [0] all of them, [1] those with recent failures (a share
                                                 * of [0]) (thousandths) */
} hstate;

static void body_release(body_t *b)
{
    if (b && !--b->refs) {
        sbuf_free(&b->b);
        free(b);
    }
}

static void client_key(const struct sockaddr_storage *sa, uint8_t key[17])
{
    memset(key, 0, 17);
    if (sa->ss_family == AF_INET6) {
        const struct in6_addr *a = &((const struct sockaddr_in6 *)sa)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(a)) {
            key[0] = 4;
            memcpy(key + 1, a->s6_addr + 12, 4);
        } else {
            key[0] = 6;
            memcpy(key + 1, a->s6_addr, 8);     /* one /64: a host may use the whole prefix */
        }
    } else {
        key[0] = 4;
        memcpy(key + 1, &((const struct sockaddr_in *)sa)->sin_addr, 4);
    }
}

/* the eviction order of an entry: free ones first, then the one seen longest ago; one with a failed
 * login in the last ADMIN_BACKOFF_RESET_MS only when all others are such or better (the one whose
 * failure is oldest), so that an attacker who brings new addresses does not clear its own backoff; one
 * with a good login in that time last (last_ok: 0 for a network), so that it keeps its exemption from
 * the network's backoff */
static uint64_t evict_score(bool used, uint64_t seen, unsigned fails, uint64_t last_fail, uint64_t last_ok, uint64_t now)
{
    if (!used)
        return 0;
    if (last_ok && now - last_ok < ADMIN_TRUST_MS)
        return (UINT64_MAX / 4) * 3 + last_ok / 4;
    if (fails && now - last_fail < ADMIN_BACKOFF_RESET_MS)
        return (UINT64_MAX / 4) * 2 + last_fail / 4;
    return seen + 1;
}

static void prefix_key(const struct sockaddr_storage *sa, uint8_t key[17])
{
    client_key(sa, key);
    if (key[0] == 4)
        memset(key + 4, 0, 13);                 /* a /24 */
    else
        memset(key + 7, 0, 10);                 /* a /48 */
}

/* a network with a failure in the last ADMIN_BACKOFF_RESET_MS (also one failing address of it) */
static bool prefix_failing(const prefix_ent *e, uint64_t now)
{
    return e->used && (e->fails || e->addrs) && now - e->last_fail < ADMIN_BACKOFF_RESET_MS;
}

/* The entry of a network by its key; a new one replaces the entry seen longest ago that has no recent
 * failure. When every entry has one, the new network gets a slot of the side table (after ADMIN_PREFIXES),
 * held by its own failures only: no network loses its count, and none holds another but by a rare
 * collision of the keyed hash with a failing one. */
/* the secret key of the side table's slots and of the logins' hashes (who_hash) */
static const uint8_t *side_key(hstate *h)
{
    if (!h->side_keyed) {
        if (!random_bytes(h->side_key, sizeof h->side_key))
            memset(h->side_key, 0x5a, sizeof h->side_key);  /* never: the slots are still bounded */
        h->side_keyed = true;
    }
    return h->side_key;
}

/* the side table's slot of a network: SipHash of its key under a secret key, so that an attacker
 * cannot choose networks that share one */
static int side_slot(hstate *h, const uint8_t key[17])
{
    return ADMIN_PREFIXES + (int)(siphash24(side_key(h), key, 17) % ADMIN_SIDE);
}

/* The login a request sends (login_who; "s:USER" for a password login sent in its body), hashed under the secret key:
 * no attacker picks a user whose hash is another's */
static uint64_t who_hash(hstate *h, const char *req, size_t len)
{
    char who[2 + (PX_USER_MAX > 65 ? PX_USER_MAX : 65)];
    login_who(req, len, who, sizeof who);
    uint64_t v = siphash24(side_key(h), who, strlen(who));
    explicit_bzero(who, sizeof who);
    return v;
}

static int prefix_find(hstate *h, const uint8_t key[17], uint64_t now)
{
    int victim = -1;
    uint64_t best = UINT64_MAX;
    for (int i = 0; i < ADMIN_PREFIXES; i++) {
        prefix_ent *e = &h->pf[i];
        if (e->used && !memcmp(e->key, key, sizeof e->key)) {
            e->seen = now;
            return i;
        }
        if (prefix_failing(e, now))
            continue;
        uint64_t score = e->used ? e->seen + 1 : 0;
        if (score < best) {
            best = score;
            victim = i;
        }
    }
    int si = side_slot(h, key);
    prefix_ent *o = &h->pf[si];
    bool owned = o->used && !memcmp(o->key, key, 17);
    if (victim >= 0) {
        /* a place in the table: a network that lived in the side table takes its state with it */
        prefix_ent *e = &h->pf[victim];
        if (owned) {
            *e = *o;
            o->used = false;
        } else {
            *e = (prefix_ent){ .used = true };
            memcpy(e->key, key, 17);
        }
        e->seen = now;
        return victim;
    }
    /* the side table: a slot without a recent failure is the new network's; a rare collision with a
     * failing network shares its slot */
    if (!o->used || (!owned && !prefix_failing(o, now))) {
        *o = (prefix_ent){ .used = true };
        memcpy(o->key, key, 17);
    }
    o->seen = now;
    return si;
}

/* one more failed login: refused for a while, doubled with every failure */
static void fail_step(unsigned *fails, uint64_t *last_fail, uint64_t *blocked_until, uint64_t now)
{
    if (now - *last_fail >= ADMIN_BACKOFF_RESET_MS)
        *fails = 0;
    if (*fails < 16)
        ++*fails;
    uint64_t d = (uint64_t)ADMIN_BACKOFF_MIN_MS << (*fails - 1);
    *blocked_until = now + (d < ADMIN_BACKOFF_MAX_MS ? d : ADMIN_BACKOFF_MAX_MS);
    *last_fail = now;
}

/* The entry of this address; a new one replaces the one seen longest ago without open
 * connections (those with recent failed logins after the others, evict_score). The table has more
 * entries than there may be connections, so one is always free. */
static int client_find(hstate *h, const struct sockaddr_storage *sa, uint64_t now)
{
    uint8_t key[17];
    client_key(sa, key);
    int victim = 0;
    uint64_t best = UINT64_MAX;
    for (int i = 0; i < ADMIN_CLIENTS; i++) {
        client_ent *e = &h->cl[i];
        if (e->used && !memcmp(e->key, key, sizeof key))
            return i;
        uint64_t score = evict_score(e->used, e->seen, e->fails, e->last_fail, e->last_ok, now);
        if (!e->conns && score < best) {
            best = score;
            victim = i;
        }
    }
    client_ent *e = &h->cl[victim];
    *e = (client_ent){ .used = true, .tokens = (uint64_t)ADMIN_CLIENT_BURST * 1000, .refill = now };
    memcpy(e->key, key, sizeof key);
    return victim;
}

static bool take_token(client_ent *e, uint64_t now)
{
    e->tokens += (now - e->refill) * ADMIN_CLIENT_RATE;        /* RATE a second: RATE thousandths a ms */
    if (e->tokens > (uint64_t)ADMIN_CLIENT_BURST * 1000)
        e->tokens = (uint64_t)ADMIN_CLIENT_BURST * 1000;
    e->refill = now;
    if (e->tokens < 1000)
        return false;
    e->tokens -= 1000;
    return true;
}

/* a refused request of this endpoint counted */
static void count_refused(const hstate *h, int why)
{
    (void)h;
    atomic_fetch_add(&g_refused[why], 1);
}

/* A connection refused as soon as it is accepted: 503 when all places are taken, else 429. */
static void refuse(const hstate *h, int fd, int why, bool full)
{
    static const char busy[] = "HTTP/1.0 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Type: text/plain\r\n"
                               "Content-Length: 21\r\nConnection: close\r\n\r\ntoo many connections\n";
    static const char many[] = "HTTP/1.0 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Type: text/plain\r\n"
                               "Content-Length: 18\r\nConnection: close\r\n\r\ntoo many requests\n";
    count_refused(h, why);
    ssize_t k = send(fd, full ? busy : many, full ? sizeof busy - 1 : sizeof many - 1, MSG_NOSIGNAL | MSG_DONTWAIT);
    (void)k;                                    /* fits the empty socket buffer, or the client is gone */
    close_conn(fd);
}

static void hconn_close(hstate *h, size_t i)
{
    hconn *c = &h->c[i];
    close_conn(c->fd);
    h->cl[c->client].conns--;
    req_free(c);
    sbuf_free_wipe(&c->out);                    /* the answer may hold a new token or session */
    body_release(c->body);
    h->c[i] = h->c[--h->n];
}

/* The body of a variant: from the cache while it is younger than ADMIN_CACHE_MS, else rendered
 * (at most ADMIN_CACHE_N renders a second in all). NULL when none may be rendered now. */
static body_t *cache_get(hstate *h, int kind, size_t top, uint64_t now)
{
    cache_ent *e = NULL;
    for (int i = 0; i < ADMIN_CACHE_N; i++) {
        cache_ent *x = &h->cache[i];
        if (x->kind == kind && x->top == top) {
            if (now - x->at < ADMIN_CACHE_MS) {
                x->body->refs++;
                return x->body;
            }
            e = x;                              /* this variant, rendered again */
            break;
        }
        if (!e || (e->kind && (!x->kind || x->at < e->at)))
            e = x;                              /* else an unused entry, else the oldest */
    }
    if (now - h->window >= 1000) {
        h->window = now;
        h->renders = 0;
    }
    body_t *b;
    if (h->renders == ADMIN_CACHE_N || !(b = malloc(sizeof *b)))
        return NULL;
    h->renders++;
    sbuf_init(&b->b, ADMIN_OUT_MAX);
    render(kind, top, &b->b);
    b->refs = 2;                                /* the cache's and the caller's */
    body_release(e->body);
    *e = (cache_ent){ kind, top, now, b };
    return b;
}

/* Sends what the socket takes; true when all is sent or the client is gone. */
#ifndef MSG_MORE
#define MSG_MORE 0                      /* (Linux: the header waits for the body, one segment) */
#endif

static bool hconn_send(hconn *c)
{
    for (;;) {
        size_t hl = c->out.len, bl = c->body && !c->body->b.failed ? c->body->b.len : 0;
        if (c->off >= hl + bl)
            return true;
        const char *p = c->off < hl ? c->out.p + c->off : c->body->b.p + (c->off - hl);
        size_t n = c->off < hl ? hl - c->off : hl + bl - c->off;
        ssize_t k = hc_send(c, p, n, MSG_NOSIGNAL | MSG_DONTWAIT | (c->off < hl && bl ? MSG_MORE : 0));
        if (k <= 0)
            return k < 0 && errno != EAGAIN && errno != EINTR;   /* EAGAIN: on with the next POLLOUT */
        c->off += (size_t)k;
    }
}

static void too_many(const hstate *h, sbuf *out, int why)
{
    static const char many[] = "too many requests\n";
    count_refused(h, why);
    http_head(out, "429 Too Many Requests", "text/plain", sizeof many - 1, "Retry-After: 1\r\n");
    sbuf_add(out, many, sizeof many - 1);
}

/* A whole request head is there: the login, then the answer. */
static void hconn_request(hstate *h, hconn *c, uint64_t now)
{
    client_ent *e = &h->cl[c->client];             /* pinned by the connection (conns) */
    prefix_ent *pe = &h->pf[prefix_find(h, c->pkey, now)];  /* looked up again: it may have been replaced */
    sbuf_init(&c->out, 4096);
    c->deadline = now + ADMIN_TIMEOUT_MS;
    /* An address's own backoff (it failed a moment ago, or failed while its network was in one): its
     * logins are not checked. An address that logged in well in the last ADMIN_TRUST_MS is trusted:
     * always checked. An untrusted one: while its network (or, for one that found no place in the table,
     * its slot of the side table) is held, ADMIN_NET_CHECKS of its logins are checked in each backoff (a right one is
     * served), the others refused unchecked; and at most ADMIN_AUTH_RATE logins a second are checked in
     * all, of which those with recent failures (of the network; in the side table, of the address)
     * may use only ADMIN_AUTH_FAILING_RATE: the rest is kept for the others (429 beyond). */
    bool trusted = e->last_ok && now - e->last_ok < ADMIN_TRUST_MS;
    bool over = pe >= &h->pf[ADMIN_PREFIXES];   /* a slot of the side table */
    bool owned = over && !memcmp(pe->key, c->pkey, sizeof pe->key);  /* the slot is this network's */
    uint64_t until = e->blocked_until;
    bool login = authorized(c->req, c->len, NULL);
    bool network = false;
    if (login && now >= until && !trusted && now < pe->blocked_until) {
        if (pe->checks)
            pe->checks--;
        else {
            until = pe->blocked_until;
            network = true;
        }
    }
    if (login && now >= until && !trusted) {
        /* a slot of the side table counts for the network that owns it; a collided one for the address only */
        bool own_fail = e->fails && now - e->last_fail < ADMIN_BACKOFF_RESET_MS;
        bool failing = !over || owned ? prefix_failing(pe, now) || (over && own_fail) : own_fail;
        static const uint64_t rate[2] = { ADMIN_AUTH_RATE, ADMIN_AUTH_FAILING_RATE };
        static const uint64_t burst[2] = { ADMIN_AUTH_BURST, ADMIN_AUTH_FAILING_BURST };
        bool ok = true;
        for (int k = 0; k <= (failing ? 1 : 0); k++) {
            if (!h->auth[k].init) {
                h->auth[k].init = true;
                h->auth[k].tokens = burst[k] * 1000;
                h->auth[k].refill = now;
            }
            h->auth[k].tokens += (now - h->auth[k].refill) * rate[k];     /* RATE a second: thousandths a ms */
            if (h->auth[k].tokens > burst[k] * 1000)
                h->auth[k].tokens = burst[k] * 1000;
            h->auth[k].refill = now;
            ok &= h->auth[k].tokens >= 1000;
        }
        if (!ok) {
            static const char many[] = "too many logins to check: try again in 1 s\n";
            count_refused(h, ADMIN_REFUSED_AUTH_RATE);
            http_head(&c->out, "429 Too Many Requests", "text/plain", sizeof many - 1, "Retry-After: 1\r\n");
            sbuf_add(&c->out, many, sizeof many - 1);
            return;
        }
        for (int k = 0; k <= (failing ? 1 : 0); k++)
            h->auth[k].tokens -= 1000;
    }
    if (now < until && login) {
        /* a login failed from this address or its network a moment ago: this one is not checked. 401,
         * so that a browser asks again; a request without a login is answered as usual (no penalty) */
        char msg[128];
        uint64_t s = (until - now + 999) / 1000;
        int n = snprintf(msg, sizeof msg, "login refused: too many failed logins from this %s, try again in "
                         "%llu s\n", network ? "network" : "address", (unsigned long long)s);
        char extra[96];
        snprintf(extra, sizeof extra, "WWW-Authenticate: Basic realm=\"titer\"\r\nRetry-After: %llu\r\n",
                 (unsigned long long)s);
        count_refused(h, ADMIN_REFUSED_BACKOFF);
        http_head(&c->out, "401 Unauthorized", "text/plain", (size_t)n, extra);
        sbuf_add(&c->out, msg, (size_t)n);
        return;
    }
    c->who = who_hash(h, c->req, c->len);       /* its failure or success is counted for this login */
    const config *lc = live_acquire();          /* admin_users as reloaded */
    size_t top = 0;
    int kind = admin_http_route(c->req, c->len, lc ? live_admin_users(lc) : NULL, &top, &c->out);
    live_release(lc);
    if (kind == ADMIN_HTTP_LOGIN) {
        count_refused(h, ADMIN_REFUSED_AUTH);   /* no login sent: no backoff */
    } else if (kind == ADMIN_HTTP_DENIED) {
        /* the next request from this address is refused for a while, doubled with every failure */
        count_refused(h, ADMIN_REFUSED_AUTH);
        /* One address guessing is held by its own backoff. Once ADMIN_NET_ADDRS addresses of a network
         * fail in one row, every failure from it steps the network's backoff, and the failing address
         * waits as long as the network: new addresses neither clear it nor guess faster. */
        if (!pe->row || now - pe->last_fail >= ADMIN_BACKOFF_RESET_MS) {
            pe->addrs = 0;                      /* a new row of the network's failures: no address counted in it */
            pe->fails = 0;
            pe->row = ++h->rows;
        }
        /* the logins this address failed with since its first failure that still counts (its own count, or its
         * place among the network's failing addresses): a good login of the same login alone clears them */
        bool counted = e->net_row == pe->row;
        if (!counted && (!e->fails || now - e->last_fail >= ADMIN_BACKOFF_RESET_MS)) {
            e->fail_who = c->who;
            e->fail_mixed = false;
        } else if (e->fail_who != c->who) {
            e->fail_mixed = true;
        }
        fail_step(&e->fails, &e->last_fail, &e->blocked_until, now);
        if (!counted && pe->addrs < UINT32_MAX) {
            pe->addrs++;                        /* once in a row, however often it fails or logs in between */
            e->net_row = pe->row;
        }
        if (pe->addrs >= ADMIN_NET_ADDRS) {
            if (now >= pe->blocked_until)
                pe->checks = ADMIN_NET_CHECKS;  /* a new backoff of the network: its budget of checks */
            fail_step(&pe->fails, &pe->last_fail, &pe->blocked_until, now);
            /* the failing address waits as long; for a slot of the side table only when the slot is its
             * network's (a collided one may be another's) */
            if ((pe < &h->pf[ADMIN_PREFIXES] || !memcmp(pe->key, c->pkey, sizeof pe->key)) &&
                pe->blocked_until > e->blocked_until)
                e->blocked_until = pe->blocked_until;
        } else {
            pe->last_fail = now;
        }

    } else if (kind == ADMIN_HTTP_METRICS || kind == ADMIN_HTTP_STATS) {
        /* A good login ends the address's count and takes it out of its network's failing addresses, when its
         * failures were all of this login (a user who mistyped a password); not when it failed with another
         * user: a login of one account does not reset the backoff of guesses at another. The network's backoff
         * that is running stays, as does every other address's place in it. */
        bool counted = e->net_row && e->net_row == pe->row;
        bool pending = (e->fails && now - e->last_fail < ADMIN_BACKOFF_RESET_MS) || counted;
        if (!pending || (!e->fail_mixed && e->fail_who == c->who)) {
            e->fails = 0;
            if (counted && pe->addrs)
                pe->addrs--;
            e->net_row = 0;
        }
        e->last_ok = now;
        if (!(c->body = cache_get(h, kind, top, now)))
            too_many(h, &c->out, ADMIN_REFUSED_RATE);
        else
            body_reply(&c->out, kind, &c->body->b);
    }
}

/* Reads what is there; true when the connection is done with (gone, too long, answered). */

static bool hconn_read(hstate *h, hconn *c, uint64_t now)
{
    ssize_t k = hc_recv(c, c->req + c->len, c->cap - c->len);
    if (k == 0 || (k < 0 && errno != EAGAIN && errno != EINTR))
        return true;
    if (k < 0)
        return false;
    c->len += (size_t)k;
    size_t hl = head_len(c->req, c->len < ADMIN_REQ_MAX ? c->len : ADMIN_REQ_MAX);
    if (!hl)
        return c->len >= ADMIN_REQ_MAX;         /* no end of the head within 8192 bytes: no answer */
    hconn_request(h, c, now);
    req_free(c);
    return c->out.failed || hconn_send(c);
}

static void hconn_accept(hstate *h, uint64_t now)
{
    for (int k = 0; k < ADMIN_HTTP_CONNS; k++) {    /* a burst at a time; the rest in the next round */
        struct sockaddr_storage sa = { 0 };
        socklen_t sl = sizeof sa;
        int fd = accept4(h->lfd, (struct sockaddr *)&sa, &sl, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (accept_exhausted(errno)) {          /* the socket stays readable: poll would return at once */
                h->accept_after = now + ACCEPT_PAUSE_MS;
                if (!h->accept_warn || now - h->accept_warn >= 1000) {
                    h->accept_warn = now;
                    log_warn("admin: accept: %s; new requests wait (at most one such line a second)", strerror(errno));
                }
            }
            return;
        }
        if (h->n == ADMIN_HTTP_CONNS) {
            refuse(h, fd, ADMIN_REFUSED_LIMIT, true);
            continue;
        }
        const config *klc = live_acquire();     /* keepalive as reloaded: a panel gone ends its stream */
        if (klc) {
            config_keepalive(fd, sa.ss_family, klc);
            live_release(klc);
        }
        int ci = client_find(h, &sa, now);
        client_ent *e = &h->cl[ci];
        e->seen = now;
        char *req;
        size_t cap = ADMIN_REQ_MAX;
        if (e->conns >= ADMIN_CLIENT_CONNS)
            refuse(h, fd, ADMIN_REFUSED_LIMIT, false);
        else if (!take_token(e, now)
                )
            refuse(h, fd, ADMIN_REFUSED_RATE, false);
        else if (!(req = malloc(cap)))
            close(fd);
        else {
            e->conns++;
            h->c[h->n] = (hconn){ .fd = fd, .client = ci, .deadline = now + ADMIN_TIMEOUT_MS, .req = req, .cap = cap };
            sockaddr_format(&sa, h->c[h->n].addr, sizeof h->c[h->n].addr);
            prefix_key(&sa, h->c[h->n++].pkey);
        }
    }
}

/* ms until the first deadline of a connection; -1 (none) without connections */
static int poll_timeout(const hstate *h, uint64_t now)
{
    int timeout = -1;
    for (size_t i = 0; i < h->n; i++) {
        uint64_t left = h->c[i].deadline > now ? h->c[i].deadline - now : 0;
        if (timeout < 0 || left < (uint64_t)timeout)
            timeout = (int)left;
    }
    if (h->accept_after > now && (timeout < 0 || h->accept_after - now < (uint64_t)timeout))
        timeout = (int)(h->accept_after - now);
    return timeout;
}

static void *http_main(void *arg)
{
    hstate *h = arg;
    thread_signals();
    int fl = fcntl(h->lfd, F_GETFL);            /* accepts until EAGAIN (a handed-over socket too) */
    if (fl < 0 || fcntl(h->lfd, F_SETFL, fl | O_NONBLOCK) != 0)
        log_warn("admin: cannot make the socket non-blocking: %s", strerror(errno));
    struct pollfd pf[2 + ADMIN_HTTP_CONNS];
    for (;;) {
        uint64_t now = mono_ms();
        size_t np = h->n;
        pf[0] = (struct pollfd){ .fd = g_ev_r, .events = POLLIN };
        pf[1] = (struct pollfd){ .fd = now < h->accept_after ? -1 : h->lfd, .events = POLLIN };
        for (size_t i = 0; i < np; i++)
            pf[2 + i] = (struct pollfd){ .fd = h->c[i].fd, .events = h->c[i].req ? POLLIN : POLLOUT };
        if (poll(pf, 2 + np, poll_timeout(h, now)) < 0 && errno != EINTR)
            break;
        if (pf[0].revents)
            break;
        now = mono_ms();
        /* from the last: a closed connection's place takes the last one, already seen to */
        for (size_t i = np; i-- > 0;) {
            hconn *c = &h->c[i];
            bool done = (pf[2 + i].revents || (!c->req && c->off == 0 && c->out.len)) &&
                        (c->req ? hconn_read(h, c, now) : hconn_send(c));
            if (done || now >= c->deadline)
                hconn_close(h, i);
        }
        if (pf[1].revents & POLLIN)
            hconn_accept(h, now);
    }
    while (h->n)
        hconn_close(h, h->n - 1);
    for (int i = 0; i < ADMIN_CACHE_N; i++)
        body_release(h->cache[i].body);
    free(h);
    return NULL;
}

/* For upgrade_take: a listening unix stream socket bound to the path at arg. */
static bool unix_at(int fd, const void *arg)
{
    struct sockaddr_un a;
    socklen_t l = sizeof a;
    int v = -1;
    socklen_t vl = sizeof v;
    size_t n = strlen(arg);
    if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &v, &vl) != 0 || v == 0 ||   /* nonzero: 2 on OpenBSD */
        getsockname(fd, (struct sockaddr *)&a, &l) != 0 || a.sun_family != AF_UNIX)
        return false;
    size_t m = l - offsetof(struct sockaddr_un, sun_path);
    return strnlen(a.sun_path, m) == n && !memcmp(a.sun_path, arg, n);
}

#if defined(__OpenBSD__) || defined(__FreeBSD__)
/* bind(2) of the admin socket as the user titer switches to (titer.conf user), when that user may write the
 * socket's directory (/var/run/titer of rc.d): the socket is the user's from the start, so priv_drop has
 * nothing to hand over by name, which is not safe in a directory the user may change. -1 when
 * not done (no user, not root, or the user may not write the directory): the caller binds as root. */
static int bind_as_user(const config *c, int fd, const struct sockaddr_un *a)
{
    const struct passwd *pw = c->user[0] && geteuid() == 0 ? getpwnam(c->user) : NULL;
    if (!pw || pw->pw_uid == 0)
        return -1;
    gid_t eg = getegid();
    int rc = -1;
    if (setegid(pw->pw_gid) == 0 && seteuid(pw->pw_uid) == 0)
        rc = bind(fd, (const struct sockaddr *)a, sizeof *a);
    if (seteuid(0) != 0 || setegid(eg) != 0)
        abort();                                /* root not regained: nothing can go on safely */
    return rc;
}
#endif

static bool open_unix(const config *c, char *err, size_t errlen)
{
    const char *path = c->admin_unix;
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    struct stat st;
    if (strlen(path) >= sizeof a.sun_path) {
        /* configuration paths are at most 255 bytes; the bound keeps 32-bit targets from warning */
        snprintf(err, errlen, "admin_socket %.255s: path longer than %zu bytes", path, sizeof a.sun_path - 1);
        return false;
    }
    str_copy(a.sun_path, path);
    if ((g_unix = upgrade_take(unix_at, path)) >= 0) {     /* the previous titer's, still bound */
        snprintf(g_unix_path, sizeof g_unix_path, "%s", path);
        g_unix_handed = true;
        return true;
    }
    if (lstat(path, &st) == 0) {                /* a socket left by an earlier run; anything else stays */
        if (!S_ISSOCK(st.st_mode)) {
            snprintf(err, errlen, "admin_socket %s: exists and is not a socket", path);
            return false;
        }
        unlink(path);
    }
    if ((g_unix = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0)) < 0) {
        snprintf(err, errlen, "admin_socket: %s", strerror(errno));
        return false;
    }
    mode_t old = umask(0177);                   /* 0600: titer's user; root passes anyway */
#if defined(__OpenBSD__) || defined(__FreeBSD__)
    int rc = bind_as_user(c, g_unix, &a);
    if (rc != 0)
        rc = bind(g_unix, (struct sockaddr *)&a, sizeof a);
#else
    (void)c;
    int rc = bind(g_unix, (struct sockaddr *)&a, sizeof a);
#endif
    umask(old);
    if (rc != 0 || listen(g_unix, 16) != 0) {
        snprintf(err, errlen, "admin_socket %s: %s", path, strerror(errno));
        close(g_unix);
        g_unix = -1;
        return false;
    }
    snprintf(g_unix_path, sizeof g_unix_path, "%s", path);
    return true;
}

/* the listening socket at sa (the previous titer's after an upgrade); -1 with err */
static int open_listener(const struct sockaddr_storage *sa, socklen_t len, const char *who, bool *loopback, char *err,
                         size_t errlen)
{
    char a[64];
    sockaddr_format(sa, a, sizeof a);
    int one = 1, fd;
    if ((fd = upgrade_take(sysd_listens_at, sa)) < 0 &&      /* the previous titer's */
        ((fd = socket(sa->ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0)) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0 ||
        priv_bind(fd, (const struct sockaddr *)sa, len) != 0 || listen(fd, SOMAXCONN) != 0)) {
        snprintf(err, errlen, "%s %s: %s", who, a, strerror(errno));
        if (fd >= 0)
            close(fd);
        return -1;
    }
    *loopback = sa->ss_family == AF_INET
        ? (ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr) >> 24) == 127
        : IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)sa)->sin6_addr);
    return fd;
}

static bool open_tcp(const config *c, char *err, size_t errlen)
{
    char a[64], w[256];
    bool loopback;
    sockaddr_format(&c->admin, a, sizeof a);
    if ((g_tcp = open_listener(&c->admin, c->admin_len, "admin", &loopback, err, errlen)) < 0)
        return false;
    bool tls = false;
    if (admin_no_login_warning(c, w, sizeof w))
        log_warn("%s", w);
    else if (!loopback && !tls)
        log_warn("admin %s is not a loopback address: logins and statistics cross the network unencrypted (HTTP)", a);
    return true;
}

bool admin_no_login_warning(const config *c, char *out, size_t outlen)
{
    if (!c->has_admin || c->admin_users[0] || c->admin_no_login)
        return false;
    char a[64];
    sockaddr_format(&c->admin, a, sizeof a);
    bool loopback = c->admin.ss_family == AF_INET
        ? (ntohl(((const struct sockaddr_in *)&c->admin)->sin_addr.s_addr) >> 24) == 127
        : IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)&c->admin)->sin6_addr);
    snprintf(out, outlen, "admin %s has no admin_users: %s can read the statistics (host names, client addresses); "
             "set admin_users to require a login, or 'admin_users none' if that is intended", a,
             loopback ? "every local user (loopback is open to all of them)" : "everyone who can reach it");
    return true;
}

bool admin_open(const config *c, char *err, size_t errlen)
{
    metrics_started();
    if ((c->has_admin && !open_tcp(c, err, errlen)) || (c->admin_unix[0] && !open_unix(c, err, errlen))) {
        admin_stop();
        return false;
    }
    return true;
}

bool admin_start(char *err, size_t errlen)
{
    if (g_tcp < 0 && g_unix < 0)
        return true;
    int ev[2];
    if (evq_wake_open(ev) != 0)
        goto fail;
    g_ev_r = ev[0];
    g_ev = ev[1];
    if (g_unix >= 0) {                          /* titerctl and HTTP: a thread each */
        if ((errno = pthread_create(&g_th_ctl, NULL, ctl_main, NULL)) != 0)
            goto fail;
        g_ctl_running = true;
    }
    if (g_tcp >= 0) {                           /* the admin endpoint: a thread of its own */
        hstate *h = calloc(1, sizeof *h);
        if (h)
            h->lfd = g_tcp;
        if (!h || (errno = pthread_create(&g_th_http, NULL, http_main, h)) != 0) {
            if (!h)
                errno = ENOMEM;
            free(h);
            goto fail;
        }
        g_http_running = true;
    }
    return true;
fail:
    snprintf(err, errlen, "admin: cannot start: %s", strerror(errno));
    admin_stop();
    return false;
}

static void stop(bool unlink_path)
{
    if (g_ctl_running || g_http_running) {
        evq_wake(g_ev);                         /* every thread sees it: nothing reads it */
        if (g_ctl_running)
            pthread_join(g_th_ctl, NULL);
        if (g_http_running)
            pthread_join(g_th_http, NULL);
        g_ctl_running = g_http_running = false;
    }
    if (g_tcp >= 0)
        close(g_tcp);
    if (g_unix >= 0) {
        close(g_unix);
        if (unlink_path && !(g_unix_handed && upgrade_inherited()))   /* a failed upgrade: the old one's */
            unlink(g_unix_path);
    }
    if (g_ev >= 0)
        evq_wake_close((int[2]){ g_ev_r, g_ev });
    g_tcp = g_unix = g_ev = g_ev_r = -1;
    g_unix_path[0] = '\0';
    g_unix_handed = false;
}

void admin_stop(void)
{
    stop(true);
}

size_t admin_fds(int fds[3])
{
    size_t n = 0;
    if (g_tcp >= 0)
        fds[n++] = g_tcp;
    if (g_unix >= 0)
        fds[n++] = g_unix;
    return n;
}

void admin_handover(void)
{
    stop(false);                                /* the path is the new process's socket now */
}
