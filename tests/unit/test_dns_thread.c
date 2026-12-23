/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The insides of dns.c, built into this test: the names of the reply codes, the warnings when a
 * socket cannot be watched, a TCP client's write error and when a client counts as idle for a
 * drain, the TCP listeners closed at a drain, the poll time-out cut to a drain's deadline, and
 * the thread stopped by dns_stop, and by dns_halt while it drains.
 * The listener itself is tested end to end by tests/integ/test_dns.py.
 */
#include "../../src/dns.c"

#include <signal.h>
#include "metrics.h"
#include "sbuf.h"
#include "t.h"
#include "util.h"

static void names(void)
{
    /* proves: F-DNS */
    char b[16];
    CHECK_STR(rcode_name(5, b, sizeof b), "REFUSED");
    CHECK_STR(rcode_name(6, b, sizeof b), "rcode6");    /* YXDOMAIN and above: by number */
    CHECK_STR(rcode_name(15, b, sizeof b), "rcode15");
}

static void watch_errors(void)
{
    /* proves: F-DNS */
    char path[] = "/tmp/titer-dns-log-XXXXXX", buf[1024] = "";
    int fd = mkstemp(path), keep = dup(2);
    CHECK(fd >= 0 && keep >= 0);
    fflush(stderr);
    dup2(fd, 2);
    client c = { .kind = K_CLIENT };
    pend p = { .kind = K_UP };
    lsock l = { .kind = K_UDP };
    /* g_ep is -1: epoll_ctl or kevent fails (EBADF), as it does without memory or watches */
    bool r3 = ep_set(0, &l, EVQ_IN, EP_ADD), r1 = ep_set(0, &c, EVQ_IN, EP_ADD), r2 = ep_set(0, &p, EVQ_IN, EP_ADD);
    fflush(stderr);
    dup2(keep, 2);
    close(keep);
    ssize_t k = pread(fd, buf, sizeof buf - 1, 0);
    close(fd);
    unlink(path);
    CHECK(!r1 && !r2 && !r3 && k > 0);
    const char *a = strstr(buf, "dns: " EVQ_CALL ": Bad file descriptor: the TCP client is closed\n"),
               *b = strstr(buf, "dns: " EVQ_CALL ": Bad file descriptor: the query gets SERVFAIL\n");
    int lines = 0;
    for (const char *q = buf; (q = strchr(q, '\n')); q++)
        lines++;
    CHECK(a && b && a < b && lines == 2);               /* a listener's socket: the caller says why */
    CHECK(!dns_serving());                              /* no dns listener */
    /* /metrics: the dns families with a dns listener only */
    static config cfg;
    config_defaults(&cfg);
    cfg.n_listeners = 1;
    cfg.listeners[0].mode = LM_DNS;
    str_copy(cfg.listeners[0].name, "d");
    g_c = &cfg;
    sbuf m;
    sbuf_init(&m, (size_t)4 << 20);
    metrics_prometheus(&m);
    CHECK(m.p && !strstr(m.p, "titer_dns_"));
    g_ls[0] = (lsock){ .kind = K_UDP, .fd = -1, .li = 0 };
    g_nls = 1;
    sbuf_free(&m);
    sbuf_init(&m, (size_t)4 << 20);
    metrics_prometheus(&m);
    CHECK(m.p && strstr(m.p, "titer_dns_queries_total{listener=\"d\",") && strstr(m.p, "titer_dns_forward_failures_total "));
    sbuf_free(&m);
    g_nls = 0;
    g_c = NULL;
}

static void clients(void)
{
    /* proves: F-DNS F-PROXY-SHUTDOWN */
    signal(SIGPIPE, SIG_IGN);                           /* as titer does */
    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    client *c = calloc(1, sizeof *c);
    c->kind = K_CLIENT;
    c->fd = sp[0];
    g_clients = c;
    g_nclients = 1;
    /* idle for a drain: no answer to write, no query read in part, none waiting in the socket */
    CHECK(client_idle(c));
    c->out = malloc(4);
    c->olen = 4;
    CHECK(!client_idle(c));                             /* an answer to finish */
    free(c->out);
    c->out = NULL;
    CHECK(send(sp[1], "x", 1, 0) == 1);
    CHECK(!client_idle(c));                             /* a query waiting */
    char x;
    CHECK(recv(sp[0], &x, 1, 0) == 1);
    close(sp[1]);
    CHECK(client_idle(c));                              /* the client has closed: nothing will come */
    /* an answer the client cannot take any more (gone): the connection is closed */
    c->out = malloc(4);
    memcpy(c->out, "abcd", 4);
    c->olen = 4;
    client_io(c, EVQ_OUT);
    CHECK(g_clients == NULL && g_dead_clients == c);
    free_dead();
}

static void drains(void)
{
    /* proves: F-DNS F-PROXY-SHUTDOWN */
    int u = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0), t = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    g_ls[0] = (lsock){ .kind = K_UDP, .fd = u };
    g_ls[1] = (lsock){ .kind = K_TCPL, .fd = t };
    g_nls = 2;
    drain_listeners();
    /* the UDP socket stays (the answers under way go out of it), the TCP listener is closed */
    CHECK(g_drained && g_ls[0].fd == u && g_ls[1].fd == -1 && fcntl(t, F_GETFD) == -1);
    close(u);
    g_nls = 0;
    g_drained = false;
    /* the wait of the thread: its own time-out, or the drain's deadline when that comes first */
    CHECK_EQ(drain_wait(-1, 0, 1000), -1);
    CHECK_EQ(drain_wait(5000, 0, 1000), 5000);
    CHECK_EQ(drain_wait(5000, 2000, 1000), 1000);
    CHECK_EQ(drain_wait(0, 2000, 1000), 0);
    CHECK_EQ(drain_wait(-1, 2000, 1000), 1000);
    CHECK_EQ(drain_wait(-1, 100000, 1000), 60000);
}

static atomic_bool stopped;

static void *stopper(void *arg)
{
    (void)arg;
    dns_stop();
    atomic_store(&stopped, true);
    return NULL;
}

/* dns_stop in another thread: true when it returned within 3 s (else the thread is stopped here) */
static bool stops(void)
{
    pthread_t th;
    atomic_store(&stopped, false);
    if (pthread_create(&th, NULL, stopper, NULL) != 0)
        return false;
    struct timespec tick = { 0, 10 * 1000 * 1000 };
    for (int i = 0; i < 300 && !atomic_load(&stopped); i++)    /* 3 s in steps of 10 ms (no timed join on OpenBSD) */
        nanosleep(&tick, NULL);
    if (atomic_load(&stopped)) {
        pthread_join(th, NULL);
        return true;
    }
    atomic_store(&g_stop, true);
    wake();
    pthread_join(th, NULL);
    return false;
}

static void start(void)
{
    static int wk = K_WAKE;
    atomic_store(&g_stop, false);
    atomic_store(&g_drain, false);
    g_drained = false;
    int fd[2];
    g_ep = evq_open();
    CHECK(g_ep >= 0 && evq_wake_open(fd) == 0);
    g_wake_r = fd[0];
    g_wake = fd[1];
    CHECK(ep_set(g_wake_r, &wk, EVQ_IN, EP_ADD));
}

static void threads(void)
{
    /* proves: F-DNS F-PROXY-SHUTDOWN */
    start();
    CHECK(pthread_create(&g_th, NULL, dns_main, NULL) == 0);
    g_running = true;
    CHECK(stops());                                     /* not draining: dns_stop stops it */
    /* draining, held up by a TCP client with a query waiting: dns_halt stops it at once */
    start();
    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
    CHECK(send(sp[1], "x", 1, 0) == 1);
    client *c = calloc(1, sizeof *c);
    c->kind = K_CLIENT;
    c->fd = sp[0];
    c->idle_at = mono_ms() + 600000;
    g_clients = c;
    g_nclients = 1;
    dns_drain(0);
    CHECK(pthread_create(&g_th, NULL, dns_main, NULL) == 0);
    g_running = true;
    dns_halt();
    CHECK(stops());
    close(sp[1]);
}

int main(void)
{
    names();
    watch_errors();
    clients();
    drains();
    threads();
    return T_DONE();
}
