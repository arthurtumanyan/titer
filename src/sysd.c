/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "log.h"
#include "sysd.h"
#include "upgrade.h"
#include "util.h"

#define LISTEN_FDS_START 3

static _Atomic int g_notify = -1;
static uint64_t g_watchdog_ms;

static int sockopt(int fd, int level, int name);

static bool is_notify(int fd, const void *unused)
{
    (void)unused;
    return sockopt(fd, SOL_SOCKET, SO_DOMAIN) == AF_UNIX && sockopt(fd, SOL_SOCKET, SO_TYPE) == SOCK_DGRAM;
}

/* Connects g_notify to the socket at NOTIFY_SOCKET; logs why when it cannot. */
static void notify_connect(const char *path)
{
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    size_t n = strlen(path);
    if ((path[0] != '/' && path[0] != '@') || n >= sizeof a.sun_path) {
        log_warn("NOTIFY_SOCKET %s: not a socket path; systemd gets no notifications", path);
        return;
    }
    memcpy(a.sun_path, path, n);
    if (path[0] == '@')
        a.sun_path[0] = '\0';                   /* abstract: the name is not 0-terminated */
    socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n + (path[0] == '/'));
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0 && connect(fd, (struct sockaddr *)&a, len) == 0) {
        g_notify = fd;
        return;
    }
    log_warn("NOTIFY_SOCKET %s: %s; systemd gets no notifications", path, strerror(errno));
    if (fd >= 0)
        close(fd);
}

void sysd_init(void)
{
    const char *path = getenv("NOTIFY_SOCKET");
    if (!path || !path[0])
        return;
    int fd = upgrade_take(is_notify, NULL);        /* the previous titer's (it may need root) */
    if (fd >= 0)
        g_notify = fd;
    else
        notify_connect(path);
    if (g_notify < 0)
        return;
    uint64_t us, pid;
    const char *wpid = getenv("WATCHDOG_PID");
    if (parse_uint(getenv("WATCHDOG_USEC") ? getenv("WATCHDOG_USEC") : "", UINT64_MAX, &us) && us &&
        (!wpid || (parse_uint(wpid, UINT32_MAX, &pid) && pid == (uint64_t)getpid())))
        g_watchdog_ms = us / 2000 ? us / 2000 : 1;
}

void sysd_notify(const char *msg)
{
    int fd = g_notify;
    if (fd >= 0) {
        ssize_t r = send(fd, msg, strlen(msg), MSG_NOSIGNAL | MSG_DONTWAIT);
        (void)r;
    }
}

int sysd_notify_fd(void)
{
    return g_notify;
}

void sysd_handover(pid_t pid)
{
    char m[48];                                    /* one message: from the next on systemd listens to pid alone */
    snprintf(m, sizeof m, "MAINPID=%ld%s", (long)pid, g_watchdog_ms ? "\nWATCHDOG=1" : "");
    sysd_notify(m);
    int fd = atomic_exchange(&g_notify, -1);       /* signals reach only this (the main) thread */
    if (fd >= 0)
        close(fd);
}

uint64_t sysd_watchdog_ms(void)
{
    return g_watchdog_ms;
}

static bool same_addr(const struct sockaddr_storage *x, const struct sockaddr_storage *y)
{
    if (x->ss_family != y->ss_family)
        return false;
    if (x->ss_family == AF_INET) {
        const struct sockaddr_in *a = (const void *)x, *b = (const void *)y;
        return a->sin_port == b->sin_port && a->sin_addr.s_addr == b->sin_addr.s_addr;
    }
    const struct sockaddr_in6 *a = (const void *)x, *b = (const void *)y;
    return a->sin6_port == b->sin6_port && a->sin6_scope_id == b->sin6_scope_id &&
           !memcmp(&a->sin6_addr, &b->sin6_addr, sizeof a->sin6_addr);
}

/* An option's value, -1 when it cannot be read. SO_ACCEPTCONN is nonzero for a listening socket (POSIX): 1 on
 * Linux and FreeBSD, the option's bit (2) on OpenBSD. */
static int sockopt(int fd, int level, int name)
{
    int v = -1;
    socklen_t l = sizeof v;
    return getsockopt(fd, level, name, &v, &l) == 0 ? v : -1;
}

/* What keeps the socket at fd from serving listener l: NULL when nothing does. */
static const char *mismatch(int fd, const listener_cfg *l)
{
    bool v6 = l->addr.ss_family == AF_INET6;
    if (v6 && IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *)&l->addr)->sin6_addr) &&
        sockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY) != !l->dual_stack)
        return l->dual_stack ? "it is IPv6-only, the listener is for IPv4 and IPv6 (BindIPv6Only=both)"
                             : "it is for IPv4 and IPv6, the listener is IPv6-only (BindIPv6Only=ipv6-only)";
#ifdef IP_TRANSPARENT
    if (l->mode == LM_TPROXY && sockopt(fd, v6 ? SOL_IPV6 : SOL_IP, v6 ? IPV6_TRANSPARENT : IP_TRANSPARENT) != 1)
        return "a tproxy listener needs a transparent socket (Transparent=yes)";
#endif
    return NULL;
}

bool sysd_listens_at(int fd, const void *addr)
{
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    return sockopt(fd, SOL_SOCKET, SO_TYPE) == SOCK_STREAM && sockopt(fd, SOL_SOCKET, SO_ACCEPTCONN) > 0 &&
           getsockname(fd, (struct sockaddr *)&ss, &sl) == 0 && same_addr(&ss, addr);
}

static bool add(sysd_sock **a, size_t *n, int fd, uint32_t listener)
{
    sysd_sock *b = realloc(*a, (*n + 1) * sizeof *b);
    if (!b)
        return false;
    b[*n] = (sysd_sock){ .fd = fd, .listener = listener };
    *a = b;
    ++*n;
    return true;
}

static bool listen_fds(const config *c, sysd_sock **out, size_t *nout, char *err, size_t errlen)
{
    const char *spid = getenv("LISTEN_PID"), *sn = getenv("LISTEN_FDS");
    uint64_t pid, n = 0;
    bool mine = spid && sn && parse_uint(spid, UINT32_MAX, &pid) && pid == (uint64_t)getpid();
    bool numbered = mine && parse_uint(sn, 1024, &n);
    unsetenv("LISTEN_PID");
    unsetenv("LISTEN_FDS");
    unsetenv("LISTEN_FDNAMES");
    if (mine && !numbered) {
        snprintf(err, errlen, "LISTEN_FDS=%.32s from systemd is not a number of sockets", sn);
        return false;
    }
    bool taken[CFG_MAX_LISTENERS] = { false };
    for (int fd = LISTEN_FDS_START; fd < LISTEN_FDS_START + (int)n; fd++) {
        struct sockaddr_storage ss;
        socklen_t sl = sizeof ss;
        if (sockopt(fd, SOL_SOCKET, SO_TYPE) != SOCK_STREAM || sockopt(fd, SOL_SOCKET, SO_ACCEPTCONN) <= 0 ||
            getsockname(fd, (struct sockaddr *)&ss, &sl) != 0 ||
            (ss.ss_family != AF_INET && ss.ss_family != AF_INET6)) {
            snprintf(err, errlen, "socket %d from systemd is not a listening TCP socket", fd);
            return false;
        }
        char a[64];
        sockaddr_format(&ss, a, sizeof a);
        uint32_t i = 0;
        while (i < c->n_listeners && (taken[i] || c->listeners[i].mode == LM_DNS || c->listeners[i].mode == LM_QUIC ||
                                      !same_addr(&ss, &c->listeners[i].addr)))
            i++;
        if (i == c->n_listeners) {
            uint32_t k = 0;         /* a dns or quic listener at that address: says so, it takes no socket */
            while (k < c->n_listeners && !((c->listeners[k].mode == LM_DNS || c->listeners[k].mode == LM_QUIC) &&
                                           same_addr(&ss, &c->listeners[k].addr)))
                k++;
            if (k < c->n_listeners)
                snprintf(err, errlen, "socket %s from systemd: a %s listener opens its own sockets (dns and quic "
                         "listeners take none from systemd socket activation)", a,
                         c->listeners[k].mode == LM_DNS ? "dns" : "quic");
            else
                snprintf(err, errlen, "socket %s from systemd matches no listen directive", a);
            return false;
        }
        const char *why = mismatch(fd, &c->listeners[i]);
        if (why) {
            snprintf(err, errlen, "socket %s from systemd: %s", a, why);
            return false;
        }
        int fl = fcntl(fd, F_GETFL);
        if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0 || fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
            snprintf(err, errlen, "socket %s from systemd: %s", a, strerror(errno));
            return false;
        }
        if (!add(out, nout, fd, i)) {
            snprintf(err, errlen, "out of memory");
            return false;
        }
        taken[i] = true;
        log_info("listen %s: the socket from systemd", a);
    }
    /* a binary upgrade: the previous titer's sockets (non-blocking and close-on-exec already) */
    for (uint32_t i = 0; i < c->n_listeners; i++) {
        uint32_t k = 0;
        if (c->listeners[i].mode == LM_DNS || c->listeners[i].mode == LM_QUIC)   /* dns.c, quicrelay.c */
            continue;
        for (int fd; (fd = upgrade_take(sysd_listens_at, &c->listeners[i].addr)) >= 0; k++) {
            bool fits = !mismatch(fd, &c->listeners[i]);
            if (!fits || !add(out, nout, fd, i)) {
                char a[64];
                sockaddr_format(&c->listeners[i].addr, a, sizeof a);
                snprintf(err, errlen, "socket %s from the previous titer: %s", a, fits ? "out of memory" :
                         "the listener became tproxy or not, or IPv6-only or not; that needs a restart");
                close(fd);
                return false;
            }
        }
        if (k) {
            char a[64];
            sockaddr_format(&c->listeners[i].addr, a, sizeof a);
            log_info("listen %s: %u socket(s) from the previous titer", a, k);
        }
    }
    return true;
}

bool sysd_listen_fds(const config *c, sysd_sock **out, size_t *n, char *err, size_t errlen)
{
    *out = NULL;
    *n = 0;
    if (listen_fds(c, out, n, err, errlen))
        return true;
    free(*out);              /* the descriptors close with the process */
    *out = NULL;
    *n = 0;
    return false;
}
