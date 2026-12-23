/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>

#include "egress.h"

#ifdef __OpenBSD__
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <time.h>
#include <stdint.h>
#include <sys/time.h>
#include <unistd.h>

#include "seccomp.h"

/* The routing socket of dev: pledge(2) allows no socket(2) of AF_ROUTE, so it is opened before the pledge, when the
 * rules titer starts with use a dev (egress_prepare), and shared by the workers (one request at a time) */
static int g_rt = -1;
static bool g_rt_tried;                                 /* opened at the start: never again (the pledge may hold) */
static pthread_mutex_t g_rt_mu = PTHREAD_MUTEX_INITIALIZER;

void egress_prepare(bool dev)
{
    if (!dev || g_rt >= 0)
        return;
    g_rt_tried = true;
    g_rt = socket(AF_ROUTE, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (g_rt < 0)
        return;
    unsigned int only = ROUTE_FILTER(RTM_GET);         /* no other routing messages queue up on it */
    unsigned int any = RTABLE_ANY;                      /* the answers about every table (by default only the
                                                         * socket's own table's reach it, route(4)) */
    struct timeval tv = { 1, 0 };                       /* the kernel answers at once; never waited on longer */
    int rcv = 256 * 1024;                               /* the RTM_GET answers of every process reach it */
    setsockopt(g_rt, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof rcv);
    if (setsockopt(g_rt, AF_ROUTE, ROUTE_MSGFILTER, &only, sizeof only) != 0 ||
        setsockopt(g_rt, AF_ROUTE, ROUTE_TABLEFILTER, &any, sizeof any) != 0 ||
        setsockopt(g_rt, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0) {
        close(g_rt);
        g_rt = -1;
    }
}

/* The interface the route of routing table t to dst leaves through (RTM_GET, rtm_tableid, route(4)): its index, or
 * -1 with errno (ESRCH: no route) */
static int route_ifindex(int t, const struct sockaddr_storage *to)
{
    size_t dl = to->ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    if (g_rt < 0)
        return errno = EBADF, -1;
    static int seq;
    union {
        struct rt_msghdr h;
        char b[sizeof(struct rt_msghdr) + sizeof(struct sockaddr_storage) + 512];
    } m;
    memset(&m, 0, sizeof m);
    m.h.rtm_version = RTM_VERSION;
    m.h.rtm_type = RTM_GET;
    m.h.rtm_hdrlen = sizeof m.h;
    m.h.rtm_tableid = (u_short)t;
    m.h.rtm_addrs = RTA_DST;
    struct sockaddr_storage dst = *to;                  /* titer's addresses may carry no length: the kernel's needs one */
    dst.ss_len = (uint8_t)dl;
    memcpy(m.b + sizeof m.h, &dst, dl);
    m.h.rtm_msglen = (u_short)(sizeof m.h + ((dl + sizeof(long) - 1) & ~(sizeof(long) - 1)));
    int ret = -1, e = EIO;
    pid_t me = getpid();
    pthread_mutex_lock(&g_rt_mu);
    int want = m.h.rtm_seq = ++seq;
    /* the RTM_GET answers of other processes (and a late one of titer's) queued since the last request: read away, so
     * that the own answer is not dropped for want of room */
    char junk[sizeof m.b];
    for (int i = 0; i < 4096 && recv(g_rt, junk, sizeof junk, MSG_DONTWAIT) > 0; i++)
        ;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);        /* the whole lookup within 250 ms, however many answers of others come
                                                 * first: a worker waits no longer, and fails the connection then */
    if (write(g_rt, m.b, m.h.rtm_msglen) != (ssize_t)m.h.rtm_msglen) {
        e = errno;
    } else {
        for (;;) {
            clock_gettime(CLOCK_MONOTONIC, &t1);
            long left = 250 - ((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000);
            struct pollfd pf = { g_rt, POLLIN, 0 };
            if (left <= 0 || poll(&pf, 1, (int)left) <= 0) {
                e = ETIMEDOUT;
                break;
            }
            ssize_t n = recv(g_rt, m.b, sizeof m.b, MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EAGAIN || errno == EINTR)
                    continue;
                e = errno;
                break;
            }
            if (n < (ssize_t)sizeof m.h || m.h.rtm_version != RTM_VERSION || m.h.rtm_type != RTM_GET ||
                m.h.rtm_seq != want || m.h.rtm_pid != me)
                continue;               /* another process's answer: the own one is the one of its seq and pid */
            if (m.h.rtm_errno)
                e = m.h.rtm_errno;
            else if (!(m.h.rtm_flags & RTF_UP) || !m.h.rtm_index)
                e = ESRCH;
            else
                ret = m.h.rtm_index;
            break;
        }
    }
    pthread_mutex_unlock(&g_rt_mu);
    return ret < 0 ? (errno = e, -1) : ret;
}

/* dev on OpenBSD, which has no SO_BINDTODEVICE: the socket takes the routing table of the interface's rdomain
 * (SO_RTABLE, rdomain(4)), and the route of that table to the destination must leave through the interface (else
 * the connection fails, as on Linux where a socket bound to a device has no route through another one). The source
 * address is then the kernel's choice for that route, unless a bind, the listener or keep_client_ip set one. A titer
 * in routing table 0 may set any table; one started in another table (rc.d titer_rtable) only its own. */
static const char *dev_apply(int fd, const char *dev, int fam, const struct sockaddr_storage *dst)
{
    if (g_rt < 0 && !g_rt_tried && seccomp_route_dev_ok()) {
        pthread_mutex_lock(&g_rt_mu);                   /* a dev of a reload, titer without pledge (seccomp no) */
        if (g_rt < 0)
            egress_prepare(true);
        pthread_mutex_unlock(&g_rt_mu);
    }
    if (!seccomp_route_dev_ok() || g_rt < 0)
        return errno = EPERM, "dev: the rules titer started with use no dev (the pledge has not kept \"wroute\" and "
                              "\"route\", no routing socket)";
    struct ifaddrs *all;
    if (getifaddrs(&all) != 0)
        return "cannot list the interfaces (dev)";
    bool found = false, up = false, addr = false;
    unsigned idx = 0, rdomain = 0;
    for (struct ifaddrs *i = all; i; i = i->ifa_next) {
        if (strcmp(i->ifa_name, dev))
            continue;
        found = true;
        up = (i->ifa_flags & IFF_UP) != 0;
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_LINK) {
            idx = ((const struct sockaddr_dl *)(const void *)i->ifa_addr)->sdl_index;
            if (i->ifa_data)
                rdomain = ((const struct if_data *)i->ifa_data)->ifi_rdomain;
        }
        if (i->ifa_addr && i->ifa_addr->sa_family == fam)
            addr = true;
    }
    freeifaddrs(all);
    if (!found || !idx)
        return errno = ENXIO, "dev: no such interface";
    if (!up)
        return errno = ENETDOWN, "dev: the interface is down";
    if (!addr)
        return errno = EADDRNOTAVAIL, fam == AF_INET ? "dev: the interface has no IPv4 address"
                                                     : "dev: the interface has no IPv6 address";
    int t = (int)rdomain;
    if (setsockopt(fd, SOL_SOCKET, SO_RTABLE, &t, sizeof t) != 0)
        return errno == EPERM ? "dev: cannot set the routing table of the interface's rdomain (titer runs in another "
                                "routing table, which may set only its own)"
                              : "dev: cannot set the routing table of the interface's rdomain (SO_RTABLE)";
    if (!dst)
        return NULL;
    int via = route_ifindex(t, dst);
    if (via < 0)
        return errno = ENETUNREACH, "dev: no route to the destination in the routing table of the interface's rdomain";
    if ((unsigned)via != idx)
        return errno = ENETUNREACH, "dev: the route to the destination leaves through another interface";
    return NULL;
}
#endif

#ifdef __FreeBSD__
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <stdatomic.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <sys/time.h>
#include <unistd.h>

#include "capsicum.h"

/* The interface the route of routing table fib to dst leaves through (RTM_GET on a routing socket of that table,
 * route(4)): its index, or -1 with errno (ESRCH: no route). Run by titer, or in capability mode, where no routing
 * socket can be opened, by the sandbox helper (src/capsicum.c). */
int egress_route_ifindex(int fib, const struct sockaddr *dst)
{
    size_t dl = dst->sa_family == AF_INET ? sizeof(struct sockaddr_in)
              : dst->sa_family == AF_INET6 ? sizeof(struct sockaddr_in6) : 0;
    if (!dl || dst->sa_len != dl || fib < 0)
        return errno = EINVAL, -1;
    int s = socket(PF_ROUTE, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (s < 0)
        return -1;
    static _Atomic int seq;
    struct timeval tv = { 1, 0 };                       /* the kernel answers at once; never waited on longer */
    union {
        struct rt_msghdr h;
        char b[sizeof(struct rt_msghdr) + 2 * sizeof(struct sockaddr_storage) + 512];
    } m;
    memset(&m, 0, sizeof m);
    m.h.rtm_version = RTM_VERSION;
    m.h.rtm_type = RTM_GET;
    m.h.rtm_addrs = RTA_DST | RTA_IFP;
    m.h.rtm_seq = atomic_fetch_add(&seq, 1) + 1;
    char *p = m.b + sizeof m.h;
    memcpy(p, dst, dl);
    p += SA_SIZE(&(struct sockaddr){ .sa_len = (uint8_t)dl });
    struct sockaddr_dl ifp = { .sdl_len = sizeof ifp, .sdl_family = AF_LINK };
    memcpy(p, &ifp, sizeof ifp);
    p += SA_SIZE(&(struct sockaddr){ .sa_len = sizeof ifp });
    m.h.rtm_msglen = (u_short)(p - m.b);
    int want = m.h.rtm_seq, ret = -1, e = EIO;
    pid_t me = getpid();
    if (setsockopt(s, SOL_SOCKET, SO_SETFIB, &fib, sizeof fib) != 0 ||
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) != 0 ||
        write(s, m.b, m.h.rtm_msglen) != (ssize_t)m.h.rtm_msglen) {
        e = errno;
    } else {
        for (int i = 0; i < 64; i++) {                  /* the routing messages of others may come first: the own
                                                         * answer is the one of its seq and pid */
            ssize_t n = read(s, m.b, sizeof m.b);
            if (n < 0) {
                e = errno;
                break;
            }
            if (n < (ssize_t)sizeof m.h || m.h.rtm_version != RTM_VERSION || m.h.rtm_type != RTM_GET ||
                m.h.rtm_seq != want || m.h.rtm_pid != me)
                continue;
            if (m.h.rtm_errno)
                e = m.h.rtm_errno;
            else if (!(m.h.rtm_flags & RTF_UP) || !m.h.rtm_index)
                e = ESRCH;
            else
                ret = m.h.rtm_index;
            break;
        }
    }
    close(s);
    return ret < 0 ? (errno = e, -1) : ret;
}

static int route_ifindex(int fib, const struct sockaddr_storage *to)
{
    struct sockaddr_storage dst = *to;              /* titer's addresses may carry no length: the kernel's needs one */
    size_t dl = dst.ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    dst.ss_len = (uint8_t)dl;
    if (!capsicum_on())
        return egress_route_ifindex(fib, (const struct sockaddr *)&dst);
    int64_t r = capsicum_call(OP_ROUTEIF, fib, 0, NULL, NULL, &dst, dl, -1, NULL, 0, NULL, NULL);
    return r > 0 && r <= INT32_MAX ? (int)r : (r > 0 ? (errno = EIO, -1) : -1);
}

/* dev on FreeBSD, which has no SO_BINDTODEVICE: the socket takes the routing table (FIB) of the interface, and the
 * route of that table to the destination must leave through the interface (else the connection fails, as on Linux
 * where a socket bound to a device has no route through another one). The source address is then the kernel's
 * choice for that route, an address of the interface, unless a bind, the listener or keep_client_ip set one. */
static const char *dev_apply(int fd, const char *dev, int fam, const struct sockaddr_storage *dst)
{
    struct ifaddrs *all;
    if (getifaddrs(&all) != 0)
        return "cannot list the interfaces (dev)";
    bool found = false, up = false, addr = false;
    unsigned idx = 0;
    for (struct ifaddrs *i = all; i; i = i->ifa_next) {
        if (strcmp(i->ifa_name, dev))
            continue;
        found = true;
        up = (i->ifa_flags & IFF_UP) != 0;
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_LINK)
            idx = ((const struct sockaddr_dl *)(const void *)i->ifa_addr)->sdl_index;
        if (i->ifa_addr && i->ifa_addr->sa_family == fam)
            addr = true;
    }
    freeifaddrs(all);
    if (!found || !idx)
        return errno = ENXIO, "dev: no such interface";
    if (!up)
        return errno = ENETDOWN, "dev: the interface is down";
    if (!addr)
        return errno = EADDRNOTAVAIL, fam == AF_INET ? "dev: the interface has no IPv4 address"
                                                     : "dev: the interface has no IPv6 address";
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strlcpy(ifr.ifr_name, dev, sizeof ifr.ifr_name);
    if (ioctl(fd, SIOCGIFFIB, &ifr) != 0)
        return "dev: cannot read the routing table (FIB) of the interface";
    int fib = ifr.ifr_fib;
    if (setsockopt(fd, SOL_SOCKET, SO_SETFIB, &fib, sizeof fib) != 0)
        return "dev: cannot set the routing table (FIB) of the interface (SO_SETFIB)";
    if (!dst)
        return NULL;
    int via = route_ifindex(fib, dst);
    if (via < 0)
        return errno = ENETUNREACH, "dev: no route to the destination in the routing table (FIB) of the interface";
    if ((unsigned)via != idx)
        return errno = ENETUNREACH, "dev: the route to the destination leaves through another interface";
    return NULL;
}
#endif

const char *egress_bind(int fd, const struct sockaddr_storage *src, int fam)
{
    if (src->ss_family != fam) {
        errno = EAFNOSUPPORT;
        return "source and destination address families differ";
    }
    socklen_t l = fam == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    if (bind(fd, (const struct sockaddr *)src, l) != 0)
        return "cannot bind the source address";
    return NULL;
}

const char *egress_apply(int fd, const rule_t *r, int fam, const struct sockaddr_storage *dst)
{
    (void)dst;
    if (!r)
        return NULL;
#ifdef __linux__                    /* FreeBSD: mark and dev are the FIB; OpenBSD: the routing table */
    if (r->has_mark) {
        uint32_t m = r->mark;
        if (setsockopt(fd, SOL_SOCKET, SO_MARK, &m, sizeof m) != 0)
            return "cannot set the firewall mark (needs CAP_NET_ADMIN)";
    }
    if (r->dev[0] && setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, r->dev, (socklen_t)strlen(r->dev) + 1) != 0)
        return "cannot bind to the interface";
#elif defined(__FreeBSD__)
    if (r->has_mark) {                  /* the routing table (FIB) of the connection (rules.c checks net.fibs) */
        int fib = (int)r->mark;
        if (setsockopt(fd, SOL_SOCKET, SO_SETFIB, &fib, sizeof fib) != 0)
            return "cannot set the routing table (SO_SETFIB; net.fibs)";
    }
    if (r->dev[0]) {                    /* the rules refuse dev with mark (both are the FIB) */
        const char *why = dev_apply(fd, r->dev, fam, dst);
        if (why)
            return why;
    }
#elif defined(__OpenBSD__)
    if (r->has_mark) {                  /* the routing table of the connection (proxy.c checked it exists, pledge) */
        int t = (int)r->mark;
        if (setsockopt(fd, SOL_SOCKET, SO_RTABLE, &t, sizeof t) != 0)
            return "cannot set the routing table (SO_RTABLE; route -T)";
    }
    if (r->dev[0]) {                    /* the rules refuse dev with mark (both are the routing table) */
        const char *why = dev_apply(fd, r->dev, fam, dst);
        if (why)
            return why;
    }
#endif
    if (r->has_bind) {
        struct sockaddr_storage src = *r->bind;
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)&src;
        if (src.ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&a6->sin6_addr)) {
            struct sockaddr_in a4 = { .sin_family = AF_INET };
            memcpy(&a4.sin_addr, a6->sin6_addr.s6_addr + 12, 4);
            memset(&src, 0, sizeof src);
            memcpy(&src, &a4, sizeof a4);
        }
        return egress_bind(fd, &src, fam);
    }
    return NULL;
}
