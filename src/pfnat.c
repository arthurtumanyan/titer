/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* The original destination of a connection that a pf rdr-to rule sent to a transparent listener (FreeBSD).
 *
 * pf of FreeBSD rewrites the destination of a redirected connection (and of a UDP flow: the quic listener); the address the client asked for is kept in
 * the state, and DIOCNATLOOK on /dev/pf reads it back (pf(4)). /dev/pf is opened read-only before the user switch
 * (it belongs to root, mode 0600) and kept for the life of the process, so that listeners a reload adds work too;
 * DIOCNATLOOK is one of the requests a read-only descriptor may make. pf's own divert-to of FreeBSD is divert(4)
 * and does not deliver to a listening socket, hence rdr-to:
 *
 *     rdr pass on em1 inet proto tcp to port { 80 443 } -> 127.0.0.1 port 3129
 *
 * Elsewhere this file defines nothing. */
#ifdef __FreeBSD__
#include <errno.h>
#include <stdio.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#include "pfnat.h"

static int pf_fd = -1;
static int pf_errno;

void pfnat_open(void)
{
    if (pf_fd >= 0)
        return;
    pf_fd = open("/dev/pf", O_RDONLY | O_CLOEXEC);
    pf_errno = pf_fd < 0 ? errno : 0;
    if (pf_fd < 0)
        return;
    /* the one request titer makes of pf: the original destination of a redirected connection (DIOCNATLOOK).
     * Read-only, /dev/pf would answer every DIOCGET* request too (the rules, the states of the host, the tables) */
    cap_rights_t r;
    const unsigned long cmds[] = { DIOCNATLOOK };
    if (cap_rights_limit(pf_fd, cap_rights_init(&r, CAP_IOCTL)) != 0 || cap_ioctls_limit(pf_fd, cmds, 1) != 0) {
        pf_errno = errno;
        close(pf_fd);
        pf_fd = -1;
    }
}

const char *pfnat_why(void)
{
    static char why[160];
    if (pf_fd >= 0)
        return NULL;
    if (pf_errno == ENOENT)
        return "pf is not loaded (kldload pf, pf_enable=YES in rc.conf)";
    snprintf(why, sizeof why, "/dev/pf: %s (titer opens it at its start as root)", strerror(pf_errno ? pf_errno : EBADF));
    return why;
}

/* an IPv4 address of an IPv4-mapped IPv6 socket address written as AF_INET */
static void unmap(struct sockaddr_storage *s)
{
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)s;
    if (s->ss_family != AF_INET6 || !IN6_IS_ADDR_V4MAPPED(&a6->sin6_addr))
        return;
    struct sockaddr_in a4 = { .sin_len = sizeof a4, .sin_family = AF_INET, .sin_port = a6->sin6_port };
    memcpy(&a4.sin_addr, &a6->sin6_addr.s6_addr[12], 4);
    memset(s, 0, sizeof *s);
    memcpy(s, &a4, sizeof a4);
}

bool pfnat_lookup(int fd, struct sockaddr_storage *dst)
{
    struct sockaddr_storage peer, me;
    socklen_t pl = sizeof peer, ml = sizeof me;
    if (getpeername(fd, (struct sockaddr *)&peer, &pl) != 0 || getsockname(fd, (struct sockaddr *)&me, &ml) != 0)
        return false;
    return pfnat_lookup_addr(IPPROTO_TCP, &peer, &me, dst);
}

bool pfnat_lookup_addr(int proto, const struct sockaddr_storage *peer_in, const struct sockaddr_storage *me_in,
                       struct sockaddr_storage *dst)
{
    if (pf_fd < 0) {
        errno = EBADF;
        return false;
    }
    struct sockaddr_storage peer = *peer_in, me = *me_in;
    unmap(&peer);
    unmap(&me);
    if (peer.ss_family != me.ss_family) {
        errno = EAFNOSUPPORT;
        return false;
    }
    struct pfioc_natlook nl;
    memset(&nl, 0, sizeof nl);
    nl.af = peer.ss_family;
    nl.proto = (uint8_t)proto;
    nl.direction = PF_OUT;
    if (peer.ss_family == AF_INET) {
        const struct sockaddr_in *p = (const struct sockaddr_in *)&peer, *m = (const struct sockaddr_in *)&me;
        nl.saddr.v4 = p->sin_addr;
        nl.daddr.v4 = m->sin_addr;
        nl.sport = p->sin_port;
        nl.dport = m->sin_port;
    } else {
        const struct sockaddr_in6 *p = (const struct sockaddr_in6 *)&peer, *m = (const struct sockaddr_in6 *)&me;
        nl.saddr.v6 = p->sin6_addr;
        nl.daddr.v6 = m->sin6_addr;
        nl.sport = p->sin6_port;
        nl.dport = m->sin6_port;
    }
    if (ioctl(pf_fd, DIOCNATLOOK, &nl) != 0)
        return false;                           /* ENOENT: no state, the connection was not redirected by pf */
    memset(dst, 0, sizeof *dst);
    if (nl.af == AF_INET) {
        struct sockaddr_in *d = (struct sockaddr_in *)dst;
        d->sin_len = sizeof *d;
        d->sin_family = AF_INET;
        d->sin_addr = nl.rdaddr.v4;
        d->sin_port = nl.rdport;
    } else {
        struct sockaddr_in6 *d = (struct sockaddr_in6 *)dst;
        d->sin6_len = sizeof *d;
        d->sin6_family = AF_INET6;
        d->sin6_addr = nl.rdaddr.v6;
        d->sin6_port = nl.rdport;
    }
    return true;
}
#else
typedef int pfnat_unused;                       /* ISO C: a translation unit declares something */
#endif
