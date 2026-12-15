/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>

#include "egress.h"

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

const char *egress_apply(int fd, const rule_t *r, int fam)
{
    if (!r)
        return NULL;
#ifdef __linux__                    /* elsewhere the rules refuse both (rules.c) */
    if (r->has_mark) {
        uint32_t m = r->mark;
        if (setsockopt(fd, SOL_SOCKET, SO_MARK, &m, sizeof m) != 0)
            return "cannot set the firewall mark (needs CAP_NET_ADMIN)";
    }
    if (r->dev[0] && setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, r->dev, (socklen_t)strlen(r->dev) + 1) != 0)
        return "cannot bind to the interface";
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
