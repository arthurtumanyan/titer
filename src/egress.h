/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * How a rule's connections leave: firewall mark, interface and source address. Used for
 * connections to destinations and for health checks, so that both take the same path.
 */
#ifndef TITER_EGRESS_H
#define TITER_EGRESS_H

#include "rules.h"

/* Apply r's mark, dev and bind to the socket fd of address family fam, for a connection to dst
 * (FreeBSD: dev checks the route to it). Returns NULL, or a short reason (errno is set). r may be NULL. */
const char *egress_apply(int fd, const rule_t *r, int fam, const struct sockaddr_storage *dst);

#ifdef __OpenBSD__
#include <stdbool.h>
/* The routing socket a dev reads its route on, opened when dev is true (the rules titer starts with use one): before
 * the pledge, which allows no socket of AF_ROUTE */
void egress_prepare(bool dev);
#endif

#ifdef __FreeBSD__
/* The index of the interface the route of routing table fib to dst leaves through, or -1 with errno */
int egress_route_ifindex(int fib, const struct sockaddr *dst);
#endif

/* Bind fd to src (port 0) for a destination of family fam. Returns NULL or a reason. */
const char *egress_bind(int fd, const struct sockaddr_storage *src, int fam);

/* FreeBSD, keep_client_ip: the SO_USER_COOKIE of titer's sockets bound to a client's address; titer's ipfw rules
 * (src/syschange.c, IPFW_COOKIE) record their states by it (sockarg) */
#define EGRESS_KEEP_COOKIE 0x74697472u

#endif
