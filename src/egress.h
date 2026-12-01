/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * How a rule's connections leave: firewall mark, interface and source address. Used for
 * connections to destinations and for health checks, so that both take the same path.
 */
#ifndef TITER_EGRESS_H
#define TITER_EGRESS_H

#include "rules.h"

/* Apply r's mark, dev and bind to the socket fd of address family fam. Returns NULL, or a
 * short reason (errno is set). r may be NULL. */
const char *egress_apply(int fd, const rule_t *r, int fam);

/* Bind fd to src (port 0) for a destination of family fam. Returns NULL or a reason. */
const char *egress_bind(int fd, const struct sockaddr_storage *src, int fam);

#endif
