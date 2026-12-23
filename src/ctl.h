/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * titerctl(8): the same program called by that name (a link) talks to a running titer
 * through its admin_socket; the protocol is in admin.h.
 */
#ifndef TITER_CTL_H
#define TITER_CTL_H

/* OpenBSD and FreeBSD have no /run: the rc.d scripts and install-openbsd, install-freebsd put admin_socket in
 * /var/run/titer */
#if defined(__OpenBSD__) || defined(__FreeBSD__)
#define CTL_DEFAULT_SOCKET "/var/run/titer/titer.sock"
#else
#define CTL_DEFAULT_SOCKET "/run/titer/titer.sock"
#endif

#include "sbuf.h"

int ctl_main(int argc, char **argv);

#endif
