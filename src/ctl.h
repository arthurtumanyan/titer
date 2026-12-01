/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * titerctl(8): the same program called by that name (a link) talks to a running titer
 * through its admin_socket; the protocol is in admin.h.
 */
#ifndef TITER_CTL_H
#define TITER_CTL_H

#define CTL_DEFAULT_SOCKET "/run/titer/titer.sock"

#include "sbuf.h"

int ctl_main(int argc, char **argv);

#endif
