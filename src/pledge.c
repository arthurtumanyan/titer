/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * pledge(2) for titer.conf(5) seccomp on OpenBSD (the build uses this file in place of seccomp.c): after the user
 * switch and unveil, before any thread starts, titer keeps only the promises it needs while it runs: stdio, rpath
 * (reloads read titer.conf, the rule files and lists), wpath and cpath (the access log, its rotation, the pid file
 * and the admin socket removed at the stop), inet and dns (clients, upstreams, health checks, network sources), unix
 * (the admin socket). No exec and no proc: titer starts no program (upgrade is not built here); no fattr or chown:
 * after the switch titer hands no file over. A call outside the promises ends titer with SIGABRT and a line in the
 * kernel log; with seccomp log the "error" promise makes it fail with ENOSYS instead, and the kernel logs it. No
 * promise can be added later, so a reload keeps them.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "log.h"
#include "seccomp.h"

bool seccomp_apply(int mode, bool inherited, char *err, size_t errlen)
{
    (void)inherited;
    if (mode == SC_NO)
        return true;
    char promises[128];
    snprintf(promises, sizeof promises, "stdio rpath wpath cpath inet dns unix%s", mode == SC_LOG ? " error" : "");
    if (pledge(promises, NULL) != 0) {
        snprintf(err, errlen, "seccomp: pledge(\"%s\"): %s", promises, strerror(errno));
        return false;
    }
    log_info("seccomp: system calls restricted by pledge(\"%s\")", promises);
    return true;
}
