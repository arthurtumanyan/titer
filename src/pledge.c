/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * pledge(2) for titer.conf(5) seccomp on OpenBSD (the build uses this file in place of seccomp.c; on FreeBSD too,
 * where seccomp yes is capability mode, src/capsicum.c): after the user
 * switch and unveil, before any thread starts, titer keeps only the promises it needs while it runs: stdio, rpath
 * (reloads read titer.conf, the rule files and lists), wpath and cpath (the access log, its rotation, the pid file
 * and the admin socket removed at the stop), inet and dns (clients, upstreams, health checks, network sources), unix
 * (the admin socket); sendfd and recvfd with the feature upgrade (the listening sockets to titer-supervise, which
 * starts the new binary; the counters' block between the two titers). No exec and no proc: titer starts no
 * program; no fattr or chown:
 * after the switch titer hands no file over. A call outside the promises ends titer with SIGABRT (the violation is
 * reported only on a terminal the process has, which titer does not); with seccomp log the "error" promise makes it
 * fail with ENOSYS instead, and nothing is logged: ktrace -t p of titer records the refused calls. No promise can
 * be added later, so a reload keeps them.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "config.h"
#include "capsicum.h"
#include "feature.h"
#include "log.h"
#include "seccomp.h"

/* "route" with it: the route to a dev rule's destination read from the routing table (RTM_GET, src/egress.c), kept
 * only when the rules titer starts with use a dev, which sets the routing table of the interface's rdomain as well.
 * "wroute": setsockopt SO_RTABLE of a rule's mark (OpenBSD: the routing table of the connection), kept only when
 * the rules titer starts with use one, as Linux keeps CAP_NET_ADMIN for SO_MARK; without it the kernel ends titer
 * at such a call, so a mark that comes later (a reload) is refused before (src/proxy.c) */
static bool sc_route, sc_route_off, sc_route_read, sc_route_read_off, sc_recvfd;

/* "recvfd" without the feature upgrade: the reply sockets of quic flows from titer-opener (src/opener.c) */
void seccomp_recvfd(bool on) { sc_recvfd = on; }

void seccomp_route(bool on) { sc_route = on; }
void seccomp_route_dev(bool on) { sc_route_read = on; }
bool seccomp_route_ok(void) { return !sc_route_off; }
bool seccomp_route_dev_ok(void) { return !sc_route_off && !sc_route_read_off; }

bool seccomp_apply(int mode, bool inherited, char *err, size_t errlen)
{
    (void)inherited;
    if (mode == SC_NO)
        return true;
    char promises[160];
    snprintf(promises, sizeof promises, "stdio rpath wpath cpath inet dns unix%s%s%s",
             sc_route || sc_route_read ? sc_route_read ? " wroute route" : " wroute" : "",
             FEAT_upgrade ? " sendfd recvfd" : sc_recvfd ? " recvfd" : "", mode == SC_LOG ? " error" : "");
#ifdef __OpenBSD__
    if (pledge(promises, NULL) != 0) {
        snprintf(err, errlen, "seccomp: pledge(\"%s\"): %s", promises, strerror(errno));
        return false;
    }
    sc_route_off = !sc_route && !sc_route_read;
    sc_route_read_off = !sc_route_read;
    log_info("seccomp: system calls restricted by pledge(\"%s\")", promises);
#elif defined(__FreeBSD__)
    /* capability mode has no logging form: seccomp log runs titer outside it */
    if (mode == SC_LOG) {
        log_warn("seccomp log: capability mode (Capsicum) cannot only log; titer runs outside it (ktrace -t p of "
                 "titer shows what capability mode would refuse)");
        return true;
    }
    return capsicum_enter(err, errlen);
#else
    (void)err;
    (void)errlen;
    log_warn("seccomp: this system has no pledge(2); titer runs without a system call restriction");
#endif
    return true;
}
