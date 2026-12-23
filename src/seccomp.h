/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * seccomp-bpf (titer.conf(5) seccomp): after the user switch and before any thread starts, titer
 * allows itself only the system calls it uses (src/seccomp_calls.h). The filter is written by
 * hand, without libseccomp: it checks the architecture first, so calls made with another
 * architecture's numbers (x32 on x86_64, i386 through int 0x80) are refused too. A refused call
 * stops titer with SIGSYS after a line on stderr that names it; with seccomp log the kernel only
 * logs it. A binary upgrade inherits the filter; the new titer adds its own only when its mode
 * differs. Architectures without a filter, and kernels without seccomp, run without one (warning).
 * On OpenBSD the same setting pledges titer instead (src/pledge.c).
 */
#ifndef TITER_SECCOMP_H
#define TITER_SECCOMP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

#ifdef __linux__
#include <linux/filter.h>

/* the x32 marker of system call numbers (asm/unistd.h); musl's <sys/syscall.h> does not define it */
#if defined(__x86_64__) && !defined(__X32_SYSCALL_BIT)
#define __X32_SYSCALL_BIT 0x40000000
#endif

/* the instructions of the filter for mode (SC_YES or SC_LOG) in out; 0 when this
 * architecture has none or out is too small */
size_t seccomp_build(int mode, struct sock_filter *out, size_t max);

/* AUDIT_ARCH_x of this build; 0 when it has no filter */
uint32_t seccomp_arch(void);

#endif

/* OpenBSD: whether the pledge keeps "wroute", which setsockopt SO_RTABLE (the rule word mark: the routing table of
 * the connection) needs: when the rules titer starts with use a mark; set before seccomp_apply. seccomp_route_ok:
 * whether a mark can be applied now (no pledge yet, or one that kept "wroute"); true on the other systems. */
void seccomp_route(bool on);
bool seccomp_route_ok(void);
/* OpenBSD: whether the pledge keeps "route" and "wroute" for a dev (the interface's routing table, and the route to the
 * destination read, src/egress.c): when the rules titer starts with use a dev. seccomp_route_dev_ok: whether a dev
 * can be applied now; true on the other systems. */
void seccomp_route_dev(bool on);
/* OpenBSD: the pledge keeps "recvfd" (without the feature upgrade too) for the sockets of titer-opener: a quic
 * listener; a no-op on the other systems */
void seccomp_recvfd(bool on);
bool seccomp_route_dev_ok(void);

/* Installs the filter for mode; inherited: titer started from a binary upgrade. OpenBSD: pledge(2) (pledge.c). */
bool seccomp_apply(int mode, bool inherited, char *err, size_t errlen);

#endif
