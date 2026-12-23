/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Capsicum on FreeBSD (titer.conf(5) seccomp and landlock): titer enters capability mode (cap_enter(2)) after the
 * user switch, before any thread starts. In capability mode a process has no global name space: no path, no
 * connect(2) or bind(2) of a socket, no sendto(2) with an address. What titer still needs of them (a reload reads its
 * files again, upstreams are connected, the resolver sends its queries, the access log is reopened) goes to a helper
 * process forked before cap_enter (pdfork(2), ended with titer): the calls of titer's own code are linked to the
 * wrappers of capsicum.c (the linker's --wrap), which pass them with their descriptor over a unix socket of the
 * calling thread. The helper allows the paths of landlock_rules with the rights unveil(2) gives them on OpenBSD,
 * joined over the directories above a path as Landlock joins them (landlock no: every path) and the network as pledge(2) does (any address). Only titer's own calls are wrapped:
 * the system libraries' own files are opened before cap_enter (the user and group databases, the time zone).
 */
#ifndef TITER_CAPSICUM_H
#define TITER_CAPSICUM_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __FreeBSD__
/* a file rule of landlock: path and its rights as unveil(2) has them ("rwcx"); "" only turns the
 * rules on; never called: every path allowed */
bool capsicum_allow(const char *path, const char *perms);
/* the helper forked and capability mode entered; false with err on a failure */
bool capsicum_enter(char *err, size_t errlen);
/* true once titer is in capability mode */
bool capsicum_on(void);

/* between capsicum.c and the wrappers of capwrap.c */
#include <stdint.h>
struct utsname;
enum capsicum_op {
    OP_CHANNEL = 1, OP_OPEN, OP_STAT, OP_ACCESS, OP_REALPATH, OP_READLINK, OP_UNLINK, OP_MKDIR, OP_CHMOD, OP_RENAME,
    OP_STATFS, OP_STATVFS, OP_CONNECT, OP_BIND, OP_SENDMSG, OP_GETADDRINFO, OP_GETIFADDRS, OP_SYSCTL,
    OP_SYSCTLBYNAME, OP_IFINDEX, OP_KENV, OP_OPENAT, OP_MKDIRAT, OP_FCHMOD, OP_ROUTEIF
};
struct cap_req { uint32_t op; int32_t a, b; uint32_t n1, n2, n3; };
#define MSG_MAX (72 * 1024)                 /* a datagram of 64 KiB, its address and control data */
/* a request to the helper: its result with errno; out (up to outmax) and *outn, *fd_out an opened descriptor */
int64_t capsicum_call(uint32_t op, int32_t a, int32_t b, const char *s1, const char *s2, const void *d, size_t dn,
                      int fd, void *out, size_t outmax, size_t *outn, int *fd_out);
/* uname(3) as it was before capability mode */
const struct utsname *capsicum_uname(void);
#endif

#endif
