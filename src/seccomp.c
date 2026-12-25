/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/audit.h>
#include <linux/seccomp.h>
#ifdef __GLIBC__
#include <asm/termbits.h>                           /* struct termios2: the size in TCGETS2 */
#endif

#include "feature.h"
#include "log.h"
#include "seccomp.h"

#if defined(__x86_64__) && !defined(__ILP32__)
#define SC_ARCH AUDIT_ARCH_X86_64
#elif defined(__i386__)
#define SC_ARCH AUDIT_ARCH_I386
#elif defined(__aarch64__) && !defined(__AARCH64EB__)
#define SC_ARCH AUDIT_ARCH_AARCH64
#elif defined(__arm__) && defined(__ARMEB__)
#define SC_ARCH AUDIT_ARCH_ARMEB
#elif defined(__arm__)
#define SC_ARCH AUDIT_ARCH_ARM
#elif defined(__riscv) && __riscv_xlen == 64
#define SC_ARCH AUDIT_ARCH_RISCV64
#elif defined(__mips__) && _MIPS_SIM == _ABIO32 && defined(__MIPSEL__)
#define SC_ARCH AUDIT_ARCH_MIPSEL
#elif defined(__mips__) && _MIPS_SIM == _ABIO32
#define SC_ARCH AUDIT_ARCH_MIPS
#elif defined(__mips__) && _MIPS_SIM == _ABI64 && defined(__MIPSEL__)
#define SC_ARCH AUDIT_ARCH_MIPSEL64
#elif defined(__mips__) && _MIPS_SIM == _ABI64
#define SC_ARCH AUDIT_ARCH_MIPS64
#elif defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define SC_ARCH AUDIT_ARCH_PPC64LE
#elif defined(__powerpc64__)
#define SC_ARCH AUDIT_ARCH_PPC64
#elif defined(__s390x__)
#define SC_ARCH AUDIT_ARCH_S390X
#else
#define SC_ARCH 0u
#endif

/* builds with sanitizers: their runtime makes calls titer does not (the leak check at exit
 * stops the threads with ptrace from a helper it clones; at start, also in the new process of
 * an upgrade, the runtime checks address randomization with personality) */
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define SC_SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define SC_SANITIZED 1
#endif
#endif

static const int calls[] = {
#include "seccomp_calls.h"
#ifdef SC_SANITIZED
    __NR_ptrace, __NR_wait4, __NR_process_vm_readv, __NR_personality,
#endif
};

/* a binary upgrade: the new process is started and waited for, and killed when it is late */
static const int upgrade_calls[] = {
#ifdef __NR_fork
    __NR_fork,
#endif
#ifdef __NR_wait4
    __NR_wait4,
#endif
#ifdef __NR_waitpid
    __NR_waitpid,
#endif
    __NR_execve, __NR_kill,
};

#define N_CALLS (sizeof calls / sizeof calls[0] + sizeof upgrade_calls / sizeof upgrade_calls[0] + sizeof nss_calls / sizeof nss_calls[0])
/* timerfd_create and timerfd_settime (timerfd_settime64 on 32-bit ones) are made by systemd's nss-systemd (systemd
 * 262) for the timeout of its question to systemd-userdbd, in getpwnam, getpwuid and getgrgid of a user or group no
 * file holds (titer: owner_hint at a reload when it runs as root, the panel's file list). Refused with an error,
 * the module connects but never asks, and a user only systemd knows is not found; refused with a stop, titer stops
 * (gdb catch syscall, 26 December 2026). They make and arm a timer descriptor and nothing else; the alarm clocks
 * need CAP_WAKE_ALARM, which titer does not keep after its user switch. Compared after every other list, so the calls of those lists
 * run the same instructions as without them. */
static const int nss_calls[] = {
    __NR_timerfd_create,
#ifdef __NR_timerfd_settime
    __NR_timerfd_settime,
#endif
#ifdef __NR_timerfd_settime64
    __NR_timerfd_settime64,
#endif
#ifdef __NR_timerfd_settime32
    __NR_timerfd_settime32,                         /* musl's name of the 32-bit form: its fallback on old kernels */
#endif
};

/* reading and setting extended attributes fails with EOPNOTSUPP instead of stopping titer: the C library's
 * lookups of names (nss-resolve), users and groups (nss-systemd) reach them through systemd's modules, which tag
 * their socket to systemd-resolved or systemd-userdbd with user.varlink (systemd 262) and take EOPNOTSUPP as "not
 * supported here": the lookup goes on and the module stops trying (measured: one attempt per process, the same
 * answers as without a filter). titer itself uses none of them and gets nothing from them; listing and removing
 * attributes stays refused. They are compared after the allowed calls, so an allowed call runs the same
 * instructions as without them. getxattrat and setxattrat (Linux 6.13) are numbered from io_uring_setup (425):
 * numbers from 424 on are the same on every architecture past its base (4000 and 5000 on mips), so a kernel newer
 * than the C library's headers gets the same answer (headers older than Linux 5.1, without io_uring_setup, give
 * them only where they name them). */
#ifdef __NR_io_uring_setup
#define SC_NR_UNIFIED(nr) (__NR_io_uring_setup - 425 + (nr))
#ifdef __NR_getxattrat
_Static_assert(__NR_getxattrat == SC_NR_UNIFIED(464) && __NR_setxattrat == SC_NR_UNIFIED(463),
               "getxattrat and setxattrat are not 464 and 463 past the base of the architecture");
#endif
#define SC_NR_GETXATTRAT SC_NR_UNIFIED(464), SC_NR_UNIFIED(463),
#elif defined(__NR_getxattrat)
#define SC_NR_GETXATTRAT __NR_getxattrat, __NR_setxattrat,
#else
#define SC_NR_GETXATTRAT
#endif
static const int xattr_calls[] = {
    __NR_getxattr, __NR_lgetxattr, __NR_fgetxattr, __NR_setxattr, __NR_lsetxattr, __NR_fsetxattr,
    SC_NR_GETXATTRAT                                /* getxattrat, setxattrat */
};
#define SC_XATTR (2 * (sizeof xattr_calls / sizeof xattr_calls[0]))   /* the instructions for them */

/* a jump to the final "allow" skips at most 255 instructions: the calls after it, the xattr checks and the "deny" */
_Static_assert(N_CALLS + SC_XATTR < 250, "too many system calls for one jump table");

/* clone starts threads and, for an upgrade, the new process; with a CLONE_NEW* flag it would make
 * namespaces, which unshare and setns are refused for. clone3 takes its flags in memory, where a
 * filter cannot read them: it fails with ENOSYS, and the C library falls back to clone. */
#define SC_NEW_NS ((uint32_t)(CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | \
                              CLONE_NEWPID | CLONE_NEWNET))
#if defined(__s390__)
#define SC_CLONE_ARG 1                              /* s390: clone(stack, flags, ...) */
#else
#define SC_CLONE_ARG 0
#endif
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define SC_LOW_WORD 4                               /* where the low 32 bits of an argument are */
#else
#define SC_LOW_WORD 0
#endif
#ifdef __NR_clone3
#define SC_CLONE 7                                  /* the instructions for clone and clone3 */
#else
#define SC_CLONE 5
#endif

/* ioctl only with the requests made for titer: FIONREAD (the C library's resolver sizes an
 * answer with it), SIOCGIFINDEX (if_nametoindex: a link-local nameserver in resolv.conf, read
 * again at a reload), TCGETS and TIOCGPGRP, which bash asks at the start of a wrapper script at
 * titer's path (a binary upgrade runs it under the filter), TCGETS2, which newer glibc (2.44) asks in
 * isatty() and tcgetattr() instead of TCGETS, and TIOCGWINSZ, musl's isatty() and its first write to
 * stdout (in a binary upgrade's new process); the last four only read. The request
 * is compared in its low 32 bits, all the kernel takes of it; any other request (TIOCSTI, which
 * pushes input into a terminal, among them) is refused. */
#ifdef __NR_ioctl
#ifdef TCGETS2
#define SC_TCGETS2 1
#else
#define SC_TCGETS2 0                                /* no termios2 on this architecture (or musl) */
#endif
#define SC_IOCTL (9 + SC_TCGETS2)                   /* the instructions for ioctl */
#else
#define SC_IOCTL 0
#endif

#ifdef __x86_64__
#define X32 1                                       /* x32 calls: the x86_64 numbers with __X32_SYSCALL_BIT */
#else
#define X32 0
#endif

uint32_t seccomp_arch(void) { return SC_ARCH; }

static size_t add_calls(struct sock_filter *f, size_t n, const int *nr, size_t k, size_t total, size_t *done)
{
    for (size_t i = 0; i < k; i++, (*done)++)    /* jump over the calls after this one and the "deny" */
        f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr[i],
                                              (uint8_t)(total - *done), 0);
    return n;
}

size_t seccomp_build(int mode, struct sock_filter *out, size_t max)
{
    uint32_t deny = mode == SC_LOG ? SECCOMP_RET_LOG : SECCOMP_RET_TRAP;
    size_t total = sizeof calls / sizeof calls[0] + (FEAT_upgrade ? sizeof upgrade_calls / sizeof upgrade_calls[0] : 0) +
                   sizeof nss_calls / sizeof nss_calls[0];
    if (!SC_ARCH || max < total + 6 + 2 * X32 + SC_CLONE + SC_XATTR + SC_IOCTL)  /* 2 loads, the arch check and its
                                                                          * refusal, the last refusal and the
                                                                          * allow, 2 more for x32, the clone,
                                                                          * xattr and ioctl checks */
        return 0;
    size_t n = 0, done = 0;
    out[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    out[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SC_ARCH, 1, 0);
    out[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, deny);
    out[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
#if X32
    out[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, __X32_SYSCALL_BIT, 0, 1);   /* x32 */
    out[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, deny);
#endif
#ifdef __NR_clone3
    out[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone3, 0, 1);
    out[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);
#endif
#ifdef __NR_ioctl
    out[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ioctl, 0, 8 + SC_TCGETS2);
    out[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,     /* the request: the second argument */
                                            offsetof(struct seccomp_data, args) + 8 + SC_LOW_WORD);
    out[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)FIONREAD, 5 + SC_TCGETS2, 0);
    out[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)SIOCGIFINDEX, 4 + SC_TCGETS2, 0);
    out[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)TCGETS, 3 + SC_TCGETS2, 0);
    out[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)TIOCGPGRP, 2 + SC_TCGETS2, 0);
    out[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)TIOCGWINSZ, 1 + SC_TCGETS2, 0);
#if SC_TCGETS2
    out[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)TCGETS2, 1, 0);
#endif
    out[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, deny);
    out[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
#endif
    out[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_clone, 0, 4);
    out[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                            offsetof(struct seccomp_data, args) + 8 * SC_CLONE_ARG + SC_LOW_WORD);
    out[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, SC_NEW_NS, 0, 1);
    out[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, deny);
    out[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    n = add_calls(out, n, calls, sizeof calls / sizeof calls[0], total + SC_XATTR, &done);
    if (FEAT_upgrade)
        n = add_calls(out, n, upgrade_calls, sizeof upgrade_calls / sizeof upgrade_calls[0], total + SC_XATTR, &done);
    n = add_calls(out, n, nss_calls, sizeof nss_calls / sizeof nss_calls[0], total + SC_XATTR, &done);
    for (size_t i = 0; i < sizeof xattr_calls / sizeof xattr_calls[0]; i++) {   /* in every mode, like clone3 */
        out[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)xattr_calls[i], 0, 1);
        out[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EOPNOTSUPP);
    }
    out[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, deny);
    out[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    return n;
}

static size_t put(char *m, size_t n, const char *s)
{
    while (*s && n < 255)
        m[n++] = *s++;
    return n;
}

/* SIGSYS from a refused call: one line on stderr (only async-signal-safe calls), then the
 * default action (SA_RESETHAND) stops titer */
static void on_sigsys(int sig, siginfo_t *si, void *uc)
{
    (void)uc;
    char m[256], d[12];
    size_t n = put(m, 0, "titer: seccomp: system call ");
    unsigned v = (unsigned)si->si_syscall;
    size_t k = sizeof d;
    do d[--k] = (char)('0' + v % 10); while ((v /= 10) != 0);
    while (k < sizeof d)
        m[n++] = d[k++];
    if (si->si_arch != SC_ARCH)
        n = put(m, n, " of another architecture");
    n = put(m, n, " is not allowed; titer stops (titer.conf(5) seccomp)\n");
    ssize_t w = write(2, m, n);
    (void)w;
    raise(sig);
}

static const char *mode_name(int mode) { return mode == SC_LOG ? "log" : mode == SC_NO ? "no" : "yes"; }

/* how much a mode refuses: no < log < yes */
static int strength(const char *name) { return !name ? 0 : !strcmp(name, "yes") ? 2 : !strcmp(name, "log"); }

/* the identity of a filter program: FNV-1a 64 of its instructions, 16 hex digits in id */
static void prog_id(const struct sock_filter *f, size_t n, char id[17])
{
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; i++) {
        uint32_t w[2] = { (uint32_t)f[i].code | (uint32_t)f[i].jt << 16 | (uint32_t)f[i].jf << 24, f[i].k };
        for (size_t b = 0; b < 8; b++) {
            h ^= (uint8_t)(w[b / 4] >> (8 * (b % 4)));
            h *= 1099511628211ULL;
        }
    }
    snprintf(id, 17, "%016llx", (unsigned long long)h);
}

/* the routing table of OpenBSD's pledge (src/pledge.c); on Linux a mark is SO_MARK, kept by CAP_NET_ADMIN (priv.c) */
void seccomp_route(bool on) { (void)on; }
bool seccomp_route_ok(void) { return true; }
void seccomp_route_dev(bool on) { (void)on; }
bool seccomp_route_dev_ok(void) { return true; }
void seccomp_recvfd(bool on) { (void)on; }

bool seccomp_apply(int mode, bool inherited, char *err, size_t errlen)
{
    if (!inherited)
        unsetenv("TITER_SECCOMP");                  /* only a titer before an upgrade sets it */
    const char *env = inherited && prctl(PR_GET_SECCOMP, 0L, 0L, 0L, 0L) == 2 ? getenv("TITER_SECCOMP") : NULL;
    /* "MODE:ID" (MODE alone from a titer before the identity was added) */
    char had_mode[8] = "";
    const char *had = NULL, *had_id = NULL;
    if (env) {
        const char *colon = strchr(env, ':');
        size_t ml = colon ? (size_t)(colon - env) : strlen(env);
        if (ml < sizeof had_mode) {
            memcpy(had_mode, env, ml);
            had_mode[ml] = '\0';
            had = had_mode;
            had_id = colon ? colon + 1 : NULL;
        }
    }
    struct sock_filter f[N_CALLS + 6 + 2 * X32 + SC_CLONE + SC_XATTR + SC_IOCTL];
    char id[17];
    /* a filter that ends the process stays with every process it starts: one that allows other calls than this
     * binary's (another version or build, or other filter settings) would end this process at the first
     * call it does not allow, so this binary does not take over */
    if (had && !strcmp(had, "yes") && had_id && SC_ARCH != 0) {
        size_t n = seccomp_build(SC_YES, f, sizeof f / sizeof f[0]);
        prog_id(f, n, id);
        if (n && strcmp(had_id, id)) {
            snprintf(err, errlen, "seccomp: the system call filter of the titer before the binary upgrade is not "
                     "this binary's (another version or build) and cannot be lifted; this binary does not take "
                     "over: a restart starts it (titer.conf(5) seccomp)");
            return false;
        }
    }
    int want = mode == SC_YES ? 2 : mode == SC_LOG;
    if (strength(had) > want)
        log_warn("seccomp %s: the filter of the titer before the binary upgrade (seccomp %s) stays until a restart",
                 mode_name(mode), had);
    if (strength(had) >= want)
        return true;                            /* nothing to add */
    if (!SC_ARCH) {
        log_warn("seccomp: titer has no system call filter for this architecture; it runs without one");
        return true;
    }
    if (prctl(PR_GET_SECCOMP, 0L, 0L, 0L, 0L) < 0) {
        log_warn("seccomp: this kernel has no seccomp; titer runs without a system call filter");
        return true;
    }
    uint32_t act = SECCOMP_RET_LOG;
    if (mode == SC_LOG && syscall(__NR_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &act) != 0) {
        snprintf(err, errlen, "seccomp log: this kernel cannot log refused system calls (Linux 4.14 or later)");
        return false;
    }
    struct sock_fprog prog = { .len = (unsigned short)seccomp_build(mode, f, sizeof f / sizeof f[0]), .filter = f };
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_sigsys;
    sa.sa_flags = SA_SIGINFO | SA_RESETHAND | SA_NODEFER;
    if (sigaction(SIGSYS, &sa, NULL) != 0 || prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0 ||
        (syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_LOG, &prog) != 0 &&   /* 4.14 */
         prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0)) {
        snprintf(err, errlen, "seccomp: cannot install the system call filter: %s", strerror(errno));
        return false;
    }
    char val[8 + sizeof id];                        /* for a binary upgrade: the mode and the filter's identity */
    prog_id(f, prog.len, id);
    snprintf(val, sizeof val, "%s:%s", mode_name(mode), id);
    setenv("TITER_SECCOMP", val, 1);
    log_info("seccomp: system call filter in place (seccomp %s, %u instructions)", mode_name(mode), prog.len);
    return true;
}
