/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Fault injection for the test binary build/test/titer-faults: titer's objects linked with this
 * file and -Wl,--wrap=theap_set,--wrap=epoll_ctl,--wrap=epoll_create1. With
 * TITER_TEST_FAIL_THEAP_SET=N in the environment, the N-th call of theap_set (counted from 1 over
 * the whole process) fails the way growing the timer heap fails: it returns false and the node is
 * not in the heap (theap.h). With TITER_TEST_FAIL_EPOLL_CTL=E:N, the N-th EPOLL_CTL_ADD or
 * EPOLL_CTL_MOD on the E-th epoll instance created fails with ENOMEM (nothing is changed). titer
 * creates the workers' instances first, then the dns thread's, then the quic thread's, all on the
 * main thread: with "workers 1" and a dns or a quic listener (not both), instance 2 is that
 * thread's, and the count does not depend on the order of the threads. Each failed call is
 * reported on stderr as "faults: theap_set call N failed" or "faults: epoll_ctl call N failed". On FreeBSD and
 * OpenBSD, where the event queue is a kqueue, the same counts are those of titer's own evq_open, evq_add and evq_mod
 * (src/evq.c; -Wl,--wrap=evq_open,--wrap=evq_add,--wrap=evq_mod): an evq_add or evq_mod that fails is an
 * EPOLL_CTL_ADD or EPOLL_CTL_MOD that fails, with the same variable and the same lines. The shipped
 * titer is not linked with this file and knows no such variables. Used by
 * tests/integ/test_faults.py.
 */
#include <errno.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/epoll.h>
#else
#include "evq.h"
#endif
#include "theap.h"

bool __real_theap_set(theap *h, theap_node *x, uint64_t key);
bool __wrap_theap_set(theap *h, theap_node *x, uint64_t key);

static atomic_long calls;

bool __wrap_theap_set(theap *h, theap_node *x, uint64_t key)
{
    long n = atomic_fetch_add(&calls, 1) + 1;
    const char *e = getenv("TITER_TEST_FAIL_THEAP_SET");
    if (!e || atol(e) != n)
        return __real_theap_set(h, x, key);
    theap_del(h, x);                            /* a node being moved leaves the heap too */
    char m[64];
    int k = snprintf(m, sizeof m, "faults: theap_set call %ld failed\n", n);
    ssize_t r = write(STDERR_FILENO, m, (size_t)k);
    (void)r;
    return false;
}

static atomic_long instances, ep_calls;
static atomic_int target_ep = -1;

/* "E:N" of TITER_TEST_FAIL_EPOLL_CTL, or false */
static bool ep_target(long *i, long *n)
{
    const char *v = getenv("TITER_TEST_FAIL_EPOLL_CTL");
    char *colon;
    if (!v || !(colon = strchr(v, ':')))
        return false;
    *i = atol(v);
    *n = atol(colon + 1);
    return true;
}

/* the N-th change of the target instance fails with ENOMEM, reported on stderr; true when this call is that one */
static bool ep_fails(int ep)
{
    long i, want;
    if (ep < 0 || ep != atomic_load(&target_ep) || !ep_target(&i, &want))
        return false;
    long n = atomic_fetch_add(&ep_calls, 1) + 1;
    if (want != n)
        return false;
    char m[64];
    int k = snprintf(m, sizeof m, "faults: epoll_ctl call %ld failed\n", n);
    ssize_t r = write(STDERR_FILENO, m, (size_t)k);
    (void)r;
    errno = ENOMEM;
    return true;
}

#ifdef __linux__
int __real_epoll_ctl(int ep, int op, int fd, struct epoll_event *e);
int __wrap_epoll_ctl(int ep, int op, int fd, struct epoll_event *e);
int __real_epoll_create1(int flags);
int __wrap_epoll_create1(int flags);

int __wrap_epoll_create1(int flags)
{
    int ep = __real_epoll_create1(flags);
    long i, n, k = atomic_fetch_add(&instances, 1) + 1;
    if (ep >= 0 && ep_target(&i, &n) && i == k)
        atomic_store(&target_ep, ep);
    return ep;
}

int __wrap_epoll_ctl(int ep, int op, int fd, struct epoll_event *e)
{
    if ((op == EPOLL_CTL_ADD || op == EPOLL_CTL_MOD) && ep_fails(ep))
        return -1;
    return __real_epoll_ctl(ep, op, fd, e);
}
#else
int __real_evq_open(void);
int __wrap_evq_open(void);
int __real_evq_add(int ep, int fd, uint32_t ev, uint64_t tag);
int __wrap_evq_add(int ep, int fd, uint32_t ev, uint64_t tag);
int __real_evq_mod(int ep, int fd, uint32_t old, uint32_t ev, uint64_t tag);
int __wrap_evq_mod(int ep, int fd, uint32_t old, uint32_t ev, uint64_t tag);

int __wrap_evq_open(void)
{
    int ep = __real_evq_open();
    long i, n, k = atomic_fetch_add(&instances, 1) + 1;
    if (ep >= 0 && ep_target(&i, &n) && i == k)
        atomic_store(&target_ep, ep);
    return ep;
}

int __wrap_evq_add(int ep, int fd, uint32_t ev, uint64_t tag)
{
    return ep_fails(ep) ? -1 : __real_evq_add(ep, fd, ev, tag);
}

int __wrap_evq_mod(int ep, int fd, uint32_t old, uint32_t ev, uint64_t tag)
{
    return ep_fails(ep) ? -1 : __real_evq_mod(ep, fd, old, ev, tag);
}
#endif

/* the test checks for these lines, so that a binary without the wrapper is never taken for one */
__attribute__((constructor)) static void armed(void)
{
    const char *e = getenv("TITER_TEST_FAIL_THEAP_SET");
    if (e)
        fprintf(stderr, "faults: theap_set call %ld will fail\n", atol(e));
    long i, n;
    if (ep_target(&i, &n))
        fprintf(stderr, "faults: epoll_ctl call %ld of epoll instance %ld will fail\n", n, i);
}
