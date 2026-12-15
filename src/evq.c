/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

#include "evq.h"

#ifdef TITER_KQUEUE
#include <sys/types.h>
#include <sys/event.h>
#include <sys/time.h>

int evq_open(void)
{
    int kq = kqueue();
    if (kq >= 0 && fcntl(kq, F_SETFD, FD_CLOEXEC) != 0) {
        int e = errno;
        close(kq);
        errno = e;
        return -1;
    }
    return kq;
}

/* No interest: EVFILT_READ stays enabled with a low-water mark no socket reaches, so that it fires only
 * on the end of stream or an error, once (EV_CLEAR), as epoll reports a hang-up of a descriptor that is
 * not waited for. */
#define WATCH(ev) (((ev) & (EVQ_IN | EVQ_OUT)) == 0)

/* Both filters of fd set at once, each enabled or disabled; with EV_RECEIPT every change comes back
 * with its own result, so that one that fails does not keep the other from being applied. A read filter
 * that goes into or out of watching is deleted first: EV_ADD on a filter that exists keeps its flags. */
static int set_filters(int ep, int fd, bool fresh, uint32_t old, uint32_t ev, uint64_t tag)
{
    struct kevent ch[3], res[3];
    void *ud = (void *)(uintptr_t)tag;
    int k = 0;
    if (!fresh && (old == EVQ_UNKNOWN || WATCH(old) != WATCH(ev)))
        EV_SET(&ch[k++], (uintptr_t)fd, EVFILT_READ, EV_DELETE | EV_RECEIPT, 0, 0, NULL);
    if (WATCH(ev))
        EV_SET(&ch[k++], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE | EV_CLEAR | EV_RECEIPT, NOTE_LOWAT, INT_MAX,
               ud);
    else
        EV_SET(&ch[k++], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_RECEIPT | (ev & EVQ_IN ? EV_ENABLE : EV_DISABLE), 0, 0,
               ud);
    EV_SET(&ch[k++], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_RECEIPT | (ev & EVQ_OUT ? EV_ENABLE : EV_DISABLE), 0, 0,
           ud);
    struct timespec zero = { 0, 0 };
    int n = kevent(ep, ch, k, res, k, &zero);
    if (n < 0)
        return -1;
    for (int i = 0; i < n; i++)
        if ((res[i].flags & EV_ERROR) && res[i].data && !(res[i].data == ENOENT && i == 0 && k == 3)) {
            errno = (int)res[i].data;
            return -1;
        }
    return 0;
}

int evq_add(int ep, int fd, uint32_t ev, uint64_t tag) { return set_filters(ep, fd, true, 0, ev, tag); }
int evq_mod(int ep, int fd, uint32_t old, uint32_t ev, uint64_t tag) { return set_filters(ep, fd, false, old, ev, tag); }

void evq_del(int ep, int fd)
{
    struct kevent ch[2], res[2];
    EV_SET(&ch[0], (uintptr_t)fd, EVFILT_READ, EV_DELETE | EV_RECEIPT, 0, 0, NULL);
    EV_SET(&ch[1], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE | EV_RECEIPT, 0, 0, NULL);
    struct timespec zero = { 0, 0 };
    (void)kevent(ep, ch, 2, res, 2, &zero);     /* ENOENT: a filter never added (a wake-up descriptor) */
}

int evq_wait(int ep, evq_event *out, int max, int timeout_ms)
{
    struct kevent kv[256];
    if (max > (int)(sizeof kv / sizeof kv[0]))
        max = (int)(sizeof kv / sizeof kv[0]);
    struct timespec ts, *tp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = timeout_ms / 1000;
        ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
        tp = &ts;
    }
    int n = kevent(ep, NULL, 0, kv, max, tp);
    if (n < 0)
        return errno == EINTR ? 0 : -1;
    int m = 0;
    for (int i = 0; i < n; i++) {
        uint32_t e;
        if (kv[i].filter == EVFILT_READ)
            e = EVQ_IN | (kv[i].flags & EV_EOF ? EVQ_RDHUP : 0);
        else if (kv[i].filter == EVFILT_WRITE)
            e = EVQ_OUT | (kv[i].flags & EV_EOF ? EVQ_HUP : 0);
        else
            continue;
        if ((kv[i].flags & EV_EOF) && kv[i].fflags)
            e |= EVQ_ERR | EVQ_HUP;             /* the socket's error, returned with the end of stream */
        uint64_t tag = (uint64_t)(uintptr_t)kv[i].udata;
        int j = 0;
        while (j < m && out[j].tag != tag)      /* the other filter of the same descriptor: one event */
            j++;
        if (j < m) {
            out[j].events |= e;
            continue;
        }
        out[m].events = e;
        out[m].tag = tag;
        m++;
    }
    return m;
}

int evq_wake_open(int fd[2])
{
    fd[0] = fd[1] = -1;
    int p[2];
    if (pipe2(p, O_NONBLOCK | O_CLOEXEC) != 0)
        return -1;
    fd[0] = p[0];
    fd[1] = p[1];
    return 0;
}

void evq_wake(int wfd)
{
    char b = 1;
    ssize_t k = write(wfd, &b, 1);              /* EAGAIN: the pipe is full, so a wake-up is pending already */
    (void)k;
}

bool evq_wake_drain(int rfd)
{
    char b[64];
    bool any = false;
    ssize_t k;
    while ((k = read(rfd, b, sizeof b)) > 0)
        any = true;
    return any;
}

void evq_wake_close(int fd[2])
{
    if (fd[0] >= 0)
        close(fd[0]);
    if (fd[1] >= 0)
        close(fd[1]);
    fd[0] = fd[1] = -1;
}

#else /* epoll */
#include <sys/eventfd.h>

int evq_wake_open(int fd[2])
{
    fd[0] = fd[1] = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    return fd[0] < 0 ? -1 : 0;
}

void evq_wake(int wfd)
{
    uint64_t one = 1;
    ssize_t k = write(wfd, &one, sizeof one);
    (void)k;
}

bool evq_wake_drain(int rfd)
{
    uint64_t v = 0;
    return read(rfd, &v, sizeof v) == (ssize_t)sizeof v && v;
}

void evq_wake_close(int fd[2])
{
    if (fd[0] >= 0)
        close(fd[0]);
    fd[0] = fd[1] = -1;
}
#endif
