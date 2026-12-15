/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Readiness of descriptors for the threads that wait on many (workers, dns, quic): epoll(7) on Linux,
 * kqueue(2) on OpenBSD and the other BSDs. A descriptor has a tag (a pointer with a kind in its low bits,
 * or a pointer alone) and an interest: EVQ_IN, EVQ_OUT, or neither. What a wait reports comes in the same
 * bits, with EVQ_HUP, EVQ_RDHUP and EVQ_ERR added.
 *
 * epoll: the bits are epoll's own and pass through unchanged. EVQ_ET and EVQ_EXCLUSIVE are EPOLLET and
 * EPOLLEXCLUSIVE.
 *
 * kqueue: each descriptor has an EVFILT_READ and an EVFILT_WRITE filter, enabled or disabled by the
 * interest. A filter that ends with EV_EOF reports EVQ_RDHUP (read side) or EVQ_HUP (write side: the peer
 * is gone), and EVQ_ERR with EVQ_HUP when the kernel returns a socket error with it. A descriptor with no
 * interest keeps its read filter with a low-water mark that is never reached (NOTE_LOWAT) and EV_CLEAR:
 * it fires once on the end of stream or an error, as epoll reports a hang-up whatever the interest (a
 * half-close there comes as EVQ_RDHUP, which epoll does not report). EVQ_ET and EVQ_EXCLUSIVE are 0: a listening socket
 * shared by several kqueues wakes each of them, and the accepts that find nothing get EAGAIN. Changes are
 * applied at once (EV_RECEIPT), not batched into the next wait: a change still queued when its descriptor
 * is closed would apply to the next descriptor with that number. Events of the two filters of one
 * descriptor in the same wait are merged into one, as epoll reports them.
 *
 * A wake-up descriptor (evq_wake_*) is what other threads and signal handlers write to wake a waiting
 * thread: an eventfd(2) on Linux, a non-blocking pipe elsewhere. Its write is async-signal-safe, it can
 * be waited on with poll(2) as well, and a wake-up that comes while one is pending is merged into it.
 */
#ifndef TITER_EVQ_H
#define TITER_EVQ_H

#include <stdbool.h>
#include <stdint.h>

#if defined(TITER_KQUEUE) || defined(__OpenBSD__) || defined(__FreeBSD__) || defined(__NetBSD__) || \
    defined(__DragonFly__) || defined(__APPLE__)
#ifndef TITER_KQUEUE
#define TITER_KQUEUE 1
#endif
#define EVQ_IN        0x001u
#define EVQ_OUT       0x004u
#define EVQ_ERR       0x008u
#define EVQ_HUP       0x010u
#define EVQ_RDHUP     0x2000u
#define EVQ_ET        0u
#define EVQ_EXCLUSIVE 0u
#define EVQ_CALL      "kevent"          /* in messages: the call that failed */
#define EVQ_OPEN_CALL "kqueue/pipe"
#define EVQ_WAKE_CALL "pipe"
#else
#include <sys/epoll.h>
#define EVQ_IN        ((uint32_t)EPOLLIN)
#define EVQ_OUT       ((uint32_t)EPOLLOUT)
#define EVQ_ERR       ((uint32_t)EPOLLERR)
#define EVQ_HUP       ((uint32_t)EPOLLHUP)
#define EVQ_RDHUP     ((uint32_t)EPOLLRDHUP)
#define EVQ_ET        ((uint32_t)EPOLLET)
#define EVQ_EXCLUSIVE ((uint32_t)EPOLLEXCLUSIVE)
#define EVQ_CALL      "epoll_ctl"
#define EVQ_OPEN_CALL "epoll/eventfd"
#define EVQ_WAKE_CALL "eventfd"
#endif

#ifdef TITER_KQUEUE
typedef struct {
    uint32_t events;
    uint64_t tag;
} evq_event;
#define EVQ_TAG(e) ((e).tag)
#else
typedef struct epoll_event evq_event;   /* epoll's own: a wait fills the caller's array, nothing is copied */
#define EVQ_TAG(e) ((e).data.u64)
#endif

#ifdef TITER_KQUEUE
/* A new instance (close-on-exec); -1 with errno. */
int evq_open(void);

/* fd into ep with interest ev and tag (evq_add), or a new interest for a descriptor already in it, whose
 * interest was old (evq_mod); 0, or -1 with errno. */
int evq_add(int ep, int fd, uint32_t ev, uint64_t tag);
int evq_mod(int ep, int fd, uint32_t old, uint32_t ev, uint64_t tag);
#define EVQ_UNKNOWN UINT32_MAX          /* evq_mod's old interest when it is not kept */

/* fd out of ep (before it is closed, or to stop watching it for a while). */
void evq_del(int ep, int fd);

/* Up to max events, waiting at most timeout_ms (-1: no limit); their count, 0 on a time-out or
 * a signal, -1 with errno on another failure. */
int evq_wait(int ep, evq_event *out, int max, int timeout_ms);
#else
#include <errno.h>
/* epoll: the calls themselves, inline */
static inline int evq_open(void) { return epoll_create1(EPOLL_CLOEXEC); }
static inline int evq_add(int ep, int fd, uint32_t ev, uint64_t tag)
{
    struct epoll_event e = { .events = ev, .data.u64 = tag };
    return epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e);
}
static inline int evq_mod(int ep, int fd, uint32_t old, uint32_t ev, uint64_t tag)
{
    (void)old;
    struct epoll_event e = { .events = ev, .data.u64 = tag };
    return epoll_ctl(ep, EPOLL_CTL_MOD, fd, &e);
}
#define EVQ_UNKNOWN UINT32_MAX
static inline void evq_del(int ep, int fd) { epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL); }
static inline int evq_wait(int ep, evq_event *out, int max, int timeout_ms)
{
    int n = epoll_wait(ep, out, max, timeout_ms);
    return n < 0 && errno == EINTR ? 0 : n;
}
#endif

/* A wake-up descriptor: fd[0] is waited on (evq_add with EVQ_IN, or poll), fd[1] written by evq_wake.
 * On Linux both are the same eventfd; evq_wake_close closes what is open. 0, or -1 with errno. */
int evq_wake_open(int fd[2]);
void evq_wake(int wfd);
/* The pending wake-ups of fd[0] taken; true when there was one. */
bool evq_wake_drain(int rfd);
void evq_wake_close(int fd[2]);

#endif
