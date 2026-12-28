/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * A question of titerctl (conns, kill) to a thread that keeps connections of its own (src/quicrelay.c,
 * src/handover.c): the admin thread asks and waits, the serving thread answers in its loop, so no lock guards the
 * connections themselves.
 */
#ifndef TITER_CTLASK_H
#define TITER_CTLASK_H

#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#include "sbuf.h"

typedef struct {
    uint64_t id;                        /* the connection to end; 0: list every one into out */
    sbuf    *out;
    bool     web;                       /* web target metadata for the JSON API */
    bool     found, done;               /* the answer, under the lock */
} ctl_ask;

typedef struct {
    ctl_ask *_Atomic req;
    pthread_mutex_t  one;               /* one question at a time */
    pthread_mutex_t  lock;              /* the answer to it */
    pthread_cond_t   cond;
    atomic_bool      alive, exited;     /* the thread was started; its loop has ended */
} ctl_asked;
#define CTL_ASKED_INIT { .one = PTHREAD_MUTEX_INITIALIZER, .lock = PTHREAD_MUTEX_INITIALIZER, .cond = PTHREAD_COND_INITIALIZER }

/* Hands r to the thread, wakes it and waits for the answer. False when there is no thread to answer (none was started,
 * or its loop has ended: it has no connections then). */
bool ctl_ask_send(ctl_asked *t, ctl_ask *r, void (*wake)(void));
/* On the thread: the question waiting (NULL: none), and the answer to it. */
ctl_ask *ctl_ask_take(ctl_asked *t);
void ctl_ask_answer(ctl_asked *t, ctl_ask *r, bool found);

#endif
