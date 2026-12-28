/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <time.h>

#include "ctlask.h"

ctl_ask *ctl_ask_take(ctl_asked *t)
{
    return atomic_exchange(&t->req, NULL);
}

void ctl_ask_answer(ctl_asked *t, ctl_ask *r, bool found)
{
    pthread_mutex_lock(&t->lock);
    r->found = found;
    r->done = true;
    pthread_cond_broadcast(&t->cond);
    pthread_mutex_unlock(&t->lock);
}

bool ctl_ask_send(ctl_asked *t, ctl_ask *r, void (*wake)(void))
{
    pthread_mutex_lock(&t->one);
    if (!atomic_load(&t->alive) || atomic_load(&t->exited)) {
        pthread_mutex_unlock(&t->one);
        return false;
    }
    atomic_store(&t->req, r);
    wake();
    pthread_mutex_lock(&t->lock);
    while (!r->done) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 100000000;
        if (ts.tv_nsec >= 1000000000) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000;
        }
        pthread_cond_timedwait(&t->cond, &t->lock, &ts);
        ctl_ask *exp = r;               /* the loop ended without taking it: take it back (taken, it is answered) */
        if (!r->done && atomic_load(&t->exited) && atomic_compare_exchange_strong(&t->req, &exp, NULL))
            break;
    }
    bool done = r->done;
    pthread_mutex_unlock(&t->lock);
    pthread_mutex_unlock(&t->one);
    return done;
}
