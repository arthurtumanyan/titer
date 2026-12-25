/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Resolver queue: cancelling a job of a connection that is gone. resolve.c is built into the
 * test with a getaddrinfo of its own: names starting with "block" wait until released, so the
 * threads can be kept busy and jobs left waiting in the queue, and a pthread_create that counts the
 * resolver threads still running (resolve_stop joins the idle ones: none is still ending when the
 * process exits).
 */
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

static pthread_mutex_t f_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t f_cond = PTHREAD_COND_INITIALIZER;
static bool f_open;
static int f_running, f_calls;

static int fake_gai(const char *host, const char *port, const struct addrinfo *hints, struct addrinfo **res)
{
    (void)port;
    (void)hints;
    (void)res;
    pthread_mutex_lock(&f_mu);
    f_calls++;
    if (!strncmp(host, "block", 5)) {
        f_running++;
        pthread_cond_broadcast(&f_cond);
        while (!f_open)
            pthread_cond_wait(&f_cond, &f_mu);
        f_running--;
    }
    pthread_mutex_unlock(&f_mu);
    return EAI_NONAME;
}

static void fake_free(struct addrinfo *a) { (void)a; }

static atomic_int f_live;                           /* resolver threads not yet returned */
static void *(*f_start)(void *);
static void *f_run(void *arg)
{
    void *r = f_start(arg);
    atomic_fetch_sub(&f_live, 1);
    return r;
}
static int f_create(pthread_t *t, const pthread_attr_t *attr, void *(*fn)(void *), void *arg)
{
    if (!f_start)                                   /* the same function for all, set before the first runs */
        f_start = fn;
    atomic_fetch_add(&f_live, 1);
    int e = pthread_create(t, attr, f_run, arg);
    if (e)
        atomic_fetch_sub(&f_live, 1);
    return e;
}

#define getaddrinfo fake_gai
#define freeaddrinfo fake_free
#define pthread_create f_create
#include "../../src/resolve.c"
#undef getaddrinfo
#undef freeaddrinfo
#undef pthread_create

#include "t.h"

static res_done_q q = { .mu = PTHREAD_MUTEX_INITIALIZER };
static int owner_tag;

static res_job *job(const char *host)
{
    res_job *j = calloc(1, sizeof *j);
    j->owner = &owner_tag;
    j->done = &q;
    j->port = 443;
    snprintf(j->host, sizeof j->host, "%s", host);
    return j;
}

/* Waits (bounded) until `want` jobs have come back; returns how many came, freeing them. */
static int g_wake[2];                       /* the worker's wake-up: [0] polled, [1] in q.wake */

static int collect(int want, int *cancelled)
{
    int got = 0;
    for (int tries = 0; got < want && tries < 50; tries++) {
        struct pollfd p = { .fd = g_wake[0], .events = POLLIN };
        if (poll(&p, 1, 100) > 0)
            evq_wake_drain(g_wake[0]);
        for (res_job *j = resolve_take(&q), *nx; j; j = nx) {
            nx = j->next;
            got++;
            if (!j->owner)
                (*cancelled)++;
            free(j);
        }
    }
    return got;
}

static void wait_running(int n)
{
    pthread_mutex_lock(&f_mu);
    while (f_running < n)
        pthread_cond_wait(&f_cond, &f_mu);
    pthread_mutex_unlock(&f_mu);
}

int main(void)
{
    CHECK(evq_wake_open(g_wake) == 0);
    q.wake = g_wake[1];

    /* every thread busy with a slow name, then the queue filled up */
    res_job *busy[RES_THREADS];
    for (int i = 0; i < RES_THREADS; i++)
        CHECK(resolve_submit(busy[i] = job("block.slow.test")));
    wait_running(RES_THREADS);
    static res_job *waiting[RES_QUEUE];
    int n = 0;
    while (n < RES_QUEUE && resolve_submit(waiting[n] = job("gone.test")))
        n++;
    CHECK_EQ(n, RES_QUEUE);
    if (n < RES_QUEUE)
        free(waiting[n]);                           /* refused */
    res_job *extra = job("late.test");
    CHECK(!resolve_submit(extra));                  /* full */

    /* their connections go away: the waiting jobs leave the queue at once, freed (the head,
     * one in the middle, the tail, then the rest) */
    resolve_cancel(waiting[0]);
    resolve_cancel(waiting[RES_QUEUE / 2]);
    resolve_cancel(waiting[RES_QUEUE - 1]);
    CHECK_EQ(g_n, RES_QUEUE - 3);
    CHECK(resolve_submit(extra));                   /* room again, at the tail */
    CHECK(g_tail == extra);
    for (int i = 1; i < RES_QUEUE - 1; i++)
        if (i != RES_QUEUE / 2)
            resolve_cancel(waiting[i]);
    CHECK_EQ(g_n, 1);
    CHECK(g_head == extra && g_tail == extra);

    /* a job being looked up is not freed by the cancel: it comes back without its owner */
    resolve_cancel(busy[0]);
    CHECK(busy[0]->owner == NULL);

    pthread_mutex_lock(&f_mu);
    f_open = true;
    pthread_cond_broadcast(&f_cond);
    pthread_mutex_unlock(&f_mu);
    int cancelled = 0;
    CHECK_EQ(collect(RES_THREADS + 1, &cancelled), RES_THREADS + 1);   /* the busy ones and late.test */
    CHECK_EQ(cancelled, 1);
    CHECK_EQ(f_calls, RES_THREADS + 1);            /* no thread looked up a cancelled name */
    CHECK_EQ(g_n, 0);
    CHECK(g_head == NULL && g_tail == NULL);

    /* a job cancelled after its answer is in the done queue: delivered without its owner */
    res_job *j = job("quick.test");
    CHECK(resolve_submit(j));
    for (int tries = 0; tries < 100; tries++) {
        pthread_mutex_lock(&q.mu);
        bool in = q.head != NULL;
        pthread_mutex_unlock(&q.mu);
        if (in)
            break;
        poll(NULL, 0, 10);
    }
    resolve_cancel(j);
    cancelled = 0;
    CHECK_EQ(collect(1, &cancelled), 1);
    CHECK_EQ(cancelled, 1);

    /* resolve_stop: the idle threads have ended when it returns (joined, so none is still ending when the process
     * exits); the one in a lookup is not waited for. Its lookup, finished after resolve_stop, is not delivered (the
     * worker's queue may be freed by then), and the thread does not exit but waits for the process to end. Nothing
     * new is taken. */
    pthread_mutex_lock(&f_mu);
    f_open = false;
    pthread_mutex_unlock(&f_mu);
    res_job *late = job("block.late.test");
    CHECK(resolve_submit(late));
    wait_running(1);
    CHECK_EQ(atomic_load(&f_live), RES_THREADS);
    resolve_stop();
    CHECK_EQ(atomic_load(&f_live), 1);              /* the RES_THREADS - 1 idle ones were joined */
    res_job *after = job("after.test");
    CHECK(!resolve_submit(after));
    free(after);
    pthread_mutex_lock(&f_mu);
    f_open = true;
    pthread_cond_broadcast(&f_cond);
    pthread_mutex_unlock(&f_mu);
    bool parked = false;
    for (int tries = 0; tries < 500 && !parked; tries++) {   /* the held lookup returns: at most 5 s */
        pthread_mutex_lock(&f_mu);
        parked = f_running == 0;
        pthread_mutex_unlock(&f_mu);
        pthread_mutex_lock(&g_mu);
        for (unsigned i = 0; i < g_threads; i++)
            parked = parked && !g_busy[i];   /* cleared under the lock it then waits with */
        pthread_mutex_unlock(&g_mu);
        if (!parked)
            poll(NULL, 0, 10);
    }
    CHECK(parked);
    CHECK_EQ(atomic_load(&f_live), 1);              /* it waits, it does not exit */
    pthread_mutex_lock(&q.mu);
    CHECK(q.head == NULL);
    pthread_mutex_unlock(&q.mu);
    pthread_mutex_lock(&g_mu);
    CHECK_EQ(g_n, 0);
    pthread_mutex_unlock(&g_mu);
    CHECK_EQ(f_calls, RES_THREADS + 3);             /* after.test was never looked up */

    evq_wake_close(g_wake);
    return T_DONE();
}
