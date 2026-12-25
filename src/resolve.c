/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "evq.h"
#include "resolve.h"
#include "util.h"

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
static res_job *g_head, *g_tail;
static unsigned g_n, g_threads;
static bool g_stop;
static pthread_t g_th[RES_THREADS];
static bool g_busy[RES_THREADS];                /* in a lookup (under g_mu) */

static void run(res_job *j)
{
    char port[8];
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM, .ai_flags = AI_ADDRCONFIG }, *res;
    snprintf(port, sizeof port, "%u", j->port);
    j->n = 0;
    j->found = false;
    if (j->match)
        hints.ai_flags = 0;                     /* the client's address families, not titer's own */
    j->err = getaddrinfo(j->host, port, &hints, &res);
    if (j->err)
        return;
    if (j->match) {
        for (struct addrinfo *a = res; a; a = a->ai_next)
            if (a->ai_addrlen <= sizeof j->addr[0] && (a->ai_family == AF_INET || a->ai_family == AF_INET6)) {
                struct sockaddr_storage ss;
                uint8_t b[16];
                memset(&ss, 0, sizeof ss);
                memcpy(&ss, a->ai_addr, a->ai_addrlen);
                sockaddr_to16(&ss, b);
                j->found |= !memcmp(b, j->want, 16);
                j->n += j->n < RES_ADDRS;
            }
        freeaddrinfo(res);
        if (!j->n)
            j->err = EAI_NONAME;
        return;
    }
    for (struct addrinfo *a = res; a && j->n < RES_ADDRS; a = a->ai_next)
        if (a->ai_addrlen <= sizeof j->addr[0] && (a->ai_family == AF_INET || a->ai_family == AF_INET6)) {
            memset(&j->addr[j->n], 0, sizeof j->addr[0]);
            memcpy(&j->addr[j->n++], a->ai_addr, a->ai_addrlen);
        }
    freeaddrinfo(res);
    if (!j->n)
        j->err = EAI_NONAME;
}

static void *resolver(void *arg)
{
    unsigned me = (unsigned)(uintptr_t)arg;
    thread_signals();
    for (;;) {
        pthread_mutex_lock(&g_mu);
        while (!g_head && !g_stop)
            pthread_cond_wait(&g_cond, &g_mu);
        if (g_stop) {
            pthread_mutex_unlock(&g_mu);
            return NULL;                        /* stopping: no new lookup; resolve_stop joins this thread */
        }
        res_job *j = g_head;
        j->queued = false;
        g_head = j->next;
        if (!g_head)
            g_tail = NULL;
        g_n--;
        g_busy[me] = true;
        pthread_mutex_unlock(&g_mu);
        run(j);
        /* delivered only while titer is not stopping: resolve_stop sets g_stop under g_mu, so
         * after it returns no thread touches a worker's queue */
        pthread_mutex_lock(&g_mu);
        g_busy[me] = false;
        if (g_stop) {
            /* a lookup that ended after resolve_stop: the thread waits here for the process to end and does not
             * exit. A thread that exits while the process exits races with it (its resolver state, freed by the
             * C library at the thread's very end, would be neither freed nor reachable when the exit's checks
             * run), and j, which nobody else frees now, stays referenced. */
            for (;;)
                pthread_cond_wait(&g_cond, &g_mu);
        }
        res_done_q *q = j->done;
        pthread_mutex_lock(&q->mu);
        j->next = q->head;                      /* the worker takes them all and reverses the list */
        q->head = j;
        pthread_mutex_unlock(&q->mu);
        evq_wake(q->wake);
        pthread_mutex_unlock(&g_mu);
    }
}

bool resolve_submit(res_job *j)
{
    pthread_mutex_lock(&g_mu);
    if (!g_threads && !g_stop)
        for (; g_threads < RES_THREADS &&
               pthread_create(&g_th[g_threads], NULL, resolver, (void *)(uintptr_t)g_threads) == 0; g_threads++)
            ;
    bool ok = g_threads && !g_stop && g_n < RES_QUEUE;
    if (ok) {
        j->next = NULL;
        j->queued = true;
        if (g_tail)
            g_tail->next = j;
        else
            g_head = j;
        g_tail = j;
        g_n++;
        pthread_cond_signal(&g_cond);
    }
    pthread_mutex_unlock(&g_mu);
    return ok;
}

void resolve_cancel(res_job *j)
{
    pthread_mutex_lock(&g_mu);
    bool queued = j->queued;
    if (queued) {
        res_job **p = &g_head, *prev = NULL;
        while (*p != j) {
            prev = *p;
            p = &(*p)->next;
        }
        *p = j->next;
        if (g_tail == j)
            g_tail = prev;
        g_n--;
    } else {
        j->owner = NULL;                        /* being looked up: freed by the worker when it comes back */
    }
    pthread_mutex_unlock(&g_mu);
    if (queued)
        free(j);
}

res_job *resolve_take(res_done_q *q)
{
    pthread_mutex_lock(&q->mu);
    res_job *j = q->head, *rev = NULL;
    q->head = NULL;
    pthread_mutex_unlock(&q->mu);
    while (j) {                                 /* oldest first */
        res_job *next = j->next;
        j->next = rev;
        rev = j;
        j = next;
    }
    return rev;
}

void resolve_stop(void)
{
    bool join[RES_THREADS];
    pthread_mutex_lock(&g_mu);
    g_stop = true;                              /* from now on nothing is delivered and no lookup starts */
    pthread_cond_broadcast(&g_cond);
    unsigned n = g_threads;
    for (unsigned i = 0; i < n; i++)
        join[i] = !g_busy[i];                   /* exact: after g_stop no thread starts a lookup */
    pthread_mutex_unlock(&g_mu);
    /* the idle threads end at once and are waited for, so that none is still ending when the process does; one in a
     * lookup (getaddrinfo cannot be cancelled, and may take minutes) is not waited for: it stays until the end */
    for (unsigned i = 0; i < n; i++)
        if (join[i])
            pthread_join(g_th[i], NULL);
        else
            pthread_detach(g_th[i]);
}
