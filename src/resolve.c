/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "resolve.h"
#include "util.h"

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
static res_job *g_head, *g_tail;
static unsigned g_n, g_threads;
static bool g_stop;
static pthread_t g_th[RES_THREADS];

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
    (void)arg;
    thread_signals();
    for (;;) {
        pthread_mutex_lock(&g_mu);
        while (!g_head && !g_stop)
            pthread_cond_wait(&g_cond, &g_mu);
        res_job *j = g_head;
        if (j) {
            j->queued = false;
            g_head = j->next;
            if (!g_head)
                g_tail = NULL;
            g_n--;
        }
        pthread_mutex_unlock(&g_mu);
        if (!j)
            return NULL;                        /* stopping, and nothing is left */
        run(j);
        /* delivered only while titer is not stopping: resolve_stop sets g_stop under g_mu, so
         * after it returns no thread touches a worker's queue (a job finished later is dropped) */
        pthread_mutex_lock(&g_mu);
        if (!g_stop) {
            res_done_q *q = j->done;
            pthread_mutex_lock(&q->mu);
            j->next = q->head;                  /* the worker takes them all and reverses the list */
            q->head = j;
            pthread_mutex_unlock(&q->mu);
            uint64_t one = 1;
            ssize_t k = write(q->wake, &one, sizeof one);
            (void)k;
        }
        pthread_mutex_unlock(&g_mu);
    }
}

bool resolve_submit(res_job *j)
{
    pthread_mutex_lock(&g_mu);
    if (!g_threads && !g_stop)
        for (; g_threads < RES_THREADS && pthread_create(&g_th[g_threads], NULL, resolver, NULL) == 0; g_threads++)
            pthread_detach(g_th[g_threads]);    /* never joined: a lookup may hang for long */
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
    pthread_mutex_lock(&g_mu);
    g_stop = true;                              /* from now on nothing is delivered */
    pthread_cond_broadcast(&g_cond);
    pthread_mutex_unlock(&g_mu);
}
