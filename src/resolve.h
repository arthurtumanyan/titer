/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Name resolution for the workers without blocking them: getaddrinfo() runs in a few threads
 * of its own. A worker hands over a job and is woken (its eventfd) when the answer is in its
 * done queue. A job whose connection went away meanwhile is cancelled by the worker: one still
 * waiting for a thread is taken out of the queue and freed at once (so the jobs of connections
 * that are gone hold no place in it and no thread), one being looked up is freed when it comes
 * back; nothing else ever refers to a freed connection.
 */
#ifndef TITER_RESOLVE_H
#define TITER_RESOLVE_H

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

#include "hostname.h"

#define RES_ADDRS 4                     /* addresses kept per name */
#define RES_QUEUE 1024                  /* jobs waiting for a thread */
#define RES_THREADS 8                   /* a few slow names do not hold up the others */

typedef struct res_done_q {
    pthread_mutex_t mu;
    struct res_job *head;
    int wake;                           /* the worker's wake-up descriptor (evq_wake) */
} res_done_q;

typedef struct res_job {
    struct res_job *next;
    void       *owner;                  /* the connection (or, with udp, its destination); NULL once it is gone */
    bool        udp;                    /* owner is a SOCKS5 UDP destination (proxy.c) */
    bool        queued;                 /* still waiting for a thread (resolve.c, under its lock) */
    res_done_q *done;
    char        host[TITER_HOST_MAX + 1];
    uint16_t    port;
    int         err;                    /* 0, or an EAI_* code */
    int         n;
    struct sockaddr_storage addr[RES_ADDRS];
    bool        match;                  /* only whether want is among the name's addresses (found): every A and AAAA
                                         * record is compared, not only the first RES_ADDRS */
    bool        found;
    uint8_t     want[16];               /* IPv6, or IPv4-mapped (sockaddr_to16) */
} res_job;

/* The threads start with the first job. False: the queue is full, no thread runs, or titer is
 * stopping. */
bool resolve_submit(res_job *j);
/* The job's connection is gone: j is freed now, or when its lookup comes back. */
void resolve_cancel(res_job *j);
/* Before the workers are freed: no job is delivered and no lookup starts after it returns. The
 * idle threads are joined; a thread still in a lookup is not waited for and, when its lookup ends,
 * waits for the process to end instead of exiting (nothing of it is still ending when the process
 * exits). Called once, at the end. */
void resolve_stop(void);

/* Every finished job of a worker, oldest first (the caller owns them). */
res_job *resolve_take(res_done_q *q);

#endif
