/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "denypage.h"
#include "feature.h"
#include "log.h"
#include "live.h"
#include "priv.h"
#include "sources.h"

/* What a version read besides titer.conf and the logins: shared by the versions a change of the logins
 * alone makes (live_new_users), freed with the last of them. */
typedef struct {
    px_users   *admin_users;
    denypage   *page;             /* deny_page, read for this version (NULL: the built-in page) */
    denypage   *epage;            /* error_page, the same */
    denypage   *apage;            /* auth_page, the same */
    denypage   *lpage;            /* limit_page, the same */
    atomic_uint refs;
} parts;

typedef struct {
    config      c;                /* first: a const config * is the handle */
    px_users   *users;            /* proxy_users: held while this version is the current one (under g_lock), then
                                     dropped: an old version kept by open connections keeps no table of logins */
    bool        logins;           /* proxy_users is set: logins are asked for, also after the table was dropped */
    parts      *p;
    uint64_t    version;
    atomic_uint refs;
} live;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static live *g_current;
static atomic_uint_fast64_t g_version;

/* the version a handle belongs to (cfg is its first member) */
static live *of(const config *cfg) { return (live *)(uintptr_t)cfg; }

static void parts_release(parts *p)
{
    if (!p || atomic_fetch_sub(&p->refs, 1) != 1)
        return;
    px_users_free(p->admin_users);
    dp_free(p->page);
    dp_free(p->epage);
    dp_free(p->apage);
    dp_free(p->lpage);
    free(p);
}

/* what a version holds, and the version itself */
static void live_release_parts(live *l)
{
    px_users_free(l->users);
    parts_release(l->p);
    free(l);
}

const config *live_new(const config *c, char *err, size_t errlen)
{
    live *l = calloc(1, sizeof *l);
    parts *p = calloc(1, sizeof *p);
    if (!l || !p) {
        free(l);
        free(p);
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    l->c = *c;
    l->p = p;
    l->logins = FEAT_explicit && c->proxy_users[0];
    atomic_init(&p->refs, 1);
    if ((FEAT_explicit && c->proxy_users[0] && !(l->users = sources_users(c, err, errlen))) ||
        (FEAT_admin && c->admin_users[0] && !(p->admin_users = px_users_load(c->admin_users, PX_USERS_MAX, err, errlen)))) {
        live_release_parts(l);
        return NULL;
    }
    if ((c->deny_page[0] && !(p->page = dp_load(c->deny_page, priv_uid(c), err, errlen))) ||
        (c->error_page[0] && !(p->epage = dp_load_as("error_page", c->error_page, priv_uid(c), err, errlen))) ||
        (c->auth_page[0] && !(p->apage = dp_load_as("auth_page", c->auth_page, priv_uid(c), err, errlen))) ||
        (c->limit_page[0] && !(p->lpage = dp_load_as("limit_page", c->limit_page, priv_uid(c), err, errlen)))) {
        live_release_parts(l);
        return NULL;
    }
    atomic_init(&l->refs, 1);
    return &l->c;
}

const config *live_new_users(const config *cur, px_users *users)
{
    live *l = calloc(1, sizeof *l);
    if (!l) {
        px_users_free(users);
        return NULL;
    }
    l->c = *cur;
    l->users = users;
    l->logins = of(cur)->logins;
    l->p = of(cur)->p;
    atomic_fetch_add(&l->p->refs, 1);
    atomic_init(&l->refs, 1);
    return &l->c;
}

const config *live_retain(const config *cfg)
{
    if (cfg)
        atomic_fetch_add(&of(cfg)->refs, 1);
    return cfg;
}

void live_release(const config *cfg)
{
    live *l = of(cfg);
    if (l && atomic_fetch_sub(&l->refs, 1) == 1)
        live_release_parts(l);
}

void live_publish(const config *cfg)
{
    live *l = of(cfg);
    pthread_mutex_lock(&g_lock);
    live *old = g_current;
    l->version = atomic_load(&g_version) + 1;
    g_current = l;
    atomic_store(&g_version, l->version);
    px_users *gone = old && old->users != l->users ? old->users : NULL;
    if (gone)
        old->users = NULL;                      /* logins are checked against the current table only */
    pthread_mutex_unlock(&g_lock);
    px_users_free(gone);
    live_release(old ? &old->c : NULL);
}

const config *live_acquire(void)
{
    pthread_mutex_lock(&g_lock);
    live *l = g_current;
    if (l)
        atomic_fetch_add(&l->refs, 1);
    pthread_mutex_unlock(&g_lock);
    return l ? &l->c : NULL;
}

uint64_t live_version(void) { return atomic_load(&g_version); }

void live_shutdown(void)
{
    pthread_mutex_lock(&g_lock);
    live *old = g_current;
    g_current = NULL;
    pthread_mutex_unlock(&g_lock);
    live_release(old ? &old->c : NULL);
}

const px_users *live_users(const config *cfg) { return of(cfg)->users; }
bool live_logins(const config *cfg) { return cfg && of(cfg)->logins; }

const px_users *live_users_take(const config *cfg)
{
    if (!cfg)
        return NULL;
    pthread_mutex_lock(&g_lock);
    const px_users *u = px_users_ref(of(cfg)->users);
    pthread_mutex_unlock(&g_lock);
    return u;
}

void live_users_drop(const px_users *u) { px_users_free((px_users *)(uintptr_t)u); }
const px_users *live_admin_users(const config *cfg) { return of(cfg)->p->admin_users; }
const denypage *live_deny_page(const config *cfg) { return cfg ? of(cfg)->p->page : NULL; }
const denypage *live_error_page(const config *cfg) { return cfg ? of(cfg)->p->epage : NULL; }
const denypage *live_auth_page(const config *cfg) { return cfg ? of(cfg)->p->apage : NULL; }
const denypage *live_limit_page(const config *cfg) { return cfg ? of(cfg)->p->lpage : NULL; }

/* off, syslog or a file: a reload may name another file, not change the kind */
static int log_kind(const char *path) { return !path[0] ? 0 : !strcmp(path, "syslog") ? 1 : 2; }

/* names that do not fit are left out whole */
static void add(char *out, size_t outlen, size_t *n, const char *name)
{
    int k = snprintf(out + *n, outlen - *n, "%s%s", *n ? ", " : "", name);
    if (k > 0 && (size_t)k < outlen - *n)
        *n += (size_t)k;
    else
        out[*n] = '\0';
}

void live_fixed_diff(const config *a, const config *b, char *out, size_t outlen)
{
    size_t n = 0;
    out[0] = '\0';
#define DIFF(cond, name) do { if (cond) add(out, outlen, &n, name); } while (0)
    DIFF(strcmp(a->user, b->user), "user");
    DIFF(a->seccomp != b->seccomp, "seccomp");
    DIFF(a->landlock != b->landlock, "landlock");
    DIFF(a->workers != b->workers, "workers");
    DIFF(a->n_listeners != b->n_listeners ||
         memcmp(a->listeners, b->listeners, a->n_listeners * sizeof a->listeners[0]), "listen");
    DIFF(memcmp(&a->admin, &b->admin, sizeof a->admin), "admin");   /* all zero without one */
    DIFF(strcmp(a->admin_unix, b->admin_unix), "admin_socket");
    DIFF(strcmp(a->pid_file, b->pid_file), "pid_file");
    DIFF(a->error_syslog != b->error_syslog, "error_log");
    DIFF(log_kind(a->access_log) != log_kind(b->access_log), "access_log");
    DIFF(strcmp(a->classifier, b->classifier), "classifier");
    DIFF(a->account_max != b->account_max, "account_max");
    DIFF(a->account_clients != b->account_clients, "account_clients");
    DIFF(strcmp(a->account_redis, b->account_redis), "account_redis");
    DIFF(a->account_interval_ms != b->account_interval_ms, "account_interval");
    DIFF(a->client_address != b->client_address || a->client_v4_bits != b->client_v4_bits ||
         a->client_v6_bits != b->client_v6_bits || strcmp(a->client_key, b->client_key), "client_address");
    DIFF(strcmp(a->proxy_name, b->proxy_name), "proxy_name");
    DIFF(a->log_user != b->log_user, "log_user");
    DIFF(a->n_events != b->n_events || memcmp(a->events, b->events, sizeof a->events), "events");
#undef DIFF
}

void live_fixed_keep(const config *from, config *to)
{
    memcpy(to->user, from->user, sizeof to->user);
    to->seccomp = from->seccomp;
    to->landlock = from->landlock;
    to->workers = from->workers;
    memcpy(to->listeners, from->listeners, sizeof to->listeners);
    to->n_listeners = from->n_listeners;
    to->has_admin = from->has_admin;
    to->admin = from->admin;
    to->admin_len = from->admin_len;
    memcpy(to->admin_unix, from->admin_unix, sizeof to->admin_unix);
    memcpy(to->pid_file, from->pid_file, sizeof to->pid_file);
    to->error_syslog = from->error_syslog;
    if (log_kind(from->access_log) != log_kind(to->access_log)) {
        memcpy(to->access_log, from->access_log, sizeof to->access_log);
        to->access_log_json = from->access_log_json;
    }
    memcpy(to->classifier, from->classifier, sizeof to->classifier);
    to->account_max = from->account_max;
    to->account_clients = from->account_clients;
    memcpy(to->account_redis, from->account_redis, sizeof to->account_redis);
    to->account_interval_ms = from->account_interval_ms;
    to->client_address = from->client_address;
    to->client_v4_bits = from->client_v4_bits;
    to->client_v6_bits = from->client_v6_bits;
    memcpy(to->client_key, from->client_key, sizeof to->client_key);
    memcpy(to->proxy_name, from->proxy_name, sizeof to->proxy_name);
    to->log_user = from->log_user;
    memcpy(to->events, from->events, sizeof to->events);
    to->n_events = from->n_events;
}
