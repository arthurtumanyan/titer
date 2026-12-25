/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "evq.h"
#include "feature.h"
#include "fetch.h"
#include "landlock.h"
#include "live.h"
#include "log.h"
#include "priv.h"
#include "proxy.h"
#include "sources.h"
#include "util.h"

#ifdef TITER_KQUEUE
#include <sys/types.h>
#include <sys/event.h>
#else
#include <sys/inotify.h>
#endif

/* ---- network sources: the last good copy of each ---------------------------- */
typedef struct {
    char *text;                         /* NULL until fetched once */
    char  etag[128];                    /* Riak: of that copy */
    char  path[CFG_PATH_MAX];           /* the source it is a copy of (a reload may name another) */
    uint64_t gen;                       /* counts the texts it held */
    struct prefetched *pf;              /* a fetch made without g_build_lock, for the next PREFETCHED build */
} net_cache;

/* path is a redis:// URL (the parsed kind, not the spelling) */
static bool is_redis(const char *path)
{
    src_url u;
    char e[200];
    return src_url_parse(path, &u, e, sizeof e) && u.kind == SRC_REDIS;
}

/* One fetch of a network source made before g_build_lock was taken (prefetch): what fetch_text gave. */
typedef struct prefetched {
    char  path[CFG_PATH_MAX];
    char  etag[128];
    char *text;
    bool  unchanged;
    char  err[400];
} prefetched;

static net_cache g_nc_rules[CFG_MAX_RULE_FILES], g_nc_lists[CFG_MAX_LISTS];

enum fetch_mode { FETCH, CACHED, PREFETCHED };   /* PREFETCHED: the result of prefetch, else as FETCH */

/* The text of a network source, fetched now (FETCH) or the copy fetched last (CACHED, or
 * when fetching fails and there is one). *changed is set when a fetch brought a different
 * text. The pointer stays valid until the next fetch of that source. */
static const char *net_text(const config *c, const char *path, net_cache *nc, int what, enum fetch_mode mode,
                            bool *changed, char *err, size_t errlen)
{
    src_url u;
    char e[400] = "", name[700];
    src_url_parse(path, &u, e, sizeof e);       /* checked when the configuration was read */
    if (what & FETCH_LOGINS)
        u.limit = PX_USERS_TEXT_MAX(c->proxy_users_max);
    src_url_name(&u, name, sizeof name);
    /* a reload naming another source: the running one's copy stays until the new one is fetched
     * (a refused reload keeps the old source, and its copy for an outage) */
    bool other = nc->text && strcmp(nc->path, path);
    if (mode == CACHED && nc->text && !other)
        return nc->text;
    bool unchanged;
    char etag[128];
    char *t;
    prefetched *pf = nc->pf;
    if (mode == PREFETCHED && pf && !strcmp(pf->path, path)) {   /* fetched before the lock was taken */
        nc->pf = NULL;
        t = pf->text;
        unchanged = pf->unchanged;
        memcpy(etag, pf->etag, sizeof etag);
        snprintf(e, sizeof e, "%s", pf->err);
        free(pf);
    } else {
        snprintf(etag, sizeof etag, "%s", other ? "" : nc->etag);
        t = fetch_text(&u, what, etag, &unchanged, c->source_timeout_ms, e, sizeof e);
    }
    if (t) {
        if (changed && (!nc->text || strcmp(t, nc->text)))     /* another source with the same text: no change */
            *changed = true;
        if (nc->text)
            explicit_bzero(nc->text, strlen(nc->text));     /* a copy of proxy_users holds passwords */
        free(nc->text);
        nc->text = t;
        nc->gen++;
        memcpy(nc->etag, etag, sizeof etag);
        snprintf(nc->path, sizeof nc->path, "%s", path);
    } else if (!unchanged || other) {
        if (!nc->text || other) {
            snprintf(err, errlen, "%s", e);
            return NULL;
        }
        log_warn("%s; using the copy fetched last", e);
    } else {
        memcpy(nc->etag, etag, sizeof etag);
    }
    return nc->text;
}

/* ---- proxy_users and proxy_user_features ------------------------------------ */
static net_cache g_nc_users, g_nc_ufeat;
static enum fetch_mode g_users_mode = FETCH;  /* CACHED while users_refresh builds a version */
static bool g_users_pending;                  /* the caches hold a text no published version was built from
                                                 (a build failed): users_refresh tries again at every round */

/* path's text: a file read now, or a network source (Redis: a hash, HGETALL) through nc (malloc) */
static char *users_text(const config *c, const char *path, net_cache *nc, bool *changed, char *err, size_t errlen)
{
    if (!FEAT_netsrc || !strstr(path, "://"))
        return read_text_file(path, PX_USERS_TEXT_MAX(c->proxy_users_max), err, errlen);
    const char *t = net_text(c, path, nc, (is_redis(path) ? FETCH_HASH : FETCH_STRING) |
                             FETCH_LOGINS, g_users_mode, changed, err, errlen);
    char *d = t ? strdup(t) : NULL;
    if (t && !d)
        snprintf(err, errlen, "out of memory");
    return d;
}

px_users *sources_users(const config *c, char *err, size_t errlen)
{
    char *t = users_text(c, c->proxy_users, &g_nc_users, NULL, err, errlen);
    if (!t)
        return NULL;
    char name[700];
    src_url u = { .kind = SRC_FILE };
    char e[200];
    if (src_url_parse(c->proxy_users, &u, e, sizeof e) && u.kind != SRC_FILE)
        src_url_name(&u, name, sizeof name);    /* messages never show a password of the URL */
    else
        snprintf(name, sizeof name, "%s", c->proxy_users);
    /* a network source without users (an empty or deleted hash or object) is no login at all:
     * every client is refused, never the logins of before */
    bool net = FEAT_netsrc && u.kind != SRC_FILE;
    size_t tl = strlen(t);
    px_users *us = px_users_parse(t, net ? name : c->proxy_users, net, c->proxy_users_max, err, errlen);
    explicit_bzero(t, tl);
    free(t);
    if (us && !px_users_count(us))
        log_warn("proxy_users %s: no users: every client of the proxy and socks listeners is refused", name);
    if (!us || !c->proxy_user_features[0])
        return us;
    if (!(t = users_text(c, c->proxy_user_features, &g_nc_ufeat, NULL, err, errlen))) {
        px_users_free(us);
        return NULL;
    }
    if (src_url_parse(c->proxy_user_features, &u, e, sizeof e) && u.kind != SRC_FILE)
        src_url_name(&u, name, sizeof name);
    else
        snprintf(name, sizeof name, "%s", c->proxy_user_features);
    bool ok = px_users_features(us, t, name, c->proxy_roles, c->n_proxy_roles, err, errlen);
    free(t);
    if (!ok) {
        px_users_free(us);
        return NULL;
    }
    return us;
}

/* Files of a list directory: regular files, not hidden, not editor backups (name~). */
static int list_file(const struct dirent *d)
{
    size_t l = strlen(d->d_name);
    return d->d_name[0] != '.' && l && d->d_name[l - 1] != '~';
}

static bool load_text(hostset *s, const char *path, enum hs_format fmt, hs_stats *st, char *first, size_t flen,
                      char *err, size_t errlen)
{
    char *text = read_text_file(path, CFG_FILE_MAX, err, errlen);
    if (!text)
        return false;
    uint32_t had = st->first_bad_line;
    uint64_t lines = st->lines;
    st->lines = 0;                          /* line numbers per file */
    st->first_bad_line = 0;
    bool ok = hostset_add_text(s, text, fmt, st);
    if (!had && st->first_bad_line)
        snprintf(first, flen, "%s:%u: %s", path, st->first_bad_line, st->first_bad_reason);
    else if (had)
        st->first_bad_line = had;
    st->lines += lines;
    free(text);
    if (!ok)
        snprintf(err, errlen, "%s: out of memory", path);
    return ok;
}

/* One host list: a file, every list file of a directory (in name order), a Redis set or a
 * Riak object. */
/* titerctl list add: entries kept in memory for a list (by its name), until titer stops; plain
 * titer host patterns, a line each */
#define LIST_OVERLAY_MAX 10000
typedef struct {
    char  name[32];
    char *text;
    uint32_t n;
} list_overlay;
static list_overlay g_lov[CFG_MAX_LISTS];
static uint32_t g_n_lov;

static list_overlay *lov_find(const char *name)
{
    for (uint32_t i = 0; i < g_n_lov; i++)
        if (!strcmp(g_lov[i].name, name))
            return &g_lov[i];
    return NULL;
}

static hostset *load_list(const config *c, uint32_t idx, enum fetch_mode mode, bool *changed, char *err, size_t errlen)
{
    const list_cfg *l = &c->lists[idx];
    hostset *s = hostset_new();
    hs_stats st = { 0 };
    char first[800] = "";
    struct stat sb;
    uint32_t files = 0;
    src_url u;
    char e[200];
    if (!s) {
        snprintf(err, errlen, "list %s: out of memory", l->name);
        return NULL;
    }
    src_url_parse(l->path, &u, e, sizeof e);
    if (FEAT_netsrc && u.kind != SRC_FILE) {
        char ne[600], name[700];
        const char *text = net_text(c, l->path, &g_nc_lists[idx], u.kind == SRC_REDIS, mode, changed, ne, sizeof ne);
        if (!text) {
            snprintf(err, errlen, "list %s: %s", l->name, ne);
            goto bad;
        }
        src_url_name(&u, name, sizeof name);
        if (!hostset_add_text(s, text, (enum hs_format)l->format, &st)) {
            snprintf(err, errlen, "list %s: out of memory", l->name);
            goto bad;
        }
        if (st.first_bad_line)
            snprintf(first, sizeof first, "%s:%u: %s", name, st.first_bad_line, st.first_bad_reason);
        files = 1;
    } else if (stat(l->path, &sb) != 0) {
        snprintf(err, errlen, "list %s: %s: %s", l->name, l->path, strerror(errno));
        goto bad;
    } else if (S_ISDIR(sb.st_mode)) {
        struct dirent **ents;
        int n = scandir(l->path, &ents, list_file, alphasort);
        if (n < 0) {
            snprintf(err, errlen, "list %s: %s: %s", l->name, l->path, strerror(errno));
            goto bad;
        }
        bool ok = true;
        for (int i = 0; i < n; i++) {
            char p[CFG_PATH_MAX + NAME_MAX + 2];
            snprintf(p, sizeof p, "%s/%s", l->path, ents[i]->d_name);
            if (ok && stat(p, &sb) == 0 && S_ISREG(sb.st_mode)) {
                ok = load_text(s, p, (enum hs_format)l->format, &st, first, sizeof first, err, errlen);
                files++;
            }
            free(ents[i]);
        }
        free(ents);
        if (!ok)
            goto bad;
    } else {
        if (!load_text(s, l->path, (enum hs_format)l->format, &st, first, sizeof first, err, errlen))
            goto bad;
        files = 1;
    }
    const list_overlay *ov = lov_find(l->name);
    if (ov && ov->text && !hostset_add_text(s, ov->text, HSF_PLAIN, &(hs_stats){ 0 })) {
        snprintf(err, errlen, "list %s: out of memory", l->name);
        goto bad;
    }
    if (!hostset_finish(s)) {
        snprintf(err, errlen, "list %s: out of memory", l->name);
        goto bad;
    }
    char exc[96] = "";                      /* exception rules and $badfilter, when the list has them */
    size_t ne = hostset_exceptions(s);
    int k = ne ? snprintf(exc, sizeof exc, ", %zu exception(s)", ne) : 0;
    if (st.disabled)
        snprintf(exc + k, sizeof exc - (size_t)k, ", %llu rule(s) turned off by $badfilter",
                 (unsigned long long)st.disabled);
    if (st.skipped)
        log_info("list %s: %zu name(s) from %u %s%s, %llu line(s) skipped (first: %s)", l->name, hostset_count(s),
                 files, u.kind == SRC_FILE ? "file(s)" : "source", exc, (unsigned long long)st.skipped, first);
    else
        log_info("list %s: %zu name(s) from %u %s%s", l->name, hostset_count(s), files,
                 u.kind == SRC_FILE ? "file(s)" : "source", exc);
    return s;
bad:
    hostset_free(s);
    return NULL;
}

/* titerctl rules add: rule lines kept in memory ahead of every source, until titer stops. */
#define OVERLAY_MAX 1000
#define OVERLAY_ORIGIN "titerctl"
static char *g_overlay;
static pthread_mutex_t g_build_lock = PTHREAD_MUTEX_INITIALIZER;  /* builds, the overlay, the network caches */

/* The network sources of rules and lists of c fetched now, without g_build_lock (a slow server holds up
 * no titerctl command): the ETags are taken under the lock, the fetches run without it, and the next
 * build in mode PREFETCHED uses their results. Only the sources thread calls it. */
static void prefetch(const config *c)
{
    struct pf_todo { net_cache *nc; const char *path; int what; } todo[CFG_MAX_RULE_FILES + CFG_MAX_LISTS];
    uint32_t n = 0;
    for (uint32_t i = 0; FEAT_netsrc && i < c->n_rule_files; i++)
        if (strstr(c->rule_files[i], "://"))
            todo[n++] = (struct pf_todo){ &g_nc_rules[i], c->rule_files[i], FETCH_STRING };
    for (uint32_t i = 0; FEAT_netsrc && i < c->n_lists; i++) {
        src_url u;
        char e[200];
        if (strstr(c->lists[i].path, "://") && src_url_parse(c->lists[i].path, &u, e, sizeof e))
            todo[n++] = (struct pf_todo){ &g_nc_lists[i], c->lists[i].path, u.kind == SRC_REDIS ? FETCH_SET : FETCH_STRING };
    }
    prefetched *pf[CFG_MAX_RULE_FILES + CFG_MAX_LISTS];
    pthread_mutex_lock(&g_build_lock);
    for (uint32_t i = 0; i < n; i++) {
        pf[i] = calloc(1, sizeof *pf[i]);
        if (pf[i]) {
            snprintf(pf[i]->path, sizeof pf[i]->path, "%s", todo[i].path);
            if (todo[i].nc->text && !strcmp(todo[i].nc->path, todo[i].path))
                memcpy(pf[i]->etag, todo[i].nc->etag, sizeof pf[i]->etag);
        }
    }
    pthread_mutex_unlock(&g_build_lock);
    for (uint32_t i = 0; i < n; i++) {
        src_url u;
        if (!pf[i])
            continue;
        src_url_parse(todo[i].path, &u, pf[i]->err, sizeof pf[i]->err);
        pf[i]->text = fetch_text(&u, todo[i].what, pf[i]->etag, &pf[i]->unchanged, c->source_timeout_ms, pf[i]->err,
                                 sizeof pf[i]->err);
    }
    pthread_mutex_lock(&g_build_lock);
    for (uint32_t i = 0; i < n; i++) {
        if (todo[i].nc->pf) {                   /* one the last build did not take */
            free(todo[i].nc->pf->text);
            free(todo[i].nc->pf);
        }
        todo[i].nc->pf = pf[i];
    }
    pthread_mutex_unlock(&g_build_lock);
}

/* The prefetched texts no build took (a refused reload, a source a build did not reach): freed. */
static void prefetch_drop_locked(void)
{
    net_cache *all[2] = { g_nc_rules, g_nc_lists };
    uint32_t n[2] = { CFG_MAX_RULE_FILES, CFG_MAX_LISTS };
    for (int k = 0; k < 2; k++)
        for (uint32_t i = 0; i < n[k]; i++)
            if (all[k][i].pf) {
                free(all[k][i].pf->text);
                free(all[k][i].pf);
                all[k][i].pf = NULL;
            }
}

static void prefetch_drop(void)
{
    pthread_mutex_lock(&g_build_lock);
    prefetch_drop_locked();
    pthread_mutex_unlock(&g_build_lock);
}

static ruleset *build(const config *c, enum fetch_mode mode, char *err, size_t errlen)
{
    ruleset *rs = rules_new();
    if (!rs) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    for (uint32_t i = 0; FEAT_lists && i < c->n_lists; i++) {
        hostset *s = load_list(c, i, mode, NULL, err, errlen);
        if (!s || !rules_add_list(rs, c->lists[i].name, s, err, errlen)) {
            rules_free(rs);
            return NULL;
        }
    }
    if (g_overlay && !rules_add_text(rs, g_overlay, OVERLAY_ORIGIN, err, errlen)) {
        rules_free(rs);
        return NULL;
    }
    for (uint32_t i = 0; i < c->n_rule_files; i++) {
        src_url u;
        char e[200], name[700];
        src_url_parse(c->rule_files[i], &u, e, sizeof e);
        bool ok;
        if (!FEAT_netsrc || u.kind == SRC_FILE) {
            char *text = read_text_file(c->rule_files[i], CFG_FILE_MAX, err, errlen);
            ok = text && rules_add_text(rs, text, c->rule_files[i], err, errlen);
            free(text);
        } else {
            const char *text = net_text(c, c->rule_files[i], &g_nc_rules[i], false, mode, NULL, err, errlen);
            src_url_name(&u, name, sizeof name);    /* errors name the source, never its password */
            ok = text && rules_add_text(rs, text, name, err, errlen);
        }
        if (!ok) {
            rules_free(rs);
            return NULL;
        }
    }
    if (!rules_finish(rs, err, errlen)) {
        rules_free(rs);
        return NULL;
    }
    return rs;
}

ruleset *sources_build(const config *c, char *err, size_t errlen)
{
    return build(c, FETCH, err, errlen);
}

/* Fetch every network source; true if any of them brought a different text. */
static bool refresh_net(const config *c)
{
    bool changed = false;
    char err[600];
    for (uint32_t i = 0; i < c->n_rule_files; i++)
        if (strstr(c->rule_files[i], "://") && !net_text(c, c->rule_files[i], &g_nc_rules[i], false, PREFETCHED,
                                                        &changed, err, sizeof err))
            log_warn("%s", err);
    for (uint32_t i = 0; i < c->n_lists; i++)
        if (strstr(c->lists[i].path, "://") &&
            !net_text(c, c->lists[i].path, &g_nc_lists[i], is_redis(c->lists[i].path), PREFETCHED,
                      &changed, err, sizeof err))
            log_warn("%s", err);
    return changed;
}

/* ---- the control thread -------------------------------------------------- */
typedef struct {
    int  wd;                          /* inotify: the watch of the file's directory; kqueue: that directory, open */
    char name[NAME_MAX + 1];          /* the file's name in it; "" = any file (a list directory) */
#ifdef TITER_KQUEUE
    int  fd;                          /* the file itself, open, for writes in place (-1: none) */
    struct stat sig;                  /* the file as last seen: a change of the directory that leaves it
                                       * alike is another file's */
    uint64_t dsig;                    /* a list directory ("" name): its visible names (dir_sig) as last seen */
    bool lsig;                        /* sig is the link's own: its target cannot be reached (outside the sandbox's
                                       * paths: capability mode, unveil), a reload says why */
#endif
} watch;

static const config *g_c;             /* a version from live.h; changed only by this thread, under
                                         g_build_lock */
static char g_conf[CFG_PATH_MAX];     /* titer.conf, read again on reloads */
static bool (*g_check)(const ruleset *, char *, size_t);
static void (*g_apply)(const config *);
/* titerctl reload: asked (g_req) and answered (g_done) by number, with the answer in g_ans */
static pthread_mutex_t g_req_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_req_cv = PTHREAD_COND_INITIALIZER;
static uint64_t g_req, g_done;
static bool g_ans_ok;
static char g_ans[1024];
static const char *g_req_why = "titerctl reload";   /* the reason the waited reload logs (a string constant) */
static pthread_t g_th;
static bool g_running;
static int g_ev = -1, g_ev_r = -1;    /* wake-up (written, waited on): g_reload_req or g_stop is set */
static int g_in = -1;                 /* inotify, or the kqueue of the watched files (kqueue(2) EVFILT_VNODE) */
static int g_stop_w = -1, g_stop_r = -1;   /* written by sources_stop: ends a fetch that is under way */
static atomic_bool g_reload_req;      /* SIGHUP or titerctl reload */
static atomic_bool g_stop;
#ifdef __GLIBC__
/* glibc keeps the memory of a freed rule set (its lists: tens of MB) in the arena it came from; it is given back to the
 * system here, in this thread and not in the worker that let go of the rule set last. */
static atomic_bool g_trim_req;        /* a rule set was freed */
#endif
/* a file, and for a symbolic link the names its target goes through (watch_file) */
#define WATCH_LINKS 4
static watch g_w[(CFG_MAX_RULE_FILES + CFG_MAX_LISTS + 2) * 4 + 1];
static uint32_t g_nw;

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* Under g_build_lock. */
static bool rebuild_locked(const char *why, enum fetch_mode mode, char *err, size_t errlen)
{
    ruleset *rs = build(g_c, mode, err, errlen);
    if (rs && g_check && !g_check(rs, err, errlen)) {
        rules_free(rs);
        rs = NULL;
    }
    if (!rs) {
        landlock_explain(err, errlen);
        log_error("rules not reloaded (%s), the previous rules stay in use: %s", why, err);
        return false;
    }
    size_t n = rules_count(rs), nl = rules_list_count(rs), nn = rules_list_names(rs);
    rules_publish(rs);
    log_info("rules reloaded (%s): %zu rule(s), %zu list(s) with %zu name(s)", why, n, nl, nn);
    return true;
}

static void rebuild(const char *why, enum fetch_mode mode)
{
    char err[1024];
    pthread_mutex_lock(&g_build_lock);
    rebuild_locked(why, mode, err, sizeof err);
    pthread_mutex_unlock(&g_build_lock);
}

static void add_watches(void);
static void rewatch(void);
static void add_subs(void);
static void close_subs(void);

/* proxy_users or proxy_user_features is a network source */
static bool users_net(const config *c)
{
    return FEAT_netsrc && FEAT_explicit && c->proxy_users[0] &&
           (strstr(c->proxy_users, "://") || strstr(c->proxy_user_features, "://"));
}

/* Under g_build_lock, in this thread: the network sources of proxy_users and proxy_user_features
 * fetched again; when one brought another text, a version of the configuration in use with those
 * logins is published (titer.conf is not read). A fetch that fails keeps the logins in use. */
/* Without g_build_lock (a slow server holds up nobody else): the network sources of proxy_users and
 * proxy_user_features fetched into their caches, which only this thread uses (sources_users runs here
 * or before the thread starts). True when one brought another text. */
static bool users_fetch(const config *c, char *fail, size_t faillen)
{
    bool changed = false;
    if (fail)
        fail[0] = '\0';
    if (!users_net(c))
        return false;
    char err[1024];
    const char *path[2] = { c->proxy_users, c->proxy_user_features };
    net_cache *nc[2] = { &g_nc_users, &g_nc_ufeat };
    for (int i = 0; i < 2; i++)
        if (strstr(path[i], "://") && !net_text(c, path[i], nc[i], (is_redis(path[i]) ? FETCH_HASH :
                                                FETCH_STRING) | FETCH_LOGINS, FETCH, &changed, err, sizeof err)) {
            if (fail && !fail[0])               /* no copy at all: a reload naming it cannot be applied */
                snprintf(fail, faillen, "%s", err);
            else
                log_warn("%s", err);
        }
    return changed;
}

static bool users_refresh(bool changed)
{
    char err[1024];
    if (!users_net(g_c) || (!changed && !g_users_pending) || atomic_load(&g_stop))
        return false;
    /* only the logins are new: the rest of the version in use is shared, not read again */
    g_users_mode = CACHED;
    px_users *u = sources_users(g_c, err, sizeof err);
    g_users_mode = FETCH;
    const config *nv = u ? live_new_users(g_c, u) : NULL;
    if (!nv) {
        g_users_pending = true;
        log_error("proxy_users not reloaded (a network source changed), the logins in use stay until it succeeds "
                  "(tried again every source_interval and at each redis_channel message): %s", u ? "out of memory" : err);
        return false;
    }
    g_users_pending = false;
    const config *old = g_c;
    g_c = live_retain(nv);
    live_publish(nv);
    live_release(old);
    log_info("proxy_users reloaded (a network source changed): %u user(s)", px_users_count(live_users(nv)));
    return true;
}

/* Not under g_build_lock (the workers answer it): the open connections whose login the logins now
 * in use do not have, or whose feature they do not give, are ended. */
static void users_revoke(void)
{
    const config *c = live_acquire();
    if (c && live_users(c)) {
        uint32_t k = proxy_revoke_users(live_users(c));
        if (k)
            log_info("proxy_users: %u open connection(s) ended (user-revoked): their login is gone, its password "
                     "changed or it lacks the feature", k);
    }
    live_release(c);
}

/* titer.conf and every source read again (SIGHUP, titerctl reload). On success note names the
 * settings that changed but only a new process applies ("" when none); otherwise nothing
 * changed and err says why. In this thread only: it alone changes g_c. */
static bool reload(const char *why, char *note, size_t notelen, char *err, size_t errlen)
{
    note[0] = '\0';
    config *next = malloc(sizeof *next);
    if (!next) {
        snprintf(err, errlen, "out of memory");
        log_error("not reloaded (%s), the configuration and rules in use stay: %s", why, err);
        return false;
    }
    const config *nc = NULL;
    ruleset *rs = NULL;
    uint64_t ugen = g_nc_users.gen + g_nc_ufeat.gen;
    /* titer.conf read and the network sources fetched before g_build_lock is taken: a slow server holds up
     * no titerctl command; the build under the lock uses what was fetched */
    bool loaded = config_load(g_conf, next, err, errlen);
    if (loaded) {
        prefetch(next);
        users_fetch(next, err, errlen);
        if (err[0])                             /* a users source without any copy: refused here, not fetched
                                                   again under the lock */
            loaded = false;
    }
    pthread_mutex_lock(&g_build_lock);
    if (loaded) {
        live_fixed_diff(g_c, next, note, notelen);
        live_fixed_keep(g_c, next);
        /* the dns servers once more, for the listeners in use: not titer's own, and resolv.conf's
         * when the file read has no dns listener (or another one) */
        if (!FEAT_dns || config_dns_upstreams(next, g_conf, "/etc/resolv.conf", err, errlen))
            rs = build(next, PREFETCHED, err, errlen);
        if (rs && g_check && !g_check(rs, err, errlen)) {
            rules_free(rs);
            rs = NULL;
        }
        g_users_mode = CACHED;                  /* users_fetch fetched them just now */
        if (rs && !(nc = live_new(next, err, errlen))) {
            rules_free(rs);
            rs = NULL;
        }
        g_users_mode = FETCH;
    }
    free(next);
    prefetch_drop_locked();                     /* under g_build_lock, taken above */
    if (rs && atomic_load(&g_stop)) {           /* titer stops (a fetch it cut short): nothing is applied any more;
                                                   the workers and what apply reconfigures may be gone */
        rules_free(rs);
        rs = NULL;
        live_release(nc);
        nc = NULL;
        snprintf(err, errlen, "titer is stopping");
    }
    if (!rs) {
        if (g_nc_users.gen + g_nc_ufeat.gen != ugen)
            g_users_pending = users_net(g_c);   /* this reload fetched texts it did not apply */
        pthread_mutex_unlock(&g_build_lock);
        landlock_explain(err, errlen);
        log_error("not reloaded (%s), the configuration and rules in use stay: %s", why, err);
        return false;
    }
    const config *old = g_c;
    g_c = live_retain(nc);
    g_users_pending = false;                    /* built from what was fetched now */
    if (g_apply)
        g_apply(nc);
    live_publish(nc);
    size_t n = rules_count(rs), nl = rules_list_count(rs), nn = rules_list_names(rs);
    rules_publish(rs);
    pthread_mutex_unlock(&g_build_lock);
    live_release(old);
    if (note[0])
        log_warn("%s: %s changed; kept as they are until %sa restart", g_conf, note,
                 FEAT_upgrade ? "titerctl upgrade or " : "");
    priv_warn_files(nc, geteuid());
    log_info("configuration and rules reloaded (%s): %zu rule(s), %zu list(s) with %zu name(s)", why, n, nl, nn);
    users_revoke();                               /* the logins may be others now */
    /* the sources may be others now */
    rewatch();
    close_subs();
    add_subs();
    return true;
}

/* g_req_cv on the monotonic clock, for the bounded wait of sources_reload_now */
static void req_cv_init(void)
{
    pthread_condattr_t a;
    pthread_condattr_init(&a);
    pthread_condattr_setclock(&a, CLOCK_MONOTONIC);
    pthread_cond_init(&g_req_cv, &a);
    pthread_condattr_destroy(&a);
}

int sources_reload_now(char *err, size_t errlen)
{
    return sources_reload_wait("titerctl reload", err, errlen);
}

int sources_reload_wait(const char *why, char *err, size_t errlen)
{
    pthread_mutex_lock(&g_req_lock);
    if (!g_running || atomic_load(&g_stop)) {
        pthread_mutex_unlock(&g_req_lock);
        snprintf(err, errlen, "titer is stopping");
        return 0;
    }
    uint64_t me = ++g_req;
    g_req_why = why;
    atomic_store(&g_reload_req, true);
    evq_wake(g_ev);
    struct timespec end;
    clock_gettime(CLOCK_MONOTONIC, &end);
    end.tv_sec += SOURCES_RELOAD_WAIT_MS / 1000;
    int rc = 0;
    while (g_done < me && rc != ETIMEDOUT)
        rc = pthread_cond_timedwait(&g_req_cv, &g_req_lock, &end);
    if (g_done < me) {                          /* it goes on, and its result goes to the log */
        pthread_mutex_unlock(&g_req_lock);
        snprintf(err, errlen, "the reload is still running after %d s (network sources); its result goes to "
                 "titer's log", SOURCES_RELOAD_WAIT_MS / 1000);
        return -1;
    }
    bool ok = g_ans_ok;
    snprintf(err, errlen, "%s", g_ans);
    pthread_mutex_unlock(&g_req_lock);
    return ok;
}

/* Use text as the overlay if the rules build with it; the old one stays otherwise. Under g_build_lock,
 * taken by the caller when it made text from the overlay in use (so that no other change is lost). */
static bool set_overlay_locked(char *text, const char *why, char *err, size_t errlen)
{
    char *old = g_overlay;
    g_overlay = text;
    bool ok = rebuild_locked(why, CACHED, err, errlen);
    if (!ok)
        g_overlay = old;
    free(ok ? old : text);
    return ok;
}

static uint32_t overlay_lines(const char *t)
{
    uint32_t n = 0;
    for (; t && *t; t++)
        n += *t == '\n';
    return n;
}

bool sources_overlay_add(const char *line, char *err, size_t errlen)
{
    size_t sp = strspn(line, " \t");
    if (!line[sp] || line[sp] == '#' || strpbrk(line, "\r\n")) {
        snprintf(err, errlen, "expected one rule line");
        return false;
    }
    pthread_mutex_lock(&g_build_lock);
    size_t ol = g_overlay ? strlen(g_overlay) : 0;
    uint32_t n = overlay_lines(g_overlay);
    char *t = n < OVERLAY_MAX ? malloc(ol + strlen(line) + 2) : NULL;
    if (t) {
        memcpy(t, g_overlay ? g_overlay : "", ol);
        str_copy(t + ol, line);
        strcat(t + ol, "\n");
    }
    if (!t) {
        pthread_mutex_unlock(&g_build_lock);
        snprintf(err, errlen, n < OVERLAY_MAX ? "out of memory" : "already %d rules added with titerctl", OVERLAY_MAX);
        return false;
    }
    bool ok = set_overlay_locked(t, "titerctl rules add", err, errlen);
    pthread_mutex_unlock(&g_build_lock);
    return ok;
}

bool sources_overlay_del(uint32_t idx, char *err, size_t errlen)
{
    pthread_mutex_lock(&g_build_lock);
    uint32_t n = overlay_lines(g_overlay);
    char *t = idx >= 1 && idx <= n ? malloc(strlen(g_overlay) + 1) : NULL;
    if (t) {                                    /* every line but the idx-th */
        const char *p = g_overlay;
        char *o = t;
        for (uint32_t i = 1; *p; i++) {
            size_t l = strcspn(p, "\n") + 1;
            if (i != idx) {
                memcpy(o, p, l);
                o += l;
            }
            p += l;
        }
        *o = '\0';
    }
    if (!t) {
        pthread_mutex_unlock(&g_build_lock);
        if (idx >= 1 && idx <= n)
            snprintf(err, errlen, "out of memory");
        else
            snprintf(err, errlen, "no rule %u added with titerctl (there are %u)", idx, n);
        return false;
    }
    bool ok = set_overlay_locked(t, "titerctl rules del", err, errlen);
    pthread_mutex_unlock(&g_build_lock);
    return ok;
}

/* one entry of list text: the line equal to entry, or NULL */
static char *lov_line(char *text, const char *entry)
{
    size_t el = strlen(entry);
    for (char *p = text; p && *p;) {
        char *e = strchr(p, '\n');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        if (l == el && !memcmp(p, entry, el))
            return p;
        p = e ? e + 1 : NULL;
    }
    return NULL;
}

bool sources_list_change(const char *name, const char *entry, bool add, char *err, size_t errlen)
{
    if (!FEAT_lists) {
        snprintf(err, errlen, "%s", FEAT_MISSING("lists"));
        return false;
    }
    size_t el = strlen(entry);
    if (!el || el > TITER_HOST_MAX + 2 || strpbrk(entry, " \t\r\n#")) {
        snprintf(err, errlen, "expected one host pattern (NAME, *.NAME or .NAME)");
        return false;
    }
    if (add) {                                  /* one entry, as the list would take it */
        hostset *t = hostset_new();
        hs_stats st = { 0 };
        bool ok = t && hostset_add_text(t, entry, HSF_PLAIN, &st) && st.added == 1 && !st.skipped;
        hostset_free(t);
        if (!ok) {
            snprintf(err, errlen, "'%.80s' is not a host pattern (NAME, *.NAME or .NAME)%s%s", entry,
                     st.first_bad_reason[0] ? ": " : "", st.first_bad_reason);
            return false;
        }
    }
    pthread_mutex_lock(&g_build_lock);
    bool known = false, other = false;
    for (uint32_t i = 0; g_c && i < g_c->n_lists; i++)
        if (!strcmp(g_c->lists[i].name, name)) {
            known = true;
            other = g_c->lists[i].format > HSF_FILTER;   /* not host names: no entries added here */
        }
    list_overlay *ov = lov_find(name);
    uint32_t total = 0;
    for (uint32_t i = 0; i < g_n_lov; i++)
        total += g_lov[i].n;
    char *line = ov && ov->text ? lov_line(ov->text, entry) : NULL;
    const char *why = !known ? "no list of that name in titer.conf" :
                      other ? "a list of another format than host names is changed in its own source" : add && line ? "the entry was added already" :
                      !add && !line ? "no such entry added with list add (entries of the list's own source are "
                                      "changed there)" :
                      add && total >= LIST_OVERLAY_MAX ? "too many entries added with list add" :
                      add && !ov && g_n_lov == CFG_MAX_LISTS ? "too many lists with added entries" : NULL;
    if (why) {
        pthread_mutex_unlock(&g_build_lock);
        snprintf(err, errlen, "list %.31s: %s", name, why);
        return false;
    }
    if (!ov) {
        ov = &g_lov[g_n_lov++];
        *ov = (list_overlay){ 0 };
        snprintf(ov->name, sizeof ov->name, "%s", name);
    }
    char *old = ov->text, *t;
    size_t ol = old ? strlen(old) : 0;
    if (add) {
        if ((t = malloc(ol + el + 2))) {
            memcpy(t, old ? old : "", ol);
            memcpy(t + ol, entry, el);
            t[ol + el] = '\n';
            t[ol + el + 1] = '\0';
        }
    } else if ((t = malloc(ol + 1))) {
        size_t a = (size_t)(line - old), l = el + (line[el] == '\n');
        memcpy(t, old, a);
        memcpy(t + a, line + l, ol - a - l + 1);
    }
    if (!t) {
        pthread_mutex_unlock(&g_build_lock);
        snprintf(err, errlen, "out of memory");
        return false;
    }
    ov->text = t;
    ov->n += add ? 1 : (uint32_t)-1;
    char w[64];
    snprintf(w, sizeof w, "list %s %.31s", add ? "add" : "del", name);
    bool ok = rebuild_locked(w, CACHED, err, errlen);
    if (ok) {
        free(old);
    } else {
        ov->text = old;
        ov->n += add ? (uint32_t)-1 : 1;
        free(t);
    }
    pthread_mutex_unlock(&g_build_lock);
    return ok;
}

void sources_lists_show(sbuf *out)
{
    static const char *const fmt[] = { "auto", "hosts", "plain", "filter",
    };
    pthread_mutex_lock(&g_build_lock);
    for (uint32_t i = 0; g_c && i < g_c->n_lists; i++) {
        const list_cfg *l = &g_c->lists[i];
        char where[700];
        src_url u;
        char e[200];
        if (src_url_parse(l->path, &u, e, sizeof e) && u.kind != SRC_FILE)
            src_url_name(&u, where, sizeof where);  /* never the password */
        else
            snprintf(where, sizeof where, "%s", l->path);
        const list_overlay *ov = lov_find(l->name);
        sbuf_printf(out, "list %s %s format %s: %u entr%s added with list add\n", l->name, where,
                    l->format < sizeof fmt / sizeof fmt[0] ? fmt[l->format] : "?", ov ? ov->n : 0, ov && ov->n == 1 ? "y" : "ies");
        for (const char *p = ov && ov->text ? ov->text : ""; *p;) {
            size_t k = strcspn(p, "\n");
            sbuf_printf(out, "  %.*s\n", (int)k, p);
            p += k + (p[k] == '\n');
        }
    }
    pthread_mutex_unlock(&g_build_lock);
}

void sources_rules_show(sbuf *out)
{
    ruleset *rs = rules_acquire();
    if (rs)
        rules_show(rs, out);
    rules_release(rs);
}

#ifdef TITER_KQUEUE
/* kqueue watches descriptors, not names: a directory's (NOTE_WRITE: an entry added, removed or renamed) and
 * the file's own (written in place). A change of the directory is the file's when the file it names differs
 * from the one last seen (sig_differs). Writes are seen while they happen, not when the file is closed: the
 * settling time (SOURCES_SETTLE_MS) waits for the writer to finish. */
#ifndef NOTE_REVOKE
#define NOTE_REVOKE 0
#endif
#ifdef NOTE_TRUNCATE
#define FILE_NOTES (NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE | NOTE_TRUNCATE)
#else
#define FILE_NOTES (NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE)
#endif
#define DIR_NOTES (NOTE_WRITE | NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE)

/* The names of a list directory that count (not hidden, not an editor's backup, as the inotify watcher filters
 * them) with their inode numbers, as one sum that does not depend on the order readdir gives them in: a file added,
 * removed or renamed among them changes it, a hidden file or a backup does not. Their contents are watched one
 * by one (watch_dir). 0 when the directory cannot be read. */
static uint64_t dir_sig(int wd)
{
    int dfd = openat(wd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    DIR *d = dfd >= 0 ? fdopendir(dfd) : NULL;
    if (!d) {
        if (dfd >= 0)
            close(dfd);
        return 0;
    }
    uint64_t sum = 1;
    for (struct dirent *e; (e = readdir(d));) {
        size_t n = strlen(e->d_name);
        if (!n || e->d_name[0] == '.' || e->d_name[n - 1] == '~')
            continue;
        uint64_t h = 1469598103934665603ULL ^ (uint64_t)e->d_fileno;        /* FNV-1a over the inode and name */
        for (size_t k = 0; k < n; k++)
            h = (h ^ (unsigned char)e->d_name[k]) * 1099511628211ULL;
        sum += h * 0x9e3779b97f4a7c15ULL | 1;
    }
    closedir(d);
    return sum;
}

static bool vnode_add(int fd, uint32_t notes, uint32_t i)
{
    struct kevent k;
    EV_SET(&k, (uintptr_t)fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, notes, 0, (void *)(uintptr_t)i);
    return kevent(g_in, &k, 1, NULL, 0, NULL) == 0;
}

/* The file of watch w open again (after a rename over it, or once it exists), and its signature taken. */
static void watch_reopen(watch *w, uint32_t i)
{
    if (w->fd >= 0)
        close(w->fd);                       /* (its filter goes with it) */
    w->fd = -1;
    memset(&w->sig, 0, sizeof w->sig);
    if (!w->name[0]) {
        w->dsig = dir_sig(w->wd);
        return;
    }
    w->lsig = false;
    if (fstatat(w->wd, w->name, &w->sig, 0) != 0) {
        if (fstatat(w->wd, w->name, &w->sig, AT_SYMLINK_NOFOLLOW) == 0)
            w->lsig = true;
        else
            memset(&w->sig, 0, sizeof w->sig);
        return;
    }
    if (S_ISREG(w->sig.st_mode) && (w->fd = openat(w->wd, w->name, O_RDONLY | O_NONBLOCK | O_CLOEXEC)) >= 0 &&
        !vnode_add(w->fd, FILE_NOTES, i)) {
        close(w->fd);
        w->fd = -1;
    }
}

static bool sig_differs(const watch *w)
{
    struct stat sb;
    if (fstatat(w->wd, w->name, &sb, 0) != 0) {
        if (fstatat(w->wd, w->name, &sb, AT_SYMLINK_NOFOLLOW) != 0)
            return w->sig.st_ino != 0;      /* gone (or still missing) */
        if (!w->lsig)
            return true;                    /* a link whose target cannot be reached: a reload says why */
    } else if (w->lsig) {
        return true;                        /* the link's target reached now */
    }
    return sb.st_ino != w->sig.st_ino || sb.st_dev != w->sig.st_dev || sb.st_size != w->sig.st_size ||
           sb.st_mtim.tv_sec != w->sig.st_mtim.tv_sec || sb.st_mtim.tv_nsec != w->sig.st_mtim.tv_nsec ||
           sb.st_ctim.tv_sec != w->sig.st_ctim.tv_sec || sb.st_ctim.tv_nsec != w->sig.st_ctim.tv_nsec;
}

/* Watch the directory dir for changes to name ("" = any visible file in it: those are watched one by one as
 * well, for writes in place). */
static void watch_dir(const char *dir, const char *name)
{
    if (g_nw == sizeof g_w / sizeof g_w[0]) {
        log_warn("watching files: too many watched names; changes of %s/%s are seen on SIGHUP only", dir, name);
        return;
    }
    watch *w = &g_w[g_nw];
    w->wd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (w->wd < 0 || !vnode_add(w->wd, DIR_NOTES, g_nw)) {
        log_warn("watching files: cannot watch %s: %s; changes there are seen on SIGHUP only", dir, strerror(errno));
        if (w->wd >= 0)
            close(w->wd);
        return;
    }
    snprintf(w->name, sizeof w->name, "%s", name);
    w->fd = -1;
    watch_reopen(w, g_nw);
    g_nw++;
    if (name[0])
        return;
    int dfd = dup(w->wd);
    DIR *d = dfd >= 0 ? fdopendir(dfd) : NULL;
    if (!d) {
        if (dfd >= 0)
            close(dfd);
        return;
    }
    rewinddir(d);
    for (struct dirent *e; (e = readdir(d));) {
        size_t n = strlen(e->d_name);
        if (n && e->d_name[0] != '.' && e->d_name[n - 1] != '~')
            watch_dir(dir, e->d_name);
    }
    closedir(d);
}
#else
/* Watch the directory dir for changes to name ("" = any visible file in it). */
static void watch_dir(const char *dir, const char *name)
{
    /* not IN_CREATE or IN_MODIFY: they come while a writer is still writing. A written file is
     * seen when it is closed, a replaced one when it is renamed into place. */
    if (g_nw == sizeof g_w / sizeof g_w[0]) {
        log_warn("inotify: too many watched names; changes of %s/%s are seen on SIGHUP only", dir, name);
        return;
    }
    int wd = inotify_add_watch(g_in, dir, IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_ATTRIB);
    if (wd < 0) {
        log_warn("inotify: cannot watch %s: %s; changes there are seen on SIGHUP only", dir, strerror(errno));
        return;
    }
    g_w[g_nw].wd = wd;
    snprintf(g_w[g_nw].name, sizeof g_w[g_nw].name, "%s", name);
    g_nw++;
}
#endif

/* A file is watched through its directory: an editor that writes a new file and renames it
 * over the old one leaves a watch on the file itself looking at the deleted copy. A symbolic link
 * is followed (up to WATCH_LINKS links): its target is watched as well, and for a relative target
 * also the target's first name in the link's directory. Kubernetes updates a mounted ConfigMap
 * that way: rules.conf -> ..data/rules.conf stays, and ..data -> ..TIMESTAMP is replaced by a
 * rename. The watches are made again after every reload, so a new target is followed. */
static void watch_file_at(const char *path, int depth)
{
    const char *slash = strrchr(path, '/');
    char dir[CFG_PATH_MAX];
    if (slash) {
        size_t dl = slash == path ? 1 : (size_t)(slash - path);
        memcpy(dir, path, dl);
        dir[dl] = '\0';
    } else {
        str_copy(dir, ".");
    }
    watch_dir(dir, slash ? slash + 1 : path);
    char t[CFG_PATH_MAX], next[CFG_PATH_MAX];
    ssize_t n;
    if (depth >= WATCH_LINKS || (n = readlink(path, t, sizeof t - 1)) <= 0 || (size_t)n >= sizeof t - 1)
        return;                               /* not a link, or a target too long to follow */
    t[n] = '\0';
    if (t[0] != '/') {
        size_t fl = strcspn(t, "/");
        char first[NAME_MAX + 1];
        if (fl > 0 && fl <= NAME_MAX && t[fl] == '/') {
            memcpy(first, t, fl);
            first[fl] = '\0';
            if (strcmp(first, ".") && strcmp(first, ".."))
                watch_dir(dir, first);
        }
        if ((size_t)snprintf(next, sizeof next, "%s/%s", dir, t) >= sizeof next)
            return;
    } else {
        memcpy(next, t, (size_t)n + 1);
    }
    watch_file_at(next, depth + 1);
}

static void watch_file(const char *path)
{
    watch_file_at(path, 0);
}

static void add_watches(void)
{
    if (g_in < 0)
        return;
    for (uint32_t i = 0; i < g_c->n_rule_files; i++)
        if (!strstr(g_c->rule_files[i], "://"))
            watch_file(g_c->rule_files[i]);
    for (uint32_t i = 0; i < g_c->n_lists; i++) {
        struct stat sb;
        if (strstr(g_c->lists[i].path, "://"))
            continue;                       /* network sources are polled and subscribed to */
        if (stat(g_c->lists[i].path, &sb) == 0 && S_ISDIR(sb.st_mode))
            watch_dir(g_c->lists[i].path, "");
        else
            watch_file(g_c->lists[i].path);
    }
}

#ifdef TITER_KQUEUE
static bool g_rewatch_hit;          /* rewatch found a watched file other than last seen: a change to act on */

/* The watches set again after a reload: the new ones opened before the old ones are closed (closing a
 * descriptor removes its filter and the events it has queued; an event that names an index whose watch has
 * changed meanwhile is told apart by its descriptor). The events queued on the old descriptors go with them: a
 * file replaced while the reload ran (after its own read of the file, a licence or a rules file) would not be
 * seen, as the new watch takes the file as it is now. So each new watch is compared with the old one of the same
 * directory and name: a file (or a list directory's names) other than the old watch last saw is a change, acted on
 * as an event's (Linux keeps the queued inotify event instead). */
static void rewatch(void)
{
    static watch was[sizeof g_w / sizeof g_w[0]];
    static struct stat wdir[sizeof g_w / sizeof g_w[0]];
    int old[2 * (sizeof g_w / sizeof g_w[0])];
    uint32_t nold = 0, nwas = g_nw;
    for (uint32_t i = 0; i < g_nw; i++) {
        was[i] = g_w[i];
        if (fstat(g_w[i].wd, &wdir[i]) != 0)
            memset(&wdir[i], 0, sizeof wdir[i]);
        old[nold++] = g_w[i].wd;
        if (g_w[i].fd >= 0)
            old[nold++] = g_w[i].fd;
    }
    g_nw = 0;
    add_watches();
    for (uint32_t j = 0; j < g_nw; j++) {
        const watch *w = &g_w[j];
        struct stat d;
        if (fstat(w->wd, &d) != 0)
            continue;
        for (uint32_t i = 0; i < nwas; i++) {
            const watch *o = &was[i];
            if (wdir[i].st_ino != d.st_ino || wdir[i].st_dev != d.st_dev || strcmp(o->name, w->name))
                continue;
            const struct stat *a = &o->sig, *b = &w->sig;
            if (w->name[0] ? o->lsig != w->lsig || a->st_ino != b->st_ino || a->st_dev != b->st_dev ||
                                 a->st_size != b->st_size || a->st_mtim.tv_sec != b->st_mtim.tv_sec ||
                                 a->st_mtim.tv_nsec != b->st_mtim.tv_nsec || a->st_ctim.tv_sec != b->st_ctim.tv_sec ||
                                 a->st_ctim.tv_nsec != b->st_ctim.tv_nsec
                           : o->dsig != w->dsig)
                g_rewatch_hit = true;
            break;
        }
    }
    for (uint32_t i = 0; i < nold; i++)
        close(old[i]);
}

static void unwatch_all(void)
{
    for (uint32_t i = 0; i < g_nw; i++) {
        close(g_w[i].wd);
        if (g_w[i].fd >= 0)
            close(g_w[i].fd);
    }
    g_nw = 0;
}

/* The queued events of the watched files: did one of the rule or list files change? */
static bool watch_events(void)
{
    bool hit = false;
    struct kevent kv[64];
    struct timespec zero = { 0, 0 };
    int n;
    while ((n = kevent(g_in, NULL, 0, kv, 64, &zero)) > 0)
        for (int k = 0; k < n; k++) {
            uint32_t i = (uint32_t)(uintptr_t)kv[k].udata;
            if (kv[k].filter != EVFILT_VNODE || i >= g_nw)
                continue;
            watch *w = &g_w[i];
            int fd = (int)kv[k].ident;
            if (fd == w->fd) {                  /* the file itself */
                hit = true;
                if (kv[k].fflags & (NOTE_DELETE | NOTE_RENAME | NOTE_REVOKE))
                    watch_reopen(w, i);         /* the name may have another file now */
                else if (fstatat(w->wd, w->name, &w->sig, 0) != 0) { /* written in place: the file as it is */
                    memset(&w->sig, 0, sizeof w->sig);              /* now, or a change of the directory */
                    w->lsig = false;
                }
            } else if (fd == w->wd && (w->name[0] ? sig_differs(w) : dir_sig(w->wd) != w->dsig)) {   /* would */
                hit = true;                                              /* look like its own */
                watch_reopen(w, i);
            }
        }
    return hit;
}
#else
/* The watches set again after a reload: the new ones added before the old ones are removed. A directory watched
 * before and after keeps its watch descriptor (inotify_add_watch on the same directory returns it), so a change
 * already queued for it (a rule file replaced while the reload ran) is still read and acted on; a
 * remove and add would give it a new descriptor and the queued event would be dropped. */
static void rewatch(void)
{
    int old[sizeof g_w / sizeof g_w[0]];
    uint32_t nold = g_nw;
    for (uint32_t i = 0; i < nold; i++)
        old[i] = g_w[i].wd;
    g_nw = 0;
    add_watches();
    for (uint32_t i = 0; i < nold; i++) {
        bool kept = false, seen = false;
        for (uint32_t j = 0; j < g_nw && !kept; j++)
            kept = g_w[j].wd == old[i];
        for (uint32_t j = 0; j < i && !seen; j++)
            seen = old[j] == old[i];
        if (!kept && !seen)
            inotify_rm_watch(g_in, old[i]);
    }
}

static void unwatch_all(void) { g_nw = 0; }

/* Did this batch of events touch one of the rule or list files? */
static bool relevant(const char *buf, ssize_t len)
{
    bool hit = false;
    for (const char *p = buf; p < buf + len;) {
        const struct inotify_event *e = (const struct inotify_event *)(const void *)p;
        if (e->mask & IN_Q_OVERFLOW)
            hit = true;                       /* events were lost: rebuild to be sure */
        for (uint32_t i = 0; i < g_nw && !hit; i++)
            if (e->wd == g_w[i].wd && e->len &&
                (g_w[i].name[0] ? !strcmp(e->name, g_w[i].name) : e->name[0] != '.' && e->name[strlen(e->name) - 1] != '~'))
                hit = true;
        p += sizeof *e + e->len;
    }
    return hit;
}

/* The queued events of the watched directories: did one of the rule or list files change? */
static bool watch_events(void)
{
    char buf[16384] __attribute__((aligned(__alignof__(struct inotify_event))));
    ssize_t n;
    bool changed = false;
    while ((n = read(g_in, buf, sizeof buf)) > 0)
        changed = relevant(buf, n) || changed;
    return changed;
}
#endif

/* ---- Redis: SUBSCRIBE to the reload channel, one connection per server ------- */
#define MAX_SUBS 16

typedef struct {
    src_url  u;                       /* host, port, credentials */
    int      fd;                      /* -1 = not connected */
    uint64_t retry_at;
    uint32_t fails;                   /* attempts that failed since the last subscription: the wait doubles */
    bool     warned;                  /* the current outage was logged */
    size_t   len;
    uint8_t  buf[8192];
} sub;

static sub g_sub[MAX_SUBS];
static uint32_t g_nsub;

static void add_sub(const char *path)
{
    src_url u;
    char e[200];
    if (!FEAT_netsrc || !g_c->redis_channel[0] || !src_url_parse(path, &u, e, sizeof e) || u.kind != SRC_REDIS)
        return;
    for (uint32_t i = 0; i < g_nsub; i++)
        if (!strcmp(g_sub[i].u.host, u.host) && g_sub[i].u.port == u.port)
            return;                       /* one per server: channels are not per database */
    if (g_nsub == MAX_SUBS)
        return;
    memset(&g_sub[g_nsub], 0, sizeof g_sub[g_nsub]);
    g_sub[g_nsub].u = u;
    g_sub[g_nsub].fd = -1;
    g_nsub++;
}

static void add_subs(void)
{
    g_nsub = 0;
    for (uint32_t i = 0; i < g_c->n_rule_files; i++)
        add_sub(g_c->rule_files[i]);
    for (uint32_t i = 0; i < g_c->n_lists; i++)
        add_sub(g_c->lists[i].path);
    if (users_net(g_c)) {
        add_sub(g_c->proxy_users);
        if (g_c->proxy_user_features[0])
            add_sub(g_c->proxy_user_features);
    }
}

static void close_subs(void)
{
    for (uint32_t i = 0; i < g_nsub; i++)
        if (g_sub[i].fd >= 0)
            close(g_sub[i].fd);
    g_nsub = 0;
}

static void sub_close(sub *b, const char *why)
{
    if (b->fd >= 0)
        close(b->fd);
    b->fd = -1;
    b->len = 0;
    /* from now (the attempt may have taken its whole timeout), doubled for each failure in a row up to 60 s: a
     * server that trickles its handshake is not dialled again at once, over and over */
    uint64_t wait = g_c->source_interval_ms < 5000 ? g_c->source_interval_ms : 5000;
    for (uint32_t i = 0; i < b->fails && wait < 60000; i++)
        wait *= 2;
    if (wait > 60000)
        wait = 60000;
    b->fails++;
    b->retry_at = mono_ms() + wait;
    if (!b->warned) {
        log_warn("redis %s:%u: no reload notifications (%s); polling every %llu s until it is back", b->u.host,
                 b->u.port, why, (unsigned long long)(g_c->source_interval_ms / 1000));
        b->warned = true;
    }
}

static void sub_open(sub *b)
{
    char e[300], cmd[1024];
    size_t n = 0;
    /* connecting within one source_timeout */
    b->fd = fetch_dial(&b->u, g_c->source_timeout_ms, mono_ms() + g_c->source_timeout_ms, e, sizeof e);
    if (b->fd < 0) {
        sub_close(b, e);
        return;
    }
    n += resp_auth(cmd, sizeof cmd, &b->u);
    const char *s[] = { "SUBSCRIBE", g_c->redis_channel };
    n += resp_command(cmd + n, sizeof cmd - n, 2, s);
    if (send(b->fd, cmd, n, MSG_NOSIGNAL) != (ssize_t)n)            /* a fresh socket takes it */
        sub_close(b, "cannot send SUBSCRIBE");
}

/* Read what arrived; true when a reload was asked for. */
static bool sub_read(sub *b)
{
    ssize_t k = recv(b->fd, b->buf + b->len, sizeof b->buf - b->len, MSG_DONTWAIT);
    if (k == 0) {
        sub_close(b, "the connection was closed");
        return false;
    }
    if (k < 0) {
        if (errno != EAGAIN && errno != EINTR)
            sub_close(b, strerror(errno));
        return false;
    }
    b->len += (size_t)k;
    bool reload = false;
    long rl;
    int kind;
    while (b->len && (rl = resp_pubsub_next(b->buf, b->len, sizeof b->buf, &kind)) != RESP_MORE) {
        if (rl < 0) {
            sub_close(b, rl == PUBSUB_ERROR ? "the server refused AUTH or SUBSCRIBE" : "malformed reply");
            return reload;
        }
        if (kind == PSK_SUBSCRIBED) {
            log_info("redis %s:%u: subscribed to %s: reloads on every message", b->u.host, b->u.port,
                     g_c->redis_channel);
            if (b->warned)                      /* back after an outage: a message sent meanwhile was missed */
                reload = true;
            b->warned = false;
            b->fails = 0;
        } else if (kind == PSK_MESSAGE) {
            reload = true;
        }
        memmove(b->buf, b->buf + rl, b->len - (size_t)rl);
        b->len -= (size_t)rl;
    }
    if (b->len == sizeof b->buf)
        sub_close(b, "reply too long");
    return reload;
}

static bool has_net(void)
{
    bool net = false;
    if (!FEAT_netsrc)
        return false;
    for (uint32_t i = 0; i < g_c->n_rule_files + g_c->n_lists; i++)
        net |= strstr(i < g_c->n_rule_files ? g_c->rule_files[i] : g_c->lists[i - g_c->n_rule_files].path,
                      "://") != NULL;
    return net || users_net(g_c);
}

#ifdef __GLIBC__
/* rules_on_freed: in any thread; g_req_lock keeps g_ev open meanwhile (sources_stop) */
static void rules_freed(void)
{
    pthread_mutex_lock(&g_req_lock);
    if (g_running && !atomic_load(&g_stop)) {
        atomic_store(&g_trim_req, true);
        evq_wake(g_ev);
    }
    pthread_mutex_unlock(&g_req_lock);
}
#endif

static void *sources_main(void *arg)
{
    (void)arg;
    thread_signals();
    fetch_cancel_fd(g_stop_r);
    uint64_t first = 0, due = 0;              /* a change is pending since first, rebuild at due */
    bool net = has_net();
    uint64_t next_poll = net ? mono_ms() + g_c->source_interval_ms : 0;
    while (!atomic_load(&g_stop)) {
        uint64_t now = mono_ms();
        for (uint32_t i = 0; i < g_nsub; i++)
            if (g_sub[i].fd < 0 && now >= g_sub[i].retry_at)
                sub_open(&g_sub[i]);
        struct pollfd pf[2 + MAX_SUBS];
        uint32_t nf = 0, sidx[MAX_SUBS];
        pf[nf++] = (struct pollfd){ .fd = g_ev_r, .events = POLLIN };
        pf[nf++] = (struct pollfd){ .fd = g_in, .events = POLLIN };     /* -1 is ignored by poll */
        uint32_t ns = 0;
        for (uint32_t i = 0; i < g_nsub; i++)
            if (g_sub[i].fd >= 0) {
                sidx[ns++] = i;
                pf[nf++] = (struct pollfd){ .fd = g_sub[i].fd, .events = POLLIN };
            }
        uint64_t wake = due;
        if (next_poll && (!wake || next_poll < wake))
            wake = next_poll;
        for (uint32_t i = 0; i < g_nsub; i++)
            if (g_sub[i].fd < 0 && (!wake || g_sub[i].retry_at < wake))
                wake = g_sub[i].retry_at;
        now = mono_ms();
        int timeout = wake ? (wake > now ? (int)(wake - now) : 0) : -1;
#ifdef TITER_KQUEUE
        if (g_rewatch_hit)
            timeout = 0;                              /* a change rewatch found: no wait for another */
#endif
        if (poll(pf, nf, timeout) < 0 && errno != EINTR)
            break;
        now = mono_ms();
        bool changed = false;
        if (pf[0].revents & POLLIN) {
            evq_wake_drain(g_ev_r);
            if (atomic_load(&g_stop))
                break;
#ifdef __GLIBC__
            if (atomic_exchange(&g_trim_req, false))
                malloc_trim(0);
#endif
            if (atomic_exchange(&g_reload_req, false)) {     /* SIGHUP or titerctl reload */
                pthread_mutex_lock(&g_req_lock);
                uint64_t asked = g_req;
                bool ctl = asked > g_done;
                const char *why = ctl ? g_req_why : "SIGHUP";
                pthread_mutex_unlock(&g_req_lock);
                char note[512], err[1024];
                bool ok = reload(why, note, sizeof note, err, sizeof err);
                if (ok)
                    first = due = 0;          /* it covered the pending changes; after a failure they stay due */
                pthread_mutex_lock(&g_req_lock);
                if (ctl) {
                    g_done = asked;
                    g_ans_ok = ok;
                    snprintf(g_ans, sizeof g_ans, "%s", ok ? note : err);
                    pthread_cond_broadcast(&g_req_cv);
                }
                pthread_mutex_unlock(&g_req_lock);
                net = has_net();
                next_poll = net ? mono_ms() + g_c->source_interval_ms : 0;
                continue;
            }
        }
        if (g_in >= 0 && (pf[1].revents & POLLIN))
            changed = watch_events();
#ifdef TITER_KQUEUE
        if (g_rewatch_hit) {                          /* a file replaced while the last reload ran */
            g_rewatch_hit = false;
            changed = true;
        }
#endif
        for (uint32_t j = 0; j < ns; j++)
            if (pf[2 + j].revents && sub_read(&g_sub[sidx[j]]))
                changed = true;
        if (changed) {
            if (!first)
                first = now;
            due = now + SOURCES_SETTLE_MS;            /* settle: more changes may follow ... */
            if (due > first + SOURCES_MAX_WAIT_MS)
                due = first + SOURCES_MAX_WAIT_MS;    /* ... but not for ever */
        }
        if (due && now >= due) {
            first = due = 0;
            prefetch(g_c);
            rebuild("a source changed", PREFETCHED);
            prefetch_drop();
            bool fetched = users_fetch(g_c, NULL, 0);
            pthread_mutex_lock(&g_build_lock);
            bool users = users_refresh(fetched);
            pthread_mutex_unlock(&g_build_lock);
            if (users)
                users_revoke();
            if (net)
                next_poll = mono_ms() + g_c->source_interval_ms;
        } else if (next_poll && now >= next_poll) {
            char err[1024];
            prefetch(g_c);
            bool fetched = users_fetch(g_c, NULL, 0);
            pthread_mutex_lock(&g_build_lock);         /* the caches are shared with titerctl's builds */
            if (refresh_net(g_c))
                rebuild_locked("a network source changed", CACHED, err, sizeof err);
            prefetch_drop_locked();
            bool users = users_refresh(fetched);
            pthread_mutex_unlock(&g_build_lock);
            if (users)
                users_revoke();
            next_poll = mono_ms() + g_c->source_interval_ms;
        }
    }
    close_subs();
    pthread_mutex_lock(&g_req_lock);            /* a titerctl reload still waiting gets an answer */
    atomic_store(&g_stop, true);
    if (g_req > g_done) {
        g_done = g_req;
        g_ans_ok = false;
        snprintf(g_ans, sizeof g_ans, "titer is stopping");
        pthread_cond_broadcast(&g_req_cv);
    }
    pthread_mutex_unlock(&g_req_lock);
    return NULL;
}

static void close_wakes(void)
{
    evq_wake_close((int[2]){ g_ev_r, g_ev });
    evq_wake_close((int[2]){ g_stop_r, g_stop_w });
    g_ev = g_ev_r = g_stop_r = g_stop_w = -1;
}

bool sources_start(const config *c, const char *conf_path, bool (*check)(const ruleset *, char *, size_t),
                   void (*apply)(const config *))
{
    g_c = live_retain(c);
    snprintf(g_conf, sizeof g_conf, "%s", conf_path);
    g_check = check;
    g_apply = apply;
    atomic_store(&g_stop, false);
    static pthread_once_t cv_once = PTHREAD_ONCE_INIT;
    pthread_once(&cv_once, req_cv_init);
    int ev[2], st[2] = { -1, -1 };
    if (evq_wake_open(ev) != 0 || evq_wake_open(st) != 0) {
        evq_wake_close(ev);
        live_release(g_c);
        g_c = NULL;
        return false;
    }
    g_ev_r = ev[0];
    g_ev = ev[1];
    g_stop_r = st[0];
    g_stop_w = st[1];
    atomic_store(&g_reload_req, false);
#ifdef TITER_KQUEUE
    if ((g_in = evq_open()) < 0)
        log_warn("kqueue: %s; rule files are reloaded on SIGHUP only", strerror(errno));
#else
    if ((g_in = inotify_init1(IN_NONBLOCK | IN_CLOEXEC)) < 0)
        log_warn("inotify: %s; rule files are reloaded on SIGHUP only", strerror(errno));
#endif
    add_watches();
    add_subs();
    pthread_mutex_lock(&g_req_lock);
    g_running = true;
    pthread_mutex_unlock(&g_req_lock);
    if (pthread_create(&g_th, NULL, sources_main, NULL) != 0) {
        g_running = false;
        close_wakes();
        unwatch_all();
        if (g_in >= 0)
            close(g_in);
        g_in = -1;
        live_release(g_c);
        g_c = NULL;
        return false;
    }
#ifdef __GLIBC__
    rules_on_freed(rules_freed);
#endif
    return true;
}

void sources_reload(void)
{
    if (g_ev >= 0) {
        atomic_store(&g_reload_req, true);
        evq_wake(g_ev);
    }
}

void sources_stopping(void)
{
    if (!g_running)
        return;
    atomic_store(&g_stop, true);                /* a reload under way is not applied */
    evq_wake(g_stop_w);                         /* its fetch ends now: a titerctl reload waiting for it gets
                                                   its answer, and admin_stop does not wait for that */
}

void sources_stop(void)
{
    if (!g_running)
        return;
#ifdef __GLIBC__
    rules_on_freed(NULL);
#endif
    pthread_mutex_lock(&g_req_lock);            /* no rules_freed under way uses g_ev after this */
    atomic_store(&g_stop, true);
    pthread_mutex_unlock(&g_req_lock);
    evq_wake(g_ev);
    evq_wake(g_stop_w);                         /* a fetch under way (a slow server) ends now */
    pthread_join(g_th, NULL);
    close_wakes();
    unwatch_all();
    if (g_in >= 0)
        close(g_in);
    g_in = -1;
    pthread_mutex_lock(&g_req_lock);
    g_running = false;
    pthread_mutex_unlock(&g_req_lock);
    free(g_overlay);
    g_overlay = NULL;
    for (uint32_t i = 0; i < g_n_lov; i++)
        free(g_lov[i].text);
    g_n_lov = 0;
    live_release(g_c);
    g_c = NULL;
}
