/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Where rules come from, and keeping them current. sources_build reads every rule source
 * named in the configuration, in order, into one rule set (used at start, by -t, --match
 * and for every reload). The control thread rebuilds and publishes it when a source
 * changes: on SIGHUP (with titer.conf read again), and when a rule file changes (inotify on its directory, so that
 * editors that replace the file are seen too). A rebuild that fails changes nothing: the
 * error is logged and the rules in use stay.
 */
#ifndef TITER_SOURCES_H
#define TITER_SOURCES_H

#include <stdbool.h>
#include <stddef.h>

#include "config.h"
#include "rules.h"
#include "users.h"

#define SOURCES_SETTLE_MS 200     /* quiet time after a file change before rebuilding ... */
#define SOURCES_MAX_WAIT_MS 2000  /* ... but never longer than this after the first change */

/* The logins of proxy_users with proxy_user_features applied, each a file or a network source
 * (Redis: a hash, HGETALL; Riak: the object's text), fetched now (by live_new: the start, every
 * reload; titer -t). NULL with a message in err. */
px_users *sources_users(const config *c, char *err, size_t errlen);

/* Read every source and build a rule set. NULL with a message in err. */
ruleset *sources_build(const config *c, char *err, size_t errlen);

/* Start the control thread with c, the current version from live.h, read from conf_path.
 * check(rs, err, errlen) decides whether a rebuilt rule set may be published (features this
 * version supports). A reload (SIGHUP, titerctl reload) reads conf_path again, keeps the
 * settings only a new process applies (live_fixed_keep), builds the rules with the result and,
 * when all of it is good, calls apply(new) for what is shared outside the versions and
 * publishes the configuration, then the rules. False if the thread cannot start. */
bool sources_start(const config *c, const char *conf_path, bool (*check)(const ruleset *, char *, size_t),
                   void (*apply)(const config *));
void sources_stop(void);
/* The first step of the stop, before the admin thread's: a fetch under way ends and a reload under way is
 * not applied. Async-signal-safe. */
void sources_stopping(void);

/* Ask for a rebuild now. Async-signal-safe (SIGHUP). */
void sources_reload(void);

/* titerctl (from the admin thread, while the control thread runs). Each builds the rules at
 * once and uses them, or changes nothing and says why in err.
 *   reload_now   titer.conf and every source read again, as on SIGHUP (done by the control
 *                thread, which this waits for, at most SOURCES_RELOAD_WAIT_MS): 1 on success,
 *                err naming the settings that changed but are kept until a new process
 *                ("" when none); 0 when nothing changed; -1 when the reload still runs (a slow
 *                network source), and its result goes to the log;
 *   overlay_add  one rule line, kept in memory ahead of every source until titer stops
 *                (origin "titerctl", at most 1000), also across reloads;
 *   overlay_del  the idx-th of those (1 = first);
 *   rules_show   every rule in use as written (see rules_show). */
#define SOURCES_RELOAD_WAIT_MS 10000
int sources_reload_now(char *err, size_t errlen);
/* the same with the reason the reload logs (a string constant) */
int sources_reload_wait(const char *why, char *err, size_t errlen);
bool sources_overlay_add(const char *line, char *err, size_t errlen);
bool sources_overlay_del(uint32_t idx, char *err, size_t errlen);
void sources_rules_show(sbuf *out);
/*   list_change  one host pattern added to (or one added so removed from) the list of that name in
 *                titer.conf, kept in memory until titer stops, also across reloads (at most 10000);
 *                the rules are built with it at once;
 *   lists_show   every list: its source (without a password), format and the entries added. */
bool sources_list_change(const char *name, const char *entry, bool add, char *err, size_t errlen);
void sources_lists_show(sbuf *out);

#endif
