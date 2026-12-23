/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The configuration in use. titer.conf is read at the start and again on every reload
 * (SIGHUP, titerctl reload); each version is shared like the rules: a worker takes the
 * current one when the version changes, and a connection keeps the one it was accepted
 * with until it ends. The settings that only a new process can apply (live_fixed_*) keep
 * their values from the start in every version.
 */
#ifndef TITER_LIVE_H
#define TITER_LIVE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "users.h"

/* A version made from c (copied), with the proxy_users and admin_users files and the template of deny_page
 * read. NULL with a message in err. */
const config *live_new(const config *c, char *err, size_t errlen);

/* A version of cur's configuration with other logins (proxy_users, taken over: freed with the version);
 * everything else cur read (admin_users, deny_page, error_page) is shared with cur, not read again. NULL
 * when out of memory (users freed). */
const config *live_new_users(const config *cur, px_users *users);

/* Make cfg (from live_new) the current version; the previous one is released. */
void live_publish(const config *cfg);

const config *live_acquire(void);         /* NULL before the first publish; caller releases */
const config *live_retain(const config *cfg);
void live_release(const config *cfg);
uint64_t live_version(void);               /* of the current version; 0 before the first publish */
void live_shutdown(void);

/* The proxy_users of this version; NULL without a login, and for a version that is no longer the current one
 * (its table is dropped at the next live_publish). Without a reference: for the thread that publishes, or
 * with the current version. */
const px_users *live_users(const config *cfg);
/* Does this version ask for logins (proxy_users set)? Stays so after its table was dropped. */
bool live_logins(const config *cfg);
/* The table with a reference (NULL: none, or dropped); live_users_drop gives it back. */
const px_users *live_users_take(const config *cfg);
void live_users_drop(const px_users *u);
/* The admin_users of this version (the logins of the admin endpoint); NULL without a login. */
const px_users *live_admin_users(const config *cfg);

/* The template of deny_page read for this version; NULL: the built-in page. */
typedef struct denypage denypage;
const denypage *live_deny_page(const config *cfg);
/* The template of error_page read for this version; NULL: the built-in page. */
const denypage *live_error_page(const config *cfg);
/* The templates of auth_page and limit_page read for this version; NULL: the built-in page. */
const denypage *live_auth_page(const config *cfg);
const denypage *live_limit_page(const config *cfg);

/* The names of the settings that differ between a and b and that only a new process can
 * apply, comma-separated ("listen, workers"); "" when none differ. */
void live_fixed_diff(const config *a, const config *b, char *out, size_t outlen);

/* Copy those settings from from into to. */
void live_fixed_keep(const config *from, config *to);

#endif
