/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Logins of the proxy listeners (titer.conf(5) proxy_users): HTTP proxy Basic and SOCKS5
 * user/password (RFC 1929) use the same file. The admin endpoint's logins (admin_users) are
 * read and checked the same way.
 */
#ifndef TITER_USERS_H
#define TITER_USERS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PX_USER_MAX 64
#define PX_PASS_MAX 128
#define PX_USERS_MAX 1024         /* the default of proxy_users_max, and admin_users' limit */
#define PX_USERS_LIMIT 1000000    /* the largest proxy_users_max */
/* The largest text of a users source for max users: 256 bytes a user, at least 1 MiB. */
#define PX_USERS_TEXT_MAX(max) ((size_t)(max) * 256 > ((size_t)1 << 20) ? (size_t)(max) * 256 : ((size_t)1 << 20))

/* The users file (proxy_users): "user:password" per line, '#' comments. */
typedef struct px_users px_users;
px_users *px_users_load(const char *path, uint32_t max, char *err, size_t errlen);
/* The same from a text (changed while parsed; name is for the messages). may_be_empty: a text
 * without users gives a list of none (every login fails), else it is an error. More than max
 * users (1 to PX_USERS_LIMIT): the first max in the text are used and a warning says how many
 * more are not ("no more users allowed"). */
px_users *px_users_parse(char *text, const char *name, bool may_be_empty, uint32_t max, char *err, size_t errlen);
/* A fingerprint of a password, keyed for this process (titer.conf(5) proxy_users: a changed password
 * ends the connections of the old one): what a connection keeps of its login. */
uint64_t px_pass_fp(const char *pass);
/* Is user in u with a password of that fingerprint? */
bool px_users_same_pass(const px_users *u, const char *user, uint64_t fp);
/* How many users u holds. */
uint32_t px_users_count(const px_users *u);
/* A reference more; px_users_free drops one, the last frees (and wipes) the list. */
const px_users *px_users_ref(const px_users *u);
void px_users_free(px_users *u);
/* Is user:pass in the list? Compares the password in constant time. */
bool px_users_check(const px_users *u, const char *user, const char *pass);

/* What a login may use (titer.conf(5) proxy_user_features). Every user has all of them until
 * px_users_features is applied; then only those its line names. */
#define PXF_HTTP    1u      /* plain HTTP requests through a proxy listener (GET http://...) */
#define PXF_CONNECT 2u      /* CONNECT tunnels through a proxy listener */
#define PXF_SOCKS   4u      /* SOCKS5 CONNECT */
#define PXF_UDP     8u      /* SOCKS5 UDP ASSOCIATE */
#define PXF_ALL     15u
#define PX_ROLE_NAME_MAX 32
typedef struct {
    char name[PX_ROLE_NAME_MAX];
    unsigned features;
} px_role;

/* A feature list is converted to a mask. The total word count or the position of an invalid word is returned. */
bool px_features_parse(const char *text, unsigned *mask, unsigned *position, bool *empty);
/* "user:feature,feature" or "user:role=NAME" per line, '#' comments; a user not
 * named gets none, a line for a user not in u is passed over. False with a message (an unknown
 * feature, a malformed line); u is unchanged then. text is changed while parsed. */
bool px_users_features(px_users *u, char *text, const char *name, const px_role *roles, size_t n_roles,
                       char *err, size_t errlen);
/* The features of user (after a successful px_users_check); 0 for a user not in u. */
unsigned px_users_mask(const px_users *u, const char *user);

/* Standard base64 (RFC 4648) of s[0..n) into out (NUL-terminated); false if malformed or too long. */
bool px_base64_decode(const char *s, size_t n, char *out, size_t cap);

#endif
