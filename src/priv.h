/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Privilege drop (titer.conf(5) user): after the sockets and files are open, titer switches to
 * that user and its groups. It keeps only the capabilities its configuration needs at run time:
 * CAP_NET_ADMIN for tproxy listeners that keep the client's address and for rules with a mark,
 * CAP_NET_RAW for rules with a dev (kernels before 5.7). They are ambient, so that a binary
 * upgrade keeps them. With or without a user, seccomp and landlock, titer sets no_new_privs and
 * cuts the capability bounding set down to the capabilities it keeps (with CAP_SETPCAP): no
 * program it starts gains a capability from file capabilities or a set-user-ID bit.
 */
#ifndef TITER_PRIV_H
#define TITER_PRIV_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

#include "config.h"
#include "rules.h"

/* The user exists and titer may switch to it: it runs as root, or already as that user. */
bool priv_check(const config *c, char *err, size_t errlen);

/* Switch to c's user, keeping what c and rs need; also hands the admin socket to it. Always:
 * no_new_privs, and the bounding set cut to the capabilities kept (all permitted ones when
 * there is no switch). */
bool priv_drop(const config *c, const ruleset *rs, char *err, size_t errlen);

/* The uid titer runs as after the switch: c's user, else the default user (priv_default_user), else the one it
 * runs as now. */
uid_t priv_uid(const config *c);

/* titerctl acts for the service: a configuration without 'user' is read as that of a service run as NAME (the
 * service manager's user, titer), so that files the service owns are trusted as they are by the service itself. */
void priv_default_user(const char *name);

/* Warnings at the start and at every reload: a pid_file whose directory uid does not own (titer
 * may write in it after the switch), a proxy_users file readable by its group or others. */
void priv_warn_files(const config *c, uid_t uid);

/* Whether the capability cap (CAP_x) is in titer's effective set. */
bool priv_has_cap(int cap);

#endif
