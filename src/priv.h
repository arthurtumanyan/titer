/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Privilege drop (titer.conf(5) user): after the sockets and files are open, titer switches to
 * that user and its groups. It keeps only the capabilities its configuration needs at run time:
 * CAP_NET_ADMIN for tproxy listeners that keep the client's address and for rules with a mark,
 * CAP_NET_RAW for rules with a dev (kernels before 5.7). They are ambient, so that a binary
 * upgrade keeps them. With or without a user, seccomp and landlock, titer sets no_new_privs and
 * cuts the capability bounding set down to the capabilities it keeps (with CAP_SETPCAP): no
 * program it starts gains a capability from file capabilities or a set-user-ID bit. On FreeBSD, where there are no
 * capabilities to keep, titer sets the no-new-privileges flag of procctl(2) the same way.
 */
#ifndef TITER_PRIV_H
#define TITER_PRIV_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>
#include <sys/socket.h>

#include "config.h"
#include "rules.h"

/* The user exists and titer may switch to it: it runs as root, or already as that user. */
bool priv_check(const config *c, char *err, size_t errlen);

/* Started as root by a service script for its ports below 1024 (TITER_SERVICE_USER, BSD): a helper of root's is
 * forked for priv_bind, and titer switches to that user for good before anything is read; priv_drop ends the
 * helper. False with err when the user is unknown or root, or the switch fails; true and nothing done otherwise. */
bool priv_service_start(char *err, size_t errlen);

/* bind(2); by the helper of priv_service_start, until priv_drop, for a port below 1024 */
int priv_bind(int fd, const struct sockaddr *a, socklen_t len);

/* titer system needs-root [-c FILE] (argv[0] "system", argv[1] "needs-root"): 0 when titer binds a port below
 * 1024 and titer.conf names its user (the service script starts it as root with TITER_SERVICE_USER), 1 when it
 * binds none, 2 for an unreadable configuration or such a port without user */
int priv_needs_root_main(int argc, char **argv);

/* titer system run-as and titer ca run-as [-t SECONDS] UID -- COMMAND [ARG...] (argv[0] "run-as"; prog names the
 * command in messages): as root, COMMAND as the user UID in a session of its own, without root's terminal or
 * descriptors, at most SECONDS (default 300); its exit status, 124 when the time ran out, 126 when nothing was run */
int priv_run_as_main(const char *prog, int argc, char **argv);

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
