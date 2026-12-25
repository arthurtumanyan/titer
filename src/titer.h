/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * titer - hostname-aware traffic router and proxy.
 */
#ifndef TITER_H
#define TITER_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define TITER_VERSION "1.1.0"
#define TITER_NAME    "titer"
/* the build beside TITER_VERSION (src/build.c): its commit and the version of its package, "" when unknown;
 * TITER_VERSION itself is unchanged by them */
extern const char titer_build_commit[];
extern const char titer_build_package[];
int titer_build_revision(void);
const char *titer_build_note(void);

#define TITER_UNUSED(x)    ((void)(x))

/* titer.conf when -c names none: on FreeBSD in /usr/local/etc (hier(7): not of the base system) */
#ifdef __FreeBSD__
#define TITER_CONF_DEFAULT "/usr/local/etc/titer/titer.conf"
#else
#define TITER_CONF_DEFAULT "/etc/titer/titer.conf"
#endif

#endif
