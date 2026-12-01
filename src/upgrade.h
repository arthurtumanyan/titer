/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Binary upgrade (SIGUSR2, titerctl upgrade): titer starts the binary at the path it was started
 * from, with the same arguments, and hands it the descriptors it opened before the user switch
 * (every listening socket, the admin sockets, the access log) in TITER_FDS. The new process takes
 * the ones its configuration names and closes the rest; when its workers run, it says so through
 * the descriptor in TITER_READY. Then the old process gives systemd the new main pid, hands the
 * admin sockets over and drains. A new process that fails, or is not ready in upgrade_timeout,
 * changes nothing: the old one goes on.
 */
#ifndef TITER_UPGRADE_H
#define TITER_UPGRADE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

/* At startup: remembers the binary's path and argv, and takes the descriptors from TITER_FDS
 * and TITER_READY (both are removed from the environment). */
bool upgrade_init(char **argv, char *err, size_t errlen);

/* The next descriptor from the previous titer for which want(fd, arg) is true, or -1. */
int upgrade_take(bool (*want)(int fd, const void *arg), const void *arg);

/* The path an upgrade starts; "" when there is none. */
const char *upgrade_exe(void);

/* Whether a titer before a binary upgrade started this one (until upgrade_ready). */
bool upgrade_inherited(void);

/* Closes the descriptors from the previous titer that nothing took. */
void upgrade_close_rest(void);

/* The workers run: tells the previous titer (a new process), or systemd (READY=1). */
void upgrade_ready(void);

/* The old process, in the main thread. upgrade_start: starts the new binary with the listening
 * sockets fds[0..n) and the admin and access log descriptors; false (logged) when it cannot.
 * upgrade_fd: the descriptor to wait on while a new process starts (-1: none), upgrade_left_ms:
 * how long it may still take (0: none starts), upgrade_check: after either; when the new process
 * serves, this one hands over and drains. */
void upgrade_start(const config *c, const int *fds, size_t n);
int upgrade_fd(void);
uint64_t upgrade_left_ms(void);
void upgrade_check(const config *c);

/* Writes this process's pid to path (opened as log_open_file does); false with err. */
bool upgrade_pid_file(const char *path, char *err, size_t errlen);

/* titer stops: a new process that has not said it is ready is stopped too. */
void upgrade_abort(void);

/* At the stop: removes the pid file at path ("" = none), unless it was handed over. */
void upgrade_pid_file_end(const char *path);

#endif
