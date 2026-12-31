/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * systemd integration without libsystemd. Readiness, stop and watchdog notifications go to the
 * socket in NOTIFY_SOCKET (sd_notify(3)); the watchdog interval comes from WATCHDOG_USEC (and
 * WATCHDOG_PID). Listening sockets handed over by socket activation (sd_listen_fds(3):
 * LISTEN_PID, LISTEN_FDS, descriptors from 3 on) are matched to the listen directives by their
 * address. Outside systemd nothing of this does anything.
 */
#ifndef TITER_SYSD_H
#define TITER_SYSD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "config.h"

/* Connects to NOTIFY_SOCKET, while titer may still do so (before the user switch); after a binary
 * upgrade it takes the previous titer's connection. A socket that cannot be reached is logged;
 * titer runs without notifications. */
void sysd_init(void);

/* Sends msg ("READY=1", "STOPPING=1", "WATCHDOG=1"). Async-signal-safe. */
void sysd_notify(const char *msg);

/* A binary upgrade. sysd_notify_fd: the connection, for the new process (-1: none);
 * sysd_handover: tells systemd that pid is the main process now, with WATCHDOG=1, which starts the watchdog's
 * time anew (MAINPID= alone does not), and sends nothing more. */
int sysd_notify_fd(void);
void sysd_handover(pid_t pid);

/* How often to send WATCHDOG=1 (half of WATCHDOG_USEC), in ms; 0 = no watchdog. */
uint64_t sysd_watchdog_ms(void);

/* Listening sockets titer did not open: from socket activation (one per listener; a socket that
 * is not a listening TCP socket, matches no listen directive, or names one a second time is an
 * error; one at a dns or quic listener's address says that those open their own sockets) and from the titer before a binary upgrade (any number per listener; one that matches
 * no listen directive is left to upgrade_close_rest). A socket that differs from its listener in
 * a way titer cannot change (IPv6-only, transparent) is an error. *out (malloc'd, NULL when *n
 * is 0) has them with their listener's index. LISTEN_PID, LISTEN_FDS and LISTEN_FDNAMES are
 * removed from the environment. */
typedef struct {
    int      fd;
    uint32_t listener;
} sysd_sock;
bool sysd_listen_fds(const config *c, sysd_sock **out, size_t *n, char *err, size_t errlen);

/* For upgrade_take: fd is a listening TCP socket bound to the sockaddr_storage at addr. */
bool sysd_listens_at(int fd, const void *addr);

#endif
