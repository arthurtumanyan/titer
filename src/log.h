/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Logging to stderr (journald adds timestamps) or syslog, and the access log to a file or syslog.
 * Each line is a single write(2) or datagram, so lines from different threads never interleave.
 */
#ifndef TITER_LOG_H
#define TITER_LOG_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#include "config.h"
#include "sbuf.h"

/* to_syslog: messages go to /dev/log (facility daemon) instead of stderr. Returns false with a
 * message in err when /dev/log cannot be reached. */
bool log_init(int level, bool timestamps, bool to_syslog, char *err, size_t errlen);
bool log_enabled(int level);
void log_set_level(int level);           /* a reload; any thread */

__attribute__((format(printf, 2, 3)))
void log_msg(int level, const char *fmt, ...);

#define log_error(...) log_msg(LOG_ERROR, __VA_ARGS__)
#define log_warn(...)  do { if (log_enabled(LOG_WARN)) log_msg(LOG_WARN, __VA_ARGS__); } while (0)
#define log_info(...)  do { if (log_enabled(LOG_INFO)) log_msg(LOG_INFO, __VA_ARGS__); } while (0)
#define log_debug(...) do { if (log_enabled(LOG_DEBUG)) log_msg(LOG_DEBUG, __VA_ARGS__); } while (0)

/* Access log: opened once; "" disables it, "syslog" sends it to /dev/log. Missing directories of a
 * file path are created. Returns false with a message in err on failure. */
bool access_log_open(const char *path, char *err, size_t errlen);
/* A reload: the access-log file opened again at path (also the same path, after logrotate
 * moved the file away), in place of the one in use, which is closed. Nothing when the log is off
 * or goes to syslog. False with err: the file in use stays. */
bool access_log_reopen(const char *path, char *err, size_t errlen);
bool access_log_enabled(void);
int access_log_fd(void);                /* the file (-1: none, or syslog), for a binary upgrade */
void access_log_write(const char *line, size_t len);
void access_log_close(void);

/* The files titer opens as root before the user switch (logs, pid_file) are opened without following
 * a link someone else may have planted: path is walked one name at a time, a link is followed only
 * when root made it in a directory only root may change (/var/run, /dev/stdout), and an existing
 * regular file has one name and belongs to root, to titer or to uid (the user titer switches to,
 * log_file_owner). Files and directories made as root are handed to
 * that user (it reopens them after a rotation, a SIGHUP, a binary upgrade). log_open_file: a
 * descriptor open for writing (appending), made with mode when missing, and missing directories
 * too when mkdirs; -1 with err naming who. */
void log_file_owner(uid_t uid);
/* true on OpenBSD under unveil(2) and on FreeBSD in capability mode (after the start); false elsewhere */
bool log_sandboxed(void);
/* A file opened for writing is one titer writes to: a regular file (with regular; else also a device or a pipe)
 * of root, of titer or of its user, with one name (no hard link to another file); false with the reason in err */
bool log_file_ok(int fd, bool regular, const char *who, const char *path, char *err, size_t errlen);
int log_open_file(const char *path, bool append, bool mkdirs, mode_t mode, const char *who, char *err,
                  size_t errlen);

/* For the access log: a file open for appending (log_open_file, mode 0640, or the
 * previous titer's descriptor after an upgrade), -1 with err naming who; reopened at path in place
 * of fd (logrotate) */
int log_file_open(const char *path, const char *who, char *err, size_t errlen);
bool log_file_reopen(int fd, const char *path, const char *who, char *err, size_t errlen);

#endif
