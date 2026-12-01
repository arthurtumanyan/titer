/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature upgrade not built: SIGUSR2 and titerctl upgrade are refused (logged), upgrade_timeout is
 * refused when read, and a titer started by an upgrading one does not take over: it stops at once,
 * so the running one goes on. The pid file and READY=1 work as in every build. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "feature.h"
#include "log.h"
#include "sysd.h"
#include "upgrade.h"

bool upgrade_init(char **argv, char *err, size_t errlen)
{
    (void)argv;
    if (getenv("TITER_FDS") || getenv("TITER_READY")) {
        snprintf(err, errlen, "a running titer asks this one to take over (binary upgrade), but %s",
                 FEAT_MISSING("upgrade"));
        return false;
    }
    return true;
}

const char *upgrade_exe(void) { return ""; }
int upgrade_take(bool (*want)(int fd, const void *arg), const void *arg) { (void)want; (void)arg; return -1; }
bool upgrade_inherited(void) { return false; }
void upgrade_close_rest(void) {}
void upgrade_ready(void) { sysd_notify("READY=1"); }
void upgrade_start(const config *c, const int *fds, size_t n)
{
    (void)c; (void)fds; (void)n;
    log_error("upgrade: %s; this titer goes on", FEAT_MISSING("upgrade"));
}
int upgrade_fd(void) { return -1; }
uint64_t upgrade_left_ms(void) { return 0; }
void upgrade_check(const config *c) { (void)c; }
void upgrade_abort(void) {}

bool upgrade_pid_file(const char *path, char *err, size_t errlen)
{
    int fd = log_open_file(path, false, false, 0644, "pid_file", err, errlen);     /* as src/upgrade.c */
    if (fd < 0)
        return false;
    char b[24];
    int n = snprintf(b, sizeof b, "%ld\n", (long)getpid());
    bool ok = ftruncate(fd, 0) == 0 && write(fd, b, (size_t)n) == n;
    if (!ok)
        snprintf(err, errlen, "pid_file %s: %s", path, strerror(errno));
    return close(fd) == 0 && ok;
}

void upgrade_pid_file_end(const char *path)
{
    if (path[0])
        unlink(path);
}
