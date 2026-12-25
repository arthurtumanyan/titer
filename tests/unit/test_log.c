/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The access log across reloads (access_log_reopen): nothing to do when it is off, the file
 * opened again at its path after it was moved away (log rotation), another file in a new
 * directory, and failures that keep the file in use; no descriptor is left behind.
 */
#include <dirent.h>
#include <fcntl.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "t.h"
#include "log.h"

static char dir[64] = "/tmp/titer-test-log-XXXXXX";
static char err[512];

static int open_fds(void)
{
    int n = 0;
#ifdef __linux__
    DIR *d = opendir("/proc/self/fd");
    for (struct dirent *e; d && (e = readdir(d));)
        n += e->d_name[0] != '.';
    if (d)
        closedir(d);
#else
    for (int fd = 0; fd < 1024; fd++)               /* no /proc: every descriptor number asked */
        n += fcntl(fd, F_GETFD) != -1;
#endif
    return n;
}

static char *slurp(const char *path)
{
    char *t = read_text_file(path, 1 << 20, err, sizeof err);
    return t ? t : strdup("<missing>");
}

static void line(const char *s) { access_log_write(s, strlen(s)); }

int main(void)
{
    /* proves: F-RELOAD-ACCESS-LOG */
    CHECK(mkdtemp(dir) != NULL);
    char a[128], moved[128], b[128], notdir[128];
    snprintf(a, sizeof a, "%s/access.log", dir);
    snprintf(moved, sizeof moved, "%s/access.log.1", dir);
    snprintf(b, sizeof b, "%s/new/sub/other.log", dir);
    snprintf(notdir, sizeof notdir, "%s/access.log/x.log", dir);

    /* off: nothing to reopen, whatever the path says */
    CHECK(access_log_reopen("", err, sizeof err));
    CHECK(access_log_reopen(a, err, sizeof err));
    CHECK(access(a, F_OK) != 0);                         /* not created */

    CHECK(access_log_open(a, err, sizeof err));
    int fd = access_log_fd(), base = open_fds();
    line("one\n");
    CHECK(rename(a, moved) == 0);                        /* logrotate moves it away */
    line("two\n");                                       /* still the moved file */
    errno = ENOENT;                                      /* a stale errno does not matter */
    CHECK(access_log_reopen(a, err, sizeof err));
    CHECK_EQ(access_log_fd(), fd);                       /* the same descriptor number */
    CHECK_EQ(open_fds(), base);                          /* nothing left open */
    line("three\n");
    char *t = slurp(moved);
    CHECK_STR(t, "one\ntwo\n");
    free(t);
    t = slurp(a);
    CHECK_STR(t, "three\n");
    free(t);

    /* another file, its directories created */
    CHECK(access_log_reopen(b, err, sizeof err));
    line("four\n");
    t = slurp(b);
    CHECK_STR(t, "four\n");
    free(t);
    CHECK_EQ(open_fds(), base);

    /* failures keep the file in use */
    CHECK(!access_log_reopen(notdir, err, sizeof err));  /* a parent is a regular file */
    CHECK(strstr(err, "access.log") != NULL);
    /* cannot be created: a parent that is no directory, also for root (a path below /proc is created as root on a system without procfs) */
    CHECK(!access_log_reopen("/dev/null/titer-test-none/x.log", err, sizeof err));
    CHECK(strstr(err, "/dev/null/titer-test-none") != NULL);
    CHECK(!access_log_reopen(dir, err, sizeof err));     /* a directory */
    CHECK(strstr(err, dir) != NULL && strstr(err, "Is a directory") != NULL);
    CHECK_EQ(open_fds(), base);
    line("five\n");
    t = slurp(b);
    CHECK_STR(t, "four\nfive\n");
    free(t);
    access_log_close();
    CHECK_EQ(open_fds(), base - 1);
    CHECK(access_log_reopen(a, err, sizeof err));        /* closed: off again */
    CHECK_EQ(open_fds(), base - 1);

    char cmd[160];
    snprintf(cmd, sizeof cmd, "rm -rf %s", dir);
    CHECK(system(cmd) == 0);
    return T_DONE();
}
