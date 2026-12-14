/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "admin.h"
#if FEAT_firewall
#include "fwlog.h"
#endif
#include "log.h"
#include "proxy.h"
#include "sysd.h"
#include "upgrade.h"
#include "util.h"

extern char **environ;

static char g_exe[PATH_MAX];            /* "" = unknown: no upgrade */
static char **g_argv;
static int *g_in;                       /* from the previous titer; -1 = taken */
static size_t g_nin;
static int g_ready = -1;
static pid_t g_pid;                     /* the new process while it starts */
static int g_rd = -1;
static uint64_t g_deadline;
static bool g_handed;

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* A descriptor number from the environment: an open descriptor from 3 on, close-on-exec from now. */
static bool inherited(const char *s, int *fd)
{
    uint64_t v;
    if (!parse_uint(s, INT_MAX, &v) || v < 3 || fcntl((int)v, F_SETFD, FD_CLOEXEC) != 0)
        return false;
    *fd = (int)v;
    return true;
}

/* The path titer was started by, made absolute: a link stays a link, so that a package that points it at
 * another version gets that version started; started by a name without a slash, its file. */
static void exe_path(const char *argv0)
{
    char cwd[PATH_MAX];
    int n = -1;
    if (argv0 && argv0[0] == '/')
        n = snprintf(g_exe, sizeof g_exe, "%s", argv0);
    else if (argv0 && strchr(argv0, '/') && getcwd(cwd, sizeof cwd))
        n = snprintf(g_exe, sizeof g_exe, "%s/%s", cwd, argv0);
    if ((size_t)n >= sizeof g_exe) {               /* also for n = -1: no path, or snprintf failed */
        ssize_t k = readlink("/proc/self/exe", g_exe, sizeof g_exe - 1);
        g_exe[k > 0 ? k : 0] = '\0';
    }
}

const char *upgrade_exe(void) { return g_exe; }

bool upgrade_init(char **argv, char *err, size_t errlen)
{
    g_argv = argv;
    exe_path(argv[0]);
    const char *r = getenv("TITER_READY"), *fds = getenv("TITER_FDS");
    bool ok = !r || inherited(r, &g_ready);
    if (ok && fds && fds[0]) {
        size_t cnt = 1;
        for (const char *p = fds; *p; p++)
            cnt += *p == ',';
        char *copy = xstrdup(fds);
        g_in = calloc(cnt, sizeof *g_in);
        ok = copy && g_in;
        for (char *save, *t = ok ? strtok_r(copy, ",", &save) : NULL; t && ok; t = strtok_r(NULL, ",", &save))
            ok = inherited(t, &g_in[g_nin++]);
        free(copy);
    }
    if (!ok)
        snprintf(err, errlen, "TITER_READY=%.16s TITER_FDS=%.64s: not descriptors from a titer before a binary "
                 "upgrade", r ? r : "", fds ? fds : "");
    /* the connection ids and the service's start go on from the titer before (TITER_NEXT_ID=FIRST,STARTED) */
    const char *ids = getenv("TITER_NEXT_ID");
    if (r && ids) {
        char *e;
        unsigned long long first = strtoull(ids, &e, 10), started = *e == ',' ? strtoull(e + 1, &e, 10) : 0;
        if (*e || first < 1 || first > (1ull << 62) || started > (unsigned long long)time(NULL) + 86400)
            log_warn("upgrade: TITER_NEXT_ID=%.64s is not FIRST,STARTED: connection ids start at 1", ids);
        else
            proxy_ids_continue(first, (int64_t)started);
    }
    unsetenv("TITER_NEXT_ID");
    unsetenv("TITER_READY");
    unsetenv("TITER_FDS");
    return ok;
}

int upgrade_take(bool (*want)(int fd, const void *arg), const void *arg)
{
    for (size_t i = 0; i < g_nin; i++)
        if (g_in[i] >= 0 && want(g_in[i], arg)) {
            int fd = g_in[i];
            g_in[i] = -1;
            return fd;
        }
    return -1;
}

void upgrade_close_rest(void)
{
    for (size_t i = 0; i < g_nin; i++)
        if (g_in[i] >= 0)
            close(g_in[i]);
    free(g_in);
    g_in = NULL;
    g_nin = 0;
}

bool upgrade_inherited(void) { return g_ready >= 0; }

void upgrade_ready(void)
{
    if (g_ready < 0) {
        sysd_notify("READY=1");
        return;
    }
    ssize_t k = write(g_ready, "R", 1);
    (void)k;
    close(g_ready);
    g_ready = -1;
}

/* ---- the old process -------------------------------------------------------------- */
void upgrade_start(const config *c, const int *fds, size_t n)
{
    if (g_pid || g_handed) {
        log_warn("upgrade: %s; this one is ignored", g_pid ? "a new titer is starting already" : "done already");
        return;
    }
    if (!g_exe[0]) {
        log_error("upgrade: the path of titer's binary is unknown (/proc/self/exe)");
        return;
    }
    int more[6];
    size_t nm = admin_fds(more);
    if (access_log_fd() >= 0)
        more[nm++] = access_log_fd();
    if (sysd_notify_fd() >= 0)
        more[nm++] = sysd_notify_fd();
#if FEAT_firewall
    if (fwlog_fd() >= 0)                            /* the NFLOG group stays bound: no capability needed again */
        more[nm++] = fwlog_fd();
#endif
    size_t ne = 0, len = (n + nm) * 12 + 16;
    while (environ[ne])
        ne++;
    char *list = malloc(len), ready[32], ids[64];
    char **env = malloc((ne + 4) * sizeof *env);
    int p[2] = { -1, -1 };
    bool chan = list && env && pipe2(p, O_CLOEXEC) == 0;
    if (!chan || fcntl(p[0], F_SETFL, O_NONBLOCK) != 0) {
        log_error("upgrade: %s", list && env ? strerror(errno) : "out of memory");
        free(list);
        free(env);
        if (p[0] >= 0) {
            close(p[0]);
            close(p[1]);
        }
        return;
    }
    size_t at = (size_t)snprintf(list, len, "TITER_FDS=");
    for (size_t i = 0; i < n + nm; i++)
        at += (size_t)snprintf(list + at, len - at, "%s%d", i ? "," : "", i < n ? fds[i] : more[i - n]);
    snprintf(ready, sizeof ready, "TITER_READY=%d", p[1]);
    size_t k = 0;
    for (size_t i = 0; i < ne; i++)                 /* the new process is its own watchdog's pid */
        if (strncmp(environ[i], "TITER_FDS=", 10) && strncmp(environ[i], "TITER_READY=", 12) &&
            strncmp(environ[i], "WATCHDOG_PID=", 13) && strncmp(environ[i], "TITER_NEXT_ID=", 14))
            env[k++] = environ[i];
    env[k++] = list;
    env[k++] = ready;
    snprintf(ids, sizeof ids, "TITER_NEXT_ID=%llu,%lld", (unsigned long long)proxy_ids_handover(),
             (long long)proxy_started());
    env[k++] = ids;
    env[k] = NULL;
    pid_t pid = fork();
    if (pid == 0) {                                 /* only async-signal-safe calls from here */
        for (size_t i = 0; i < n + nm; i++)
            fcntl(i < n ? fds[i] : more[i - n], F_SETFD, 0);
        fcntl(p[1], F_SETFD, 0);
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        execve(g_exe, g_argv, env);
        char e[1 + sizeof(int)] = { 'E' };
        int no = errno;
        memcpy(e + 1, &no, sizeof no);
        ssize_t w = write(p[1], e, sizeof e);
        (void)w;
        _exit(127);
    }
    int no = errno;
    close(p[1]);
    free(list);
    free(env);
    if (pid < 0) {
        proxy_ids_handover_failed();
        log_error("upgrade: fork: %s", strerror(no));
        close(p[0]);
        return;
    }
    log_info("upgrade: starting %s (pid %ld)", g_exe, (long)pid);
    g_pid = pid;
    g_rd = p[0];
    g_deadline = mono_ms() + c->upgrade_timeout_ms;
}

int upgrade_fd(void)
{
    return g_rd;
}

uint64_t upgrade_left_ms(void)
{
    if (!g_pid)
        return 0;
    uint64_t now = mono_ms(), left = now < g_deadline ? g_deadline - now : 0;
    return left ? left : 1;                         /* 1: look at once; 0 would mean that none starts */
}

void upgrade_check(const config *c)
{
    if (!g_pid)
        return;
    char b[1 + sizeof(int)] = { 0 };
    ssize_t k = read(g_rd, b, sizeof b);
    if (k < 0 && errno == EAGAIN && mono_ms() < g_deadline)
        return;
    close(g_rd);
    g_rd = -1;
    pid_t pid = g_pid;
    g_pid = 0;
    if (k > 0 && b[0] == 'R') {
        log_info("upgrade: the new titer (pid %ld) serves; this one hands over and drains", (long)pid);
        sysd_handover(pid);
        admin_handover();
#if FEAT_firewall
        fwlog_handover();
#endif
        g_handed = true;
        proxy_drain(c->drain_timeout_ms);
        return;
    }
    /* it failed: an exiting process closes the pipe a moment before it can be reaped */
    int st = 0;
    bool late = k < 0, gone = false;
    for (int i = 0; !late && i < 100 && !(gone = waitpid(pid, &st, WNOHANG) == pid); i++)
        nanosleep(&(struct timespec){ .tv_nsec = 10000000 }, NULL);
    if (!gone) {                                    /* not ready in time, or it closed the pipe and runs on */
        kill(pid, SIGKILL);
        waitpid(pid, &st, 0);
    }
    proxy_ids_handover_failed();
    char pe[512];
    if (c->pid_file[0] && !upgrade_pid_file(c->pid_file, pe, sizeof pe))    /* it may have written its own */
        log_warn("upgrade: %s", pe);
    if (k == (ssize_t)sizeof b && b[0] == 'E') {
        int no;
        memcpy(&no, b + 1, sizeof no);
        log_error("upgrade: cannot start %s: %s; this titer goes on", g_exe, strerror(no));
    } else if (late) {
        log_error("upgrade: the new titer was not ready within %llu ms and was stopped; this titer goes on",
                  (unsigned long long)c->upgrade_timeout_ms);
    } else if (!gone) {
        log_error("upgrade: the new titer closed its pipe without being ready and was stopped; this titer goes on");
    } else if (WIFEXITED(st)) {
        log_error("upgrade: the new titer exited with status %d (its messages are above); this titer goes on",
                  WEXITSTATUS(st));
    } else {
        log_error("upgrade: the new titer was killed by signal %d; this titer goes on", WTERMSIG(st));
    }
}

void upgrade_abort(void)
{
    if (!g_pid)
        return;
    kill(g_pid, SIGKILL);
    waitpid(g_pid, NULL, 0);
    log_warn("upgrade: titer stops; the new titer (pid %ld) was not ready yet and was stopped", (long)g_pid);
    g_pid = 0;
    close(g_rd);
    g_rd = -1;
}

bool upgrade_pid_file(const char *path, char *err, size_t errlen)
{
    /* as root before the user switch: no link followed, the file checked on its descriptor */
    int fd = log_open_file(path, false, false, 0644, "pid_file", err, errlen);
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
    if (path[0] && !g_handed)                   /* after a hand-over it names the new process */
        unlink(path);
}
