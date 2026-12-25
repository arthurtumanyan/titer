/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 *
 * titer-supervise: titer started again after an end the service manager did not ask for, on systems whose service
 * manager has no supervisor (rc.d(8) on OpenBSD, rc(8) on FreeBSD). The behaviour is that of Restart=always and
 * RestartSec=1s in packaging/systemd/titer.service, with the ends that are the administrator's taken as final:
 *
 *   titer ended by a signal (a crash, kill -9, the abort of a sandbox violation)  -> started again 1 s later
 *   titer exited with status 0 (titerctl drain, a SIGTERM sent to titer itself)  -> the supervisor exits 0
 *   titer exited with another status within START_WINDOW seconds of its start
 *     (a configuration or a listener refused at the start)                       -> reported once, exits with it
 *   titer exited with another status later                                       -> started again 1 s later
 *   SIGTERM or SIGINT to the supervisor (rcctl stop)  -> passed to every titer, waited for, the supervisor exits
 *   SIGHUP, SIGUSR1, SIGUSR2 to the supervisor (rcctl reload)  -> passed to the titer that serves
 *
 * A binary upgrade (SIGUSR2 or titerctl upgrade, titer.conf(5)) is made through the supervisor, as systemd's
 * MAINPID is on Linux: each titer gets a socket of its own (a unix datagram socketpair, TITER_SUPERVISOR=FD; not
 * SOCK_SEQPACKET, whose socketpair joins two messages in one read on FreeBSD 15.0). The titer that
 * serves sends its listening sockets and the other descriptors it hands over (SCM_RIGHTS, messages 'F'), then 'U'
 * with the variables TITER_NEXT_ID, TITER_ROOT and TITER_SESSIONS (no other is taken); the supervisor starts TITER_BIN
 * with them, the descriptors as TITER_FDS and the last one as TITER_READY, and answers 'P' with the pid (or 'X' with
 * errno). The binary is always TITER_BIN: the titer asking chooses nothing else. 'H' says the new titer serves: it
 * becomes the titer supervised, and the end of the one before, which drains, is only waited for. 'K' says the new
 * one failed: it is waited for a second when it is ending already, else killed, and its status answered ('S').
 * On FreeBSD this is also how a titer in capability mode, which may not start a program, is upgraded.
 *
 * Usage: titer-supervise [--syslog TAG] [TITER-ARGUMENTS...]; titer is TITER_BIN (fixed at the build), started with
 * the arguments given, so that the flags of the rc.d script are titer's own. The messages go to stderr (sent to syslog
 * by rc.subr(8) on OpenBSD), as titer's own stderr is. With --syslog TAG (the rc(8) script on FreeBSD) titer's stdout
 * and stderr come to the supervisor through a pipe, and these lines and the supervisor's own messages are sent to
 * syslog as datagrams of their own (facility daemon, severity err, TAG[pid of the supervisor]), each with sendto(2) to
 * SYSLOG_PATH and no connected socket; at its end the supervisor reads the pipe to its end (2 s at most) before it
 * exits. FreeBSD drops what a connected unix datagram socket still queues when it closes while the receiver's own queue
 * is not empty (uipc_usrreq.c, unp_disconnect): daemon(8)'s syslog(3) lost titer's last lines, the reason of a
 * refused start, about one start in three on 15.2. titer-supervise --syslog TAG --stdin LEVEL sends
 * the lines of its standard input the same way (LEVEL err or warning) and exits at its end: the rc script's own
 * messages. Linked only against libc. On OpenBSD it
 * runs under pledge(2) "stdio proc exec recvfd" and unveil(2) of TITER_BIN alone (execute); titer's own sandbox is not
 * changed (the pledge leaves titer's promises unset: execpromises NULL). It reads no configuration.
 */
/*
 * On FreeBSD the supervisor runs in capability mode (capsicum(4)) after its set-up. Capability mode is kept across
 * execve(2) and by every child, so a titer started by a process in it could neither load its libraries nor read its
 * configuration: the titers are started by a launcher, a process made with pdfork(2) before cap_enter(2), which stays
 * out of capability mode and does nothing else than this: it starts TITER_BIN (execve(2) by its path, the file a
 * `pkg upgrade` put there, never one opened before) with the variables it checks again itself (TITER_NEXT_ID,
 * TITER_ROOT, TITER_SESSIONS) and the descriptors the supervisor passes, and answers with the pid and the process
 * descriptor (pdfork(2), PD_DAEMON: a titer outlives a supervisor that ends, as elsewhere; PD_NOWAITPID: the close of
 * the supervisor's descriptor reaps an ended titer, which the launcher never waits for); and it reads titer's output
 * and the supervisor's own messages ('L') and sends them to syslog with sendto(2), which capability mode refuses. The
 * supervisor keeps the process descriptors (rights CAP_PDKILL and CAP_EVENT alone), passes the signals with pdkill(2)
 * and learns of the ends from a kqueue (EVFILT_PROCDESC), with no wait(2); the titers' messages ('F', 'U', 'H', 'K')
 * are read in capability mode. The descriptors at cap_enter are stdin, stdout and stderr, the socket to the launcher,
 * the kqueue and the launcher's process descriptor. The launcher ends when the supervisor ends (its process descriptor closes).
 */
#if defined(__linux__)
#define _GNU_SOURCE                     /* ppoll; OpenBSD and FreeBSD show it (and pledge, unveil) by default */
#endif
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <stdarg.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/procdesc.h>
#ifndef PD_NOWAITPID                    /* FreeBSD 14: the close of the last process descriptor reaps the process */
#define PD_NOWAITPID 0
#endif
#endif

#ifndef TITER_BIN
#define TITER_BIN "/usr/local/sbin/titer"
#endif
#define RESTART_SEC  1
#define START_WINDOW 3
#define MAX_FDS      1024               /* descriptors of one upgrade */
#define MAX_KIDS     8                  /* the titer that serves, a new one starting, the ones before draining */

#ifndef SYSLOG_PATH
#ifdef __FreeBSD__
#define SYSLOG_PATH "/var/run/log"
#else
#define SYSLOG_PATH "/dev/log"
#endif
#endif
#define LOG_ERR_PRI  (3 * 8 + 3)        /* facility daemon, severity err */
#define LOG_WARN_PRI (3 * 8 + 4)        /* severity warning */

extern char **environ;

enum { CUR, NEXT, OLD };
typedef struct {
    pid_t pid;                          /* 0: free */
    int ctl;                            /* the supervisor's end of the titer's socket; -1: closed */
    int role;
    struct timespec t0;
    bool ended;                         /* NEXT: ended before its upgrade was decided; st holds how */
    int st;
    int pd;                             /* FreeBSD: its process descriptor; -1 elsewhere */
} kid;

static kid kids[MAX_KIDS];
static volatile sig_atomic_t pend[32];
static int got[MAX_FDS], n_got;

static void on_signal(int sig)
{
    if (sig > 0 && sig < 32)
        pend[sig] = 1;
}

static kid *role_kid(int role)
{
    for (int i = 0; i < MAX_KIDS; i++)
        if (kids[i].pid && kids[i].role == role)
            return &kids[i];
    return NULL;
}

static void forget(kid *k)
{
    if (k->ctl >= 0)
        close(k->ctl);
    if (k->pd >= 0)
        close(k->pd);                   /* PD_DAEMON: closing it ends nothing; an ended titer is reaped */
    memset(k, 0, sizeof *k);
    k->ctl = -1;
    k->pd = -1;
}

/* a signal to a titer that runs: never to one whose end was taken (its pid may belong to another process now) */
static void kid_signal(kid *k, int sig)
{
    if (k->ended || k->pid <= 0)
        return;
#ifdef __FreeBSD__
    pdkill(k->pd, sig);
#else
    kill(k->pid, sig);
#endif
}

#ifdef __FreeBSD__
/* the end of the process of a process descriptor: true with its wait status; ms < 0 waits until it ends */
static bool pd_wait(int pd, long ms, int *st)
{
    int q = kqueue();
    if (q < 0)
        return false;
    struct kevent ev;
    EV_SET(&ev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
    struct timespec ts = { ms / 1000, (ms % 1000) * 1000000 };
    int n = kevent(q, &ev, 1, &ev, 1, ms < 0 ? NULL : &ts);
    close(q);
    if (n != 1 || (ev.flags & EV_ERROR) || !(ev.fflags & NOTE_EXIT))
        return false;
    *st = (int)ev.data;
    return true;
}
#endif

/* the end of a titer: true with its wait status; ms < 0 waits until it ends, else ms at most (by the clock: a sleep is
 * rounded up to the system's tick, 10 ms are 20 on OpenBSD) */
static bool kid_wait(kid *k, long ms, int *st)
{
#ifdef __FreeBSD__
    return pd_wait(k->pd, ms, st);
#else
    if (ms < 0) {
        while (waitpid(k->pid, st, 0) < 0)
            if (errno != EINTR)
                return false;
        return true;
    }
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (long el = 0; el < ms;) {
        if (waitpid(k->pid, st, WNOHANG) == k->pid)
            return true;
        nanosleep(&(struct timespec){ .tv_nsec = 10000000 }, NULL);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        el = (long)(t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    }
    return false;
#endif
}

static void drop_got(void)
{
    for (int i = 0; i < n_got; i++)
        close(got[i]);
    n_got = 0;
}

static bool allowed_var(const char *v)
{
    static const char *const ok[] = { "TITER_NEXT_ID=", "TITER_ROOT=", "TITER_SESSIONS=" };
    for (size_t i = 0; i < sizeof ok / sizeof ok[0]; i++)
        if (!strncmp(v, ok[i], strlen(ok[i])) && strlen(v) < 128 && !strchr(v, '\n'))
            return true;
    return false;
}

/* --syslog TAG: lines to syslog, one unconnected datagram each (sendto: nothing queued on a socket of the sender) */
static const char *log_tag;
static long log_pid;                    /* the supervisor's, also in the lines the launcher sends */
static int log_sock = -1, log_rd = -1, log_wr = -1;
static struct sockaddr_un log_sa;
static char log_buf[1024];
static size_t log_len;
#ifdef __FreeBSD__
static int lch = -1;                    /* the supervisor's socket to the launcher; -1 in the launcher */
static int launcher_pd = -1, kq = -1;
static bool launcher_gone;
static unsigned seq;
#endif

/* The sends of one log_pump share a deadline (LOG_PUMP_MS): a syslogd that takes nothing does not hold the launcher
 * or the main loop longer than that per wake-up, whatever the number of lines read. The lines left over are dropped
 * and counted; the count goes to syslog in a line of its own before the next line it takes. */
#define LOG_PUMP_MS 100
static bool log_bounded;
static struct timespec log_until;
static unsigned long log_dropped;

static long ms_left(const struct timespec *end)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long)(end->tv_sec - t.tv_sec) * 1000 + (end->tv_nsec - t.tv_nsec) / 1000000;
}

/* 1 sent, 0 the queue still full at the deadline (a full syslogd: ENOBUFS, EAGAIN), -1 another error */
static int log_try(const char *line, size_t len, const struct timespec *end)
{
    for (;;) {
        if (sendto(log_sock, line, len, MSG_DONTWAIT, (struct sockaddr *)&log_sa, sizeof log_sa) >= 0)
            return 1;
        if (errno != ENOBUFS && errno != EAGAIN && errno != EINTR)
            return -1;
        if (ms_left(end) <= 0)
            return 0;
        struct timespec ms = { 0, 1000000 };
        nanosleep(&ms, NULL);
    }
}

static void log_send(int pri, const char *msg, size_t n)
{
    char line[1200];
    int h = snprintf(line, sizeof line, "<%d>%s[%ld]: ", pri, log_tag, log_pid);
    if (h < 0 || (size_t)h >= sizeof line)
        return;
    if (n > sizeof line - (size_t)h)
        n = sizeof line - (size_t)h;
    memcpy(line + h, msg, n);
    /* a full syslogd queue: tried again until the pump's deadline, or for 200 ms when no pump sends (the
     * supervisor's own lines, --stdin), then on stderr; without syslogd the line goes to stderr */
    struct timespec end;
    if (log_bounded) {
        end = log_until;
        if (ms_left(&end) <= 0) {
            log_dropped++;
            return;
        }
    } else {
        clock_gettime(CLOCK_MONOTONIC, &end);
        end.tv_nsec += 200000000L;
        if (end.tv_nsec >= 1000000000L) {
            end.tv_sec++;
            end.tv_nsec -= 1000000000L;
        }
    }
    if (log_dropped) {
        char d[200];
        int dn = snprintf(d, sizeof d, "<%d>%s[%ld]: titer-supervise: %lu line(s) of titer's output dropped: syslog "
                          "did not take them in time", LOG_ERR_PRI, log_tag, log_pid, log_dropped);
        if (dn > 0 && (size_t)dn < sizeof d && log_try(d, (size_t)dn, &end) == 1)
            log_dropped = 0;
    }
    int r = log_try(line, (size_t)h + n, &end);
    if (r == 1)
        return;
    if (r == 0 && log_bounded) {
        log_dropped++;
        return;
    }
    fprintf(stderr, "%.*s\n", (int)n, msg);
}

/* the supervisor's own messages */
static void say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *fmt, ...)
{
    char m[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(m, sizeof m, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    if ((size_t)n >= sizeof m)
        n = (int)sizeof m - 1;
    if (log_tag) {
#ifdef __FreeBSD__
        if (lch >= 0 && !launcher_gone) {   /* the launcher sends it: capability mode refuses sendto(2) */
            char l[1 + sizeof m];
            l[0] = 'L';
            memcpy(l + 1, m, (size_t)n);
            if (send(lch, l, 1 + (size_t)n, 0) == 1 + n)
                return;
        }
#endif
        log_send(LOG_ERR_PRI, m, (size_t)n);
    } else
        fprintf(stderr, "%s\n", m);
}

/* what came through the pipe: each whole line sent; a line longer than the buffer in parts; at eof the rest */
static void log_lines(int pri, bool eof)
{
    size_t at = 0;
    for (size_t i = 0; i < log_len; i++)
        if (log_buf[i] == '\n') {
            if (i > at)
                log_send(pri, log_buf + at, i - at);
            at = i + 1;
        }
    if (at == 0 && log_len == sizeof log_buf) {
        log_send(pri, log_buf, log_len);
        at = log_len;
    }
    if (eof && at < log_len) {
        log_send(pri, log_buf + at, log_len - at);
        at = log_len;
    }
    memmove(log_buf, log_buf + at, log_len - at);
    log_len -= at;
}

/* one read of the pipe (a buffer at most: a writer that never stops does not hold the caller, which serves its
 * requests and comes back at the next wake-up; the rest waits in the pipe); false at its end */
static bool log_pump(int fd, int pri, bool bounded)
{
    for (;;) {
        ssize_t r = read(fd, log_buf + log_len, sizeof log_buf - log_len);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0 && errno == EAGAIN)
            return true;
        log_bounded = bounded;          /* the sends of this read: LOG_PUMP_MS in all */
        clock_gettime(CLOCK_MONOTONIC, &log_until);
        log_until.tv_nsec += LOG_PUMP_MS * 1000000L;
        if (log_until.tv_nsec >= 1000000000L) {
            log_until.tv_sec++;
            log_until.tv_nsec -= 1000000000L;
        }
        if (r > 0)
            log_len += (size_t)r;
        log_lines(pri, r <= 0);
        log_bounded = false;
        return r > 0;
    }
}

/* the last lines of titer (the reason of a refused start) read to the pipe's end: the titers have ended, a process of
 * theirs that still holds it is waited for 2 s at most */
static void log_drain(void)
{
    if (log_wr >= 0)
        close(log_wr);
    log_wr = -1;
    struct timespec end, t;
    clock_gettime(CLOCK_MONOTONIC, &end);
    end.tv_sec += 2;
    for (;;) {
        if (!log_pump(log_rd, LOG_ERR_PRI, true))
            break;
        clock_gettime(CLOCK_MONOTONIC, &t);
        long left = (long)(end.tv_sec - t.tv_sec) * 1000 + (end.tv_nsec - t.tv_nsec) / 1000000;
        if (left <= 0)
            break;
        struct pollfd p = { log_rd, POLLIN, 0 };
        if (poll(&p, 1, (int)left) == 0)
            break;
    }
    log_lines(LOG_ERR_PRI, true);
}

static bool log_open(const char *tag)
{
    log_tag = tag;
    log_pid = (long)getpid();
    memset(&log_sa, 0, sizeof log_sa);
    log_sa.sun_family = AF_UNIX;
    const char *path = SYSLOG_PATH;
#ifdef SUP_LOG_FROM_ENV
    if (getenv("SUP_TEST_LOG"))         /* the unit test's socket */
        path = getenv("SUP_TEST_LOG");
#endif
    if (strlen(path) >= sizeof log_sa.sun_path)
        return false;
    memcpy(log_sa.sun_path, path, strlen(path) + 1);
    log_sock = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (log_sock < 0)
        return false;
    fcntl(log_sock, F_SETFD, FD_CLOEXEC);
    return true;
}

static char titer_bin_fixed[] = TITER_BIN;
static char *titer_bin = titer_bin_fixed;
static char **av;
static sigset_t g_old;

/* In the new process: TITER_BIN started with its socket to the supervisor (sup), the descriptors of an upgrade (got[],
 * the last its ready socket) and the variables of vars (NUL-separated), or none. The heap may be used before execve:
 * this process alone. */
static _Noreturn void run_titer(int sup, char *vars, size_t vars_len)
{
    static const int sigs[] = { SIGTERM, SIGINT, SIGHUP, SIGUSR1, SIGUSR2, SIGCHLD };
    struct sigaction dfl;
    memset(&dfl, 0, sizeof dfl);
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    for (size_t i = 0; i < sizeof sigs / sizeof sigs[0]; i++)
        sigaction(sigs[i], &dfl, NULL);
    fcntl(sup, F_SETFD, 0);
    if (log_wr >= 0 && (dup2(log_wr, STDOUT_FILENO) < 0 || dup2(log_wr, STDERR_FILENO) < 0))
        _exit(127);
    for (int i = 0; i < n_got; i++)
        fcntl(got[i], F_SETFD, 0);
    size_t ne = 0;
    while (environ[ne])
        ne++;
    char **env = calloc(ne + 9, sizeof *env);
    char *supv = malloc(32), *fds = malloc((size_t)n_got * 12 + 16), *rdy = malloc(32);
    if (!env || !supv || !fds || !rdy)
        _exit(127);
    size_t k2 = 0;
    for (size_t i = 0; i < ne; i++)  /* what titer-supervise got of these is not titer's */
        if (strncmp(environ[i], "TITER_", 6) || (strncmp(environ[i], "TITER_SUPERVISOR=", 17) &&
            strncmp(environ[i], "TITER_FDS=", 10) && strncmp(environ[i], "TITER_READY=", 12) &&
            strncmp(environ[i], "TITER_NEXT_ID=", 14) && strncmp(environ[i], "TITER_ROOT=", 11) &&
            strncmp(environ[i], "TITER_SESSIONS=", 15)))
            env[k2++] = environ[i];
    snprintf(supv, 32, "TITER_SUPERVISOR=%d", sup);
    env[k2++] = supv;
    if (n_got) {
        size_t at = (size_t)snprintf(fds, (size_t)n_got * 12 + 16, "TITER_FDS=");
        for (int i = 0; i + 1 < n_got; i++)
            at += (size_t)snprintf(fds + at, (size_t)n_got * 12 + 16 - at, "%s%d", i ? "," : "", got[i]);
        env[k2++] = fds;
        snprintf(rdy, 32, "TITER_READY=%d", got[n_got - 1]);
        env[k2++] = rdy;
        for (char *v = vars; v < vars + vars_len && k2 < ne + 7; v += strlen(v) + 1)
            if (*v)
                env[k2++] = v;
    }
    env[k2] = NULL;
    sigprocmask(SIG_SETMASK, &g_old, NULL);
    execve(titer_bin, av, env);
    int no = errno;
    fprintf(stderr, "titer-supervise: %s: %s\n", titer_bin, strerror(no));
    if (n_got) {                    /* the titer that asked reads the failure from the ready socket */
        char e[1 + sizeof(int)] = { 'E' };
        memcpy(e + 1, &no, sizeof no);
        ssize_t w = write(got[n_got - 1], e, sizeof e);
        (void)w;
    }
    _exit(127);
}

#ifdef __FreeBSD__
/* data and descriptors in one datagram */
static int send_fds(int fd, const void *d, size_t n, const int *fds, int nf)
{
    union {
        struct cmsghdr h;
        char b[CMSG_SPACE(64 * sizeof(int))];
    } cm;
    struct iovec iov = { (void *)(uintptr_t)d, n };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1 };
    if (nf > 0) {
        memset(&cm, 0, sizeof cm);
        m.msg_control = cm.b;
        m.msg_controllen = CMSG_SPACE((size_t)nf * sizeof(int));
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN((size_t)nf * sizeof(int));
        memcpy(CMSG_DATA(c), fds, (size_t)nf * sizeof(int));
    }
    ssize_t w;
    while ((w = sendmsg(fd, &m, 0)) < 0 && errno == EINTR)
        ;
    return w == (ssize_t)n ? 0 : -1;
}

/* one datagram and at most 64 descriptors (close-on-exec); its length, 0 for a cut one (its descriptors closed), or
 * -1 */
static ssize_t recv_fds(int fd, char *buf, size_t cap, int *fds, int *nf)
{
    union {
        struct cmsghdr h;
        char b[CMSG_SPACE(64 * sizeof(int))];
    } cm;
    struct iovec iov = { buf, cap };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cm.b, .msg_controllen = sizeof cm.b };
    ssize_t n;
    *nf = 0;
    while ((n = recvmsg(fd, &m, MSG_CMSG_CLOEXEC)) < 0 && errno == EINTR)
        ;
    if (n < 0)
        return -1;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
            int cnt = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
            for (int i = 0; i < cnt && *nf < 64; i++)
                memcpy(&fds[(*nf)++], CMSG_DATA(c) + (size_t)i * sizeof(int), sizeof(int));
        }
    if (m.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) {
        for (int i = 0; i < *nf; i++)
            close(fds[i]);
        *nf = 0;
        return 0;
    }
    return n;
}

/* The launcher: a request of the supervisor ('F' descriptors of an upgrade, 'S' a start, 'L' a line for syslog, 'Q'
 * the end); false at the end. 'S' carries a sequence number, the variables (checked again here: the supervisor in
 * capability mode is not trusted more than needed) and, as its one descriptor, the titer's socket; the answer is 'P'
 * with the number, the pid and the process descriptor, or 'X' with the number and errno. */
static bool launcher_msg(int fd)
{
    char buf[4096 + 8];
    int fds[64], nf;
    ssize_t n = recv_fds(fd, buf, sizeof buf - 1, fds, &nf);
    if (n < 0)
        return errno == EAGAIN;
    if (n == 0)
        return true;
    buf[n] = '\0';
    switch (buf[0]) {
    case 'F':
        for (int i = 0; i < nf; i++) {
            if (n_got < MAX_FDS)
                got[n_got++] = fds[i];
            else
                close(fds[i]);
        }
        return true;
    case 'S': {
        unsigned sq = 0;
        int e = 0, pd = -1;
        pid_t pid = -1;
        if (n < 1 + (ssize_t)sizeof sq || nf != 1)
            e = EINVAL;
        else
            memcpy(&sq, buf + 1, sizeof sq);
        for (const char *v = buf + 1 + sizeof sq; !e && v < buf + n; v += strlen(v) + 1)
            if (*v && !allowed_var(v))
                e = EPERM;
        if (!e) {
            pid = pdfork(&pd, PD_DAEMON | PD_CLOEXEC | PD_NOWAITPID);
            if (pid == 0)
                run_titer(fds[0], buf + 1 + sizeof sq, (size_t)n - 1 - sizeof sq);
            if (pid < 0)
                e = errno;
        }
        for (int i = 0; i < nf; i++)
            close(fds[i]);
        drop_got();
        char r[1 + sizeof sq + sizeof(int)];
        memcpy(r + 1, &sq, sizeof sq);
        if (e) {
            r[0] = 'X';
            memcpy(r + 1 + sizeof sq, &e, sizeof e);
            send_fds(fd, r, sizeof r, NULL, 0);
        } else {
            r[0] = 'P';
            int ip = (int)pid;
            memcpy(r + 1 + sizeof sq, &ip, sizeof ip);
            if (send_fds(fd, r, sizeof r, &pd, 1) != 0)
                pdkill(pd, SIGKILL);    /* never a titer the supervisor does not hold */
            close(pd);
        }
        return true;
    }
    case 'L':
        if (log_tag)
            log_send(LOG_ERR_PRI, buf + 1, (size_t)n - 1);
        else
            fprintf(stderr, "%s\n", buf + 1);
        break;
    case 'Q':
        for (int i = 0; i < nf; i++)
            close(fds[i]);
        return false;
    default:
        break;
    }
    for (int i = 0; i < nf; i++)
        close(fds[i]);
    return true;
}

static _Noreturn void launcher(int fd)
{
    lch = -1;
    for (;;) {
        struct pollfd p[2] = { { fd, POLLIN, 0 }, { log_rd, POLLIN, 0 } };
        nfds_t np = log_rd >= 0 ? 2 : 1;
        if (poll(p, np, -1) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        /* the request first: a pipe that is never empty does not hold up a start (the supervisor's 5 s) */
        if (p[0].revents & (POLLIN | POLLHUP | POLLERR) && !launcher_msg(fd))
            break;
        if (np == 2 && p[1].revents)
            log_pump(log_rd, LOG_ERR_PRI, true);
    }
    if (log_rd >= 0)
        log_drain();
    _exit(0);
}

/* A titer started by the launcher: the descriptors of the upgrade in datagrams of 64, then 'S'; the answer waited for
 * 5 s at most (a launcher that does not answer is taken as ended, and killed). The pid and the process descriptor,
 * limited to pdkill(2) and kqueue(2), or -1 with errno. */
static int launch(int sup, char *vars, size_t vars_len, pid_t *pid, int *pd)
{
    if (launcher_gone) {
        errno = EPIPE;
        return -1;
    }
    for (int i = 0; i < n_got; i += 64)
        if (send_fds(lch, "F", 1, got + i, n_got - i < 64 ? n_got - i : 64) != 0)
            return -1;
    char m[1 + sizeof seq + 4096];
    if (vars_len > 4096) {
        errno = EINVAL;
        return -1;
    }
    unsigned sq = ++seq;
    m[0] = 'S';
    memcpy(m + 1, &sq, sizeof sq);
    if (vars_len)
        memcpy(m + 1 + sizeof sq, vars, vars_len);
    if (send_fds(lch, m, 1 + sizeof sq + vars_len, &sup, 1) != 0)
        return -1;
    struct timespec end, t;
    clock_gettime(CLOCK_MONOTONIC, &end);
    end.tv_sec += 5;
    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &t);
        long left = (long)(end.tv_sec - t.tv_sec) * 1000 + (end.tv_nsec - t.tv_nsec) / 1000000;
        struct pollfd p = { lch, POLLIN, 0 };
        if (left <= 0 || poll(&p, 1, (int)left) == 0) {
            launcher_gone = true;
            pdkill(launcher_pd, SIGKILL);
            errno = ETIMEDOUT;
            return -1;
        }
        char r[64];
        int fds[64], nf;
        ssize_t n = recv_fds(lch, r, sizeof r, fds, &nf);
        if (n < 0 && errno != EINTR && errno != EAGAIN)
            return -1;
        unsigned rs = 0;
        int v = 0;
        bool mine = n == (ssize_t)(1 + sizeof rs + sizeof v);
        if (mine) {
            memcpy(&rs, r + 1, sizeof rs);
            memcpy(&v, r + 1 + sizeof rs, sizeof v);
            mine = rs == sq && ((r[0] == 'P' && nf == 1) || (r[0] == 'X' && nf == 0));
        }
        if (!mine) {                    /* an answer to a request given up: its titer is not kept */
            for (int i = 0; i < nf; i++) {
                if (n > 0 && r[0] == 'P')
                    pdkill(fds[i], SIGKILL);
                close(fds[i]);
            }
            continue;
        }
        if (r[0] == 'X') {
            errno = v;
            return -1;
        }
        cap_rights_t rights;
        cap_rights_init(&rights, CAP_PDKILL, CAP_EVENT);
        if (cap_rights_limit(fds[0], &rights) != 0) {
            int e = errno;
            pdkill(fds[0], SIGKILL);
            close(fds[0]);
            errno = e;
            return -1;
        }
        *pid = (pid_t)v;
        *pd = fds[0];
        return 0;
    }
}

/* Set-up of the sandbox: the launcher made, the supervisor's end of titer's output closed (the launcher reads it), the
 * kqueue made, then capability mode. */
static int sandbox(void)
{
    int lp[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, lp) != 0)
        return -1;
    pid_t l = pdfork(&launcher_pd, PD_CLOEXEC | PD_NOWAITPID);
    if (l < 0)
        return -1;
    if (l == 0) {
        close(lp[0]);
        launcher(lp[1]);
    }
    close(lp[1]);
    lch = lp[0];
    if (log_rd >= 0)
        close(log_rd);
    if (log_wr >= 0)
        close(log_wr);
    if (log_sock >= 0)
        close(log_sock);
    log_rd = log_wr = log_sock = -1;
    kq = kqueue();
    if (kq < 0)
        return -1;
    struct kevent ev;
    EV_SET(&ev, launcher_pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
    if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0)
        return -1;
    cap_rights_t r;
    if (cap_rights_limit(lch, cap_rights_init(&r, CAP_SEND, CAP_RECV, CAP_EVENT)) != 0 ||
        cap_rights_limit(kq, cap_rights_init(&r, CAP_KQUEUE, CAP_EVENT)) != 0 ||
        cap_rights_limit(launcher_pd, cap_rights_init(&r, CAP_PDKILL, CAP_EVENT)) != 0)
        return -1;
    return cap_enter();
}
#endif

/* A titer started: with the descriptors of an upgrade (got[], the last its ready socket) and the variables of vars
 * (NUL-separated), or none. The new kid's slot is returned, or NULL (errno set). */
static kid *spawn(int role, char *vars, size_t vars_len)
{
    kid *k = NULL;
    for (int i = 0; i < MAX_KIDS && !k; i++)
        if (!kids[i].pid)
            k = &kids[i];
    if (!k) {
        errno = EAGAIN;
        return NULL;
    }
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sp) != 0)
        return NULL;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    pid_t pid;
    int pd = -1;
#ifdef __FreeBSD__
    if (launch(sp[1], vars, vars_len, &pid, &pd) != 0)
        pid = -1;
    else {
        struct kevent ev;
        EV_SET(&ev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
        if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0) {
            int e = errno;
            pdkill(pd, SIGKILL);
            close(pd);
            errno = e;
            pid = -1;
        }
    }
#else
    pid = fork();
    if (pid == 0)
        run_titer(sp[1], vars, vars_len);
#endif
    if (pid < 0) {
        int e = errno;
        close(sp[0]);
        close(sp[1]);
        errno = e;
        return NULL;
    }
    close(sp[1]);
    k->pid = pid;
    k->ctl = sp[0];
    k->pd = pd;
    k->role = role;
    k->t0 = t0;
    k->ended = false;
    return k;
}

/* An answer to the titer that asked. Never waited for: a titer that sends and does not read (a full queue on its
 * side) gets no answer, and the supervisor goes on passing signals and following the other titers. */
static void answer(int fd, char tag, const void *d, size_t n)
{
    char b[1 + 16];
    b[0] = tag;
    memcpy(b + 1, d, n);
    ssize_t w = send(fd, b, 1 + n, MSG_DONTWAIT | MSG_NOSIGNAL);
    (void)w;
}

/* The new titer of a 'K': its end waited for a second when the titer asking saw it ending (not late), else killed;
 * its wait status and whether it had ended by itself answered. */
static void stop_next(kid *cur, bool late)
{
    kid *n = role_kid(NEXT);
    int st = 0;
    char gone = 0;
    if (n) {
        if (n->ended) {
            st = n->st;
            gone = 1;
        } else {
            gone = !late && kid_wait(n, 1000, &st);
            if (!gone) {
                kid_signal(n, SIGKILL);
                kid_wait(n, -1, &st);
            }
        }
        forget(n);
    }
    char r[sizeof st + 1];
    memcpy(r, &st, sizeof st);
    r[sizeof st] = n ? gone : 2;
    answer(cur->ctl, 'S', r, sizeof r);
}

/* A message of the titer that serves on its socket; false when it closed it. */
static bool from_titer(kid *k)
{
    char buf[4096];
    union {
        struct cmsghdr h;
        char b[CMSG_SPACE(64 * sizeof(int))];
    } cm;
    struct iovec iov = { buf, sizeof buf - 1 };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cm.b, .msg_controllen = sizeof cm.b };
    ssize_t n = recvmsg(k->ctl, &m, 0);
    if (n <= 0)
        return n < 0 && (errno == EINTR || errno == EAGAIN);
    int fds[64], nf = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
            int cnt = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
            for (int i = 0; i < cnt && nf < 64; i++)
                memcpy(&fds[nf++], CMSG_DATA(c) + (size_t)i * sizeof(int), sizeof(int));
        }
    for (int i = 0; i < nf; i++)
        fcntl(fds[i], F_SETFD, FD_CLOEXEC);
    bool serving = k->role == CUR;
    if (!serving || (m.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) {
        for (int i = 0; i < nf; i++)
            close(fds[i]);
        if (serving && buf[0] == 'U')
            answer(k->ctl, 'X', &(int){ EMSGSIZE }, sizeof(int));
        if (serving)                    /* another titer's message leaves the descriptors of the one serving */
            drop_got();
        return true;
    }
    switch (buf[0]) {
    case 'F':
        for (int i = 0; i < nf; i++) {
            if (n_got < MAX_FDS)
                got[n_got++] = fds[i];
            else
                close(fds[i]);
        }
        break;
    case 'U': {
        for (int i = 0; i < nf; i++)
            close(fds[i]);
        int e = 0;
        if (role_kid(NEXT))
            e = EBUSY;
        else if (n_got < 1 || n_got >= MAX_FDS)
            e = EINVAL;
        buf[n] = '\0';
        /* the variables, NUL-separated after the tag; one that is not allowed refuses the whole */
        size_t vl = (size_t)n - 1;
        for (const char *v = buf + 1; !e && v < buf + n; v += strlen(v) + 1)
            if (*v && !allowed_var(v))
                e = EPERM;
        kid *nk = e ? NULL : spawn(NEXT, buf + 1, vl);
        if (!e && !nk)
            e = errno;
        drop_got();
        if (e) {
            say("titer-supervise: upgrade of titer (pid %ld) refused: %s", (long)k->pid, strerror(e));
            answer(k->ctl, 'X', &e, sizeof e);
        } else {
            say("titer-supervise: upgrade: titer (pid %ld) starts %s (pid %ld)", (long)k->pid, TITER_BIN,
                    (long)nk->pid);
            answer(k->ctl, 'P', &nk->pid, sizeof nk->pid);
        }
        break;
    }
    case 'H': {
        kid *nk = role_kid(NEXT);
        if (nk && !nk->ended) {
            k->role = OLD;
            nk->role = CUR;
            say("titer-supervise: upgrade: titer (pid %ld) serves; titer (pid %ld) drains",
                    (long)nk->pid, (long)k->pid);
        }
        break;
    }
    case 'K':
        stop_next(k, n > 1 && buf[1]);
        break;
    default:
        for (int i = 0; i < nf; i++)
            close(fds[i]);
    }
    return true;
}

#if defined(__FreeBSD__) && defined(SUP_LOG_FROM_ENV)
/* The unit test's build (SUP_TEST_PROBE set): calls that capability mode refuses, tried after the set-up; the errno
 * of each (0: it went through) in a message of the supervisor */
static void probe(void)
{
    if (!getenv("SUP_TEST_PROBE"))
        return;
    int o = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC), oe = o < 0 ? errno : 0;
    if (o >= 0)
        close(o);
    int ke = kill(getppid(), 0) != 0 ? errno : 0;
    int c = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0), ce = c < 0 ? errno : 0;
    if (c >= 0 && connect(c, (struct sockaddr *)&log_sa, sizeof log_sa) != 0)
        ce = errno;
    if (c >= 0)
        close(c);
    say("titer-supervise: probe open %d kill %d connect %d", oe, ke, ce);
}
#endif

/* the next titer whose end has not been taken, with its wait status; NULL when none */
static kid *next_end(int *st)
{
#ifdef __FreeBSD__
    struct kevent ev;
    struct timespec zero = { 0, 0 };
    while (kevent(kq, NULL, 0, &ev, 1, &zero) == 1) {
        if ((int)ev.ident == launcher_pd) {
            launcher_gone = true;
            say("titer-supervise: the launcher has ended; no titer can be started");
            continue;
        }
        for (int i = 0; i < MAX_KIDS; i++)
            if (kids[i].pid && kids[i].pd == (int)ev.ident) {
                *st = (int)ev.data;
                return &kids[i];
            }
    }
#else
    pid_t pid;
    while ((pid = waitpid(-1, st, WNOHANG)) > 0)
        for (int i = 0; i < MAX_KIDS; i++)
            if (kids[i].pid == pid)
                return &kids[i];
#endif
    return NULL;
}

int main(int argc, char **argv)
{
    static const int sigs[] = { SIGTERM, SIGINT, SIGHUP, SIGUSR1, SIGUSR2, SIGCHLD };
    struct sigaction sa;
    sigset_t block;

    for (int i = 0; i < MAX_KIDS; i++)
        kids[i].ctl = kids[i].pd = -1;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigemptyset(&block);
    for (size_t i = 0; i < sizeof sigs / sizeof sigs[0]; i++)
        sigaddset(&block, sigs[i]);
    /* the signals wait outside ppoll: none is lost between a check and the wait, nor taken while a titer is made */
    sigprocmask(SIG_BLOCK, &block, &g_old);
    for (size_t i = 0; i < sizeof sigs / sizeof sigs[0]; i++)
        if (sigaction(sigs[i], &sa, NULL) != 0) {
            perror("titer-supervise: sigaction");
            return 1;
        }
#ifdef __OpenBSD__
    if (unveil(TITER_BIN, "x") != 0 || unveil(NULL, NULL) != 0) {
        perror("titer-supervise: unveil");
        return 1;
    }
    if (pledge("stdio proc exec recvfd", NULL) != 0) {
        perror("titer-supervise: pledge");
        return 1;
    }
#endif
    int a0 = 1;
#ifdef __OpenBSD__
    /* --syslog is the FreeBSD rc script's: rc.d's daemon_logger takes titer's output on OpenBSD, and the pledge and
     * unveil above allow no datagram to a syslog path: such a supervisor started no titer */
    if (argc >= 2 && !strcmp(argv[1], "--syslog")) {
        fprintf(stderr, "titer-supervise: --syslog is not used on OpenBSD (rc.d's daemon_logger takes titer's output)\n");
        return 2;
    }
#endif
    if (argc >= 3 && !strcmp(argv[1], "--syslog")) {
        if (!*argv[2] || strlen(argv[2]) > 64 || !log_open(argv[2])) {
            fprintf(stderr, "titer-supervise: --syslog %s: %s\n", argv[2], *argv[2] ? strerror(errno) : "no tag");
            return 1;
        }
        a0 = 3;
        if (argc == 5 && !strcmp(argv[3], "--stdin")) {     /* the lines of stdin, then the end */
            int pri = !strcmp(argv[4], "warning") ? LOG_WARN_PRI : LOG_ERR_PRI;
            while (log_pump(STDIN_FILENO, pri, false))
                ;
            return 0;
        }
        int lp[2];
        if (pipe(lp) != 0) {
            perror("titer-supervise: pipe");
            return 1;
        }
        log_rd = lp[0];
        log_wr = lp[1];
        fcntl(log_rd, F_SETFD, FD_CLOEXEC);
        fcntl(log_wr, F_SETFD, FD_CLOEXEC);
        fcntl(log_rd, F_SETFL, fcntl(log_rd, F_GETFL) | O_NONBLOCK);
    }
    /* titer's argv is a copy: the supervisor's own argv is what ps(1) and rc.subr(8) (pgrep -xf) see of it */
    av = calloc((size_t)(argc - a0) + 2, sizeof *av);
    if (!av) {
        perror("titer-supervise");
        return 1;
    }
#if defined(SUP_LOG_FROM_ENV) && !defined(__OpenBSD__)
    if (getenv("SUP_TEST_BIN"))         /* the unit test's binary, replaced between two starts */
        titer_bin = getenv("SUP_TEST_BIN");
#endif
    av[0] = titer_bin;
    for (int i = a0; i < argc; i++)
        av[i - a0 + 1] = argv[i];
#ifdef __FreeBSD__
    if (sandbox() != 0) {
        perror("titer-supervise: capability mode");
        return 1;
    }
#ifdef SUP_LOG_FROM_ENV
    probe();
#endif
#endif

    int rc = 0;
    bool stopping = false, final = false, restart_due = false;
    struct timespec restart_at = { 0, 0 };
    if (!spawn(CUR, NULL, 0)) {
        say("titer-supervise: fork: %s", strerror(errno));
        restart_due = true;
        clock_gettime(CLOCK_MONOTONIC, &restart_at);
        restart_at.tv_sec += RESTART_SEC;
    }
    for (;;) {
        /* the signals that came: passed on (the end ones to every titer, the others to the one that serves) */
        for (size_t i = 0; i < sizeof sigs / sizeof sigs[0]; i++) {
            int s = sigs[i];
            if (s == SIGCHLD || !pend[s])
                continue;
            pend[s] = 0;
            if (s == SIGTERM || s == SIGINT)
                stopping = true;
            for (int j = 0; j < MAX_KIDS; j++)
                if (kids[j].pid && !(kids[j].role == NEXT && kids[j].ended) &&
                    (s == SIGTERM || s == SIGINT || kids[j].role == CUR))
                    kid_signal(&kids[j], s);
        }
        pend[SIGCHLD] = 0;
        /* the titers that ended */
        int st;
        kid *k;
        while ((k = next_end(&st))) {
            pid_t pid = k->pid;
            if (k->role == NEXT) {          /* the titer that asked reads it and says 'K' */
                k->ended = true;
                k->st = st;
                if (k->ctl >= 0) {          /* nothing more is read from it: a late message acts on no pid */
                    close(k->ctl);
                    k->ctl = -1;
                }
                continue;
            }
            if (k->role == OLD) {
                /* with its status: a drain ends with 0, a crash while draining is told apart */
                if (WIFSIGNALED(st))
                    say("titer-supervise: titer (pid %ld) before the upgrade has ended by signal %d",
                            (long)pid, WTERMSIG(st));
                else
                    say("titer-supervise: titer (pid %ld) before the upgrade has ended with status %d",
                            (long)pid, WEXITSTATUS(st));
                forget(k);
                continue;
            }
            struct timespec t1;
            clock_gettime(CLOCK_MONOTONIC, &t1);
            long ran = (long)(t1.tv_sec - k->t0.tv_sec) * 1000 + (t1.tv_nsec - k->t0.tv_nsec) / 1000000;
            forget(k);
            kid *nk = role_kid(NEXT);       /* an upgrade not decided: its titer goes with the one that asked */
            if (nk) {
                int nst;                    /* its status is not the one that decides */
                if (!nk->ended) {
                    kid_signal(nk, SIGKILL);
                    kid_wait(nk, -1, &nst);
                }
                forget(nk);
            }
            if (stopping) {
                rc = WIFEXITED(st) ? WEXITSTATUS(st) : 0;
                final = true;
            } else if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
                rc = 0;
                final = true;
            } else if (WIFEXITED(st) && ran < START_WINDOW * 1000) {
                say("titer-supervise: titer (pid %ld) exited with status %d at its start; not started again",
                        (long)pid, WEXITSTATUS(st));
                rc = WEXITSTATUS(st);
                final = true;
            } else {
                if (WIFSIGNALED(st))
                    say("titer-supervise: titer (pid %ld) ended by signal %d; started again in 1 s",
                            (long)pid, WTERMSIG(st));
                else
                    say("titer-supervise: titer (pid %ld) exited with status %d; started again in 1 s",
                            (long)pid, WEXITSTATUS(st));
                restart_due = true;
                clock_gettime(CLOCK_MONOTONIC, &restart_at);
                restart_at.tv_sec += RESTART_SEC;
            }
        }
        bool any = false;
        for (int i = 0; i < MAX_KIDS; i++)
            any |= kids[i].pid != 0;
        if ((stopping || final) && !role_kid(CUR)) {
            if (!any)
                break;                      /* the ones before an upgrade, still draining, are waited for */
        }
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (restart_due && !stopping && !final && (now.tv_sec > restart_at.tv_sec ||
            (now.tv_sec == restart_at.tv_sec && now.tv_nsec >= restart_at.tv_nsec))) {
            restart_due = false;
            if (!spawn(CUR, NULL, 0)) {
                say("titer-supervise: fork: %s", strerror(errno));
#ifdef __FreeBSD__
                if (launcher_gone) {        /* nothing can start titer again: the end, for the service manager */
                    rc = 1;
                    final = true;
                    continue;
                }
#endif
                restart_due = true;
                restart_at = now;
                restart_at.tv_sec += RESTART_SEC;
            }
        }
        /* wait: a titer's message, a signal, or the next look at the restart */
        struct pollfd pf[MAX_KIDS + 2];
        kid *pk[MAX_KIDS];
        nfds_t np = 0;
        for (int i = 0; i < MAX_KIDS; i++)
            if (kids[i].pid && kids[i].ctl >= 0) {  /* every titer's socket, also of one starting or draining */
                pf[np].fd = kids[i].ctl;
                pf[np].events = POLLIN;
                pk[np++] = &kids[i];
            }
        struct timespec wait = { 0, 250000000 };
        if (restart_due) {                  /* the restart at its second, not up to a look later */
            long left = (long)(restart_at.tv_sec - now.tv_sec) * 1000000000L + (restart_at.tv_nsec - now.tv_nsec);
            if (left < 0)
                left = 0;
            if (left < 250000000L)
                wait.tv_nsec = left;
        }
        nfds_t nk = np;
        if (log_rd >= 0) {                  /* titer's output (the supervisor keeps the pipe's writing end) */
            pf[np].fd = log_rd;
            pf[np].events = POLLIN;
            np++;
        }
#ifdef __FreeBSD__
        pf[np].fd = kq;                     /* the ends of the titers and of the launcher */
        pf[np].events = POLLIN;
        np++;
#endif
        sigset_t open;
        sigemptyset(&open);
        int r = ppoll(pf, np, &wait, &open);
        if (r > 0)
            for (nfds_t i = 0; i < nk; i++)
                if (pf[i].revents && pk[i]->pid && !from_titer(pk[i])) {
                    close(pk[i]->ctl);       /* titer closed its end: it is ending */
                    pk[i]->ctl = -1;
                }
        /* the titers' messages first, then one read of their output: a pipe that is never empty does not hold up the
         * signals, the ends and the restarts of the loop */
        if (r > 0 && log_rd >= 0 && pf[nk].revents)
            log_pump(log_rd, LOG_ERR_PRI, true);
    }
#ifdef __FreeBSD__
    if (!launcher_gone) {               /* the launcher reads the pipe to its end and sends the rest, 3 s at most */
        int lst;
        if (send(lch, "Q", 1, 0) == 1)
            pd_wait(launcher_pd, 3000, &lst);
    }
#endif
    if (log_rd >= 0)
        log_drain();
    drop_got();
    free(av);
    return rc;
}
