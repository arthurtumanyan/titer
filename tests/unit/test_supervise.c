/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * titer-supervise (src/supervise/titer-supervise.c), built for the test with tests/unit/supervise-child.sh in
 * place of titer: a child ended by a signal is started again about 1 s later, a clean exit and a refusal at the
 * start are final (one start), a non-zero exit after the start window is started again, SIGHUP is passed to the
 * child, SIGTERM is passed and ends the supervisor without a new start; a child that floods the supervisor with
 * requests and never reads the answers does not hold it up (SIGHUP still reaches the child); a child
 * that ends with 0 while the upgrade it asked for is not decided ends the supervisor, its status not taken for the
 * killed new one's; the binary is the file at its path at each start (a replacement between two starts
 * runs, not on OpenBSD, where unveil(2) names the binary of the build). On FreeBSD the supervisor is in capability
 * mode after its set-up (procstat -s; an open by path, a kill(2) of another process and a connect(2) refused with
 * ECAPMODE) and the titer it starts is not. Runs on Linux, OpenBSD and FreeBSD.
 */
#if !defined(__OpenBSD__) && !defined(__FreeBSD__)    /* there it would hide pledge(2), unveil(2), usleep(3) */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#endif
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "t.h"

static const char *sup;
static char dir[] = "/tmp/titer-supervise-XXXXXX";

static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

static int lines(const char *name)
{
    char p[256];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "r");
    if (!f)
        return 0;
    int n = 0, c;
    while ((c = fgetc(f)) != EOF)
        n += c == '\n';
    fclose(f);
    return n;
}

static void reset(void)
{
    const char *names[] = { "starts", "signals", "ready", "version", "yes", "flooding", "go" };
    char p[256];
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        snprintf(p, sizeof p, "%s/%s", dir, names[i]);
        unlink(p);
    }
}

static pid_t start(const char *mode)
{
    reset();
    pid_t pid = fork();
    if (pid == 0) {
        execl(sup, sup, mode, dir, (char *)NULL);
        _exit(127);
    }
    return pid;
}

/* waits for the supervisor at most `limit` seconds; its exit status, or -1 (killed when it is still running) */
static int finish(pid_t pid, double limit)
{
    double end = now() + limit;
    int st;
    while (now() < end) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid)
            return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        usleep(20000);
    }
    kill(pid, SIGKILL);
    waitpid(pid, &st, 0);
    return -1;
}

/* the pid of the n-th start (from 1), or 0 */
static pid_t nth_start(int n)
{
    char p[256];
    snprintf(p, sizeof p, "%s/starts", dir);
    FILE *f = fopen(p, "r");
    long v = 0;
    for (int i = 0; f && i < n; i++)
        if (fscanf(f, "%ld", &v) != 1)
            v = 0;
    if (f)
        fclose(f);
    return (pid_t)v;
}

/* the children a supervisor that failed a check left: killed */
static void kill_starts(void)
{
    for (int i = 1; i <= lines("starts"); i++)
        if (nth_start(i) > 1)
            kill(nth_start(i), SIGKILL);
}

static int wait_lines(const char *name, int n, double limit)
{
    double end = now() + limit;
    while (now() < end && lines(name) < n)
        usleep(20000);
    return lines(name) >= n;
}

static volatile sig_atomic_t hups;

static void on_hup(int sig)
{
    (void)sig;
    hups++;
}

/* --syslog TAG: the datagrams that reached the test's socket (SUP_TEST_LOG, read without waiting), joined by '|' */
static int log_fd = -1;
static void log_read(char *all, size_t cap)
{
    char d[2048];
    size_t at = 0;
    ssize_t r;
    all[0] = 0;
    while ((r = recv(log_fd, d, sizeof d - 1, MSG_DONTWAIT)) > 0) {
        d[r] = 0;
        at += (size_t)snprintf(all + at, cap - at, "%s|", d);
        if (at >= cap)
            break;
    }
}

#ifdef __FreeBSD__
/* the datagrams read until one holds needle, limit seconds at most */
static int log_wait(char *all, size_t cap, const char *needle, double limit)
{
    char d[2048];
    size_t at = 0;
    double end = now() + limit;
    all[0] = 0;
    while (!strstr(all, needle) && now() < end) {
        ssize_t r = recv(log_fd, d, sizeof d - 1, MSG_DONTWAIT);
        if (r > 0) {
            d[r] = 0;
            at += (size_t)snprintf(all + at, cap - at, "%s|", d);
            if (at >= cap)
                break;
        } else {
            usleep(20000);
        }
    }
    return strstr(all, needle) != NULL;
}

/* 1 when procstat -s shows the process in capability mode (flag C), 0 when it does not, -1 unknown */
static int capmode(pid_t pid)
{
    char cmd[64], line[512];
    snprintf(cmd, sizeof cmd, "procstat -h -s %ld", (long)pid);
    FILE *f = popen(cmd, "r");
    if (!f)
        return -1;
    int r = -1;
    if (fgets(line, sizeof line, f)) {  /* PID COMM EUID RUID SVUID EGID RGID SVGID UMASK FLAGS GROUPS */
        char *tok = strtok(line, " \t\n");
        for (int i = 0; tok && i < 9; i++)
            tok = strtok(NULL, " \t\n");
        if (tok)
            r = strchr(tok, 'C') != NULL;
    }
    pclose(f);
    return r;
}
#endif

static pid_t start_log(const char *mode, int in)
{
    reset();
    pid_t pid = fork();
    if (pid == 0) {
        if (in >= 0) {
            dup2(in, 0);
            execl(sup, sup, "--syslog", "sup-test", "--stdin", mode, (char *)NULL);
        } else
            execl(sup, sup, "--syslog", "sup-test", mode, dir, (char *)NULL);
        _exit(127);
    }
    return pid;
}

/* finish() with the test's syslog socket read meanwhile (a full socket would hold up the supervisor's sendto) */
static int finish_reading(pid_t pid, double limit)
{
    char d[2048];
    double end = now() + limit;
    int st;
    while (now() < end) {
        while (recv(log_fd, d, sizeof d, MSG_DONTWAIT) > 0)
            ;
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid)
            return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        usleep(2000);
    }
    kill(pid, SIGKILL);
    waitpid(pid, &st, 0);
    return -1;
}

/* the supervisor of mode spew started with stderr on /dev/null (the lines a full socket sends there) */
static pid_t start_spew(void)
{
    int devnull = open("/dev/null", O_WRONLY);
    int err = dup(2);
    dup2(devnull, 2);
    pid_t p = start_log("spew", -1);
    dup2(err, 2);
    close(err);
    close(devnull);
    return p;
}

/* the flood of mode spew ended (it outlives a supervisor that did not start titer again) */
static void kill_yes(void)
{
    char p[256];
    snprintf(p, sizeof p, "%s/yes", dir);
    FILE *f = fopen(p, "r");
    int y = 0;
    if (f && fscanf(f, "%d", &y) == 1 && y > 1)
        kill(y, SIGKILL);
    if (f)
        fclose(f);
}

/* wait_lines("flooding") with the test's syslog socket read meanwhile */
static int wait_flooding(double limit)
{
    char d[2048];
    double end = now() + limit;
    while (now() < end && lines("flooding") < 1) {
        while (recv(log_fd, d, sizeof d, MSG_DONTWAIT) > 0)
            ;
        usleep(2000);
    }
    return lines("flooding") >= 1;
}

static void touch(const char *name)
{
    char p[256];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "w");
    if (f)
        fclose(f);
}

/* the child of mode flood (supervise-child.sh execs this program): 'K' requests on its TITER_SUPERVISOR socket
 * until the supervisor's queue is full, none of the answers read; then each SIGHUP that reaches it is a line */
static _Noreturn void flood(const char *d)
{
    const char *s = getenv("TITER_SUPERVISOR");
    int fd = s ? atoi(s) : -1, sent = 0;
    signal(SIGHUP, on_hup);
    /* 20000 requests, or until the supervisor has read none for 0.5 s (it waits on an answer) */
    for (int i = 0, full = 0; fd >= 0 && i < 20000 && full < 500; i++) {
        if (send(fd, "K", 1, MSG_DONTWAIT) == 1) {
            sent++;
            full = 0;
        } else if (errno == EAGAIN || errno == ENOBUFS) {
            full++;
            usleep(1000);
        } else {
            break;
        }
    }
    char p[256];
    snprintf(p, sizeof p, "%s/ready", d);
    FILE *f = fopen(p, "w");
    if (f) {
        fprintf(f, "%d\n", sent);
        fclose(f);
    }
    snprintf(p, sizeof p, "%s/signals", d);
    for (int seen = 0;;) {
        pause();
        for (; seen < hups; seen++)
            if ((f = fopen(p, "a"))) {
                fputs("hup\n", f);
                fclose(f);
            }
    }
}

/* the child of mode upexit: an upgrade asked for ('F' with a ready socket, 'U'), its 'P' read, the new titer's start
 * waited for, then the end with 0 before 'H' or 'K'; the new titer (TITER_READY set) waits until it is killed */
static _Noreturn void upexit(const char *d)
{
    if (getenv("TITER_READY"))
        for (;;)
            pause();
    snprintf(dir, sizeof dir, "%s", d);
    const char *s = getenv("TITER_SUPERVISOR");
    int fd = s ? atoi(s) : -1, rp[2];
    if (fd < 0 || socketpair(AF_UNIX, SOCK_DGRAM, 0, rp) != 0)
        _exit(98);
    union {
        struct cmsghdr h;
        char b[CMSG_SPACE(sizeof(int))];
    } cm;
    memset(&cm, 0, sizeof cm);
    char f = 'F';
    struct iovec iov = { &f, 1 };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cm.b, .msg_controllen = sizeof cm.b };
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &rp[1], sizeof(int));
    char a[64];
    struct pollfd pw = { fd, POLLIN, 0 };
    if (sendmsg(fd, &m, 0) != 1 || send(fd, "U", 1, 0) != 1 || poll(&pw, 1, 3000) != 1 ||
        recv(fd, a, sizeof a, 0) < 1 || a[0] != 'P' || !wait_lines("starts", 2, 3))
        _exit(97);
    _exit(0);
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "flood"))
        flood(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "upexit"))
        upexit(argv[2]);
    sup = SUP_BIN;                      /* the test build of the supervisor (Makefile) */
    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        return 1;
    }

    /* a child killed by SIGKILL is started again after about 1 s; its clean exit at the second start ends all */
    double t = now();
    pid_t p = start("crash");
    CHECK_EQ(finish(p, 5), 0);
    CHECK_EQ(lines("starts"), 2);
    CHECK(now() - t >= 0.9);

    /* a refusal at the start (status 3 at once): one start, the supervisor ends with the status */
    p = start("fail");
    CHECK_EQ(finish(p, 3), 3);
    CHECK_EQ(lines("starts"), 1);

    /* a clean exit (titerctl drain): one start, status 0 */
    p = start("clean");
    CHECK_EQ(finish(p, 3), 0);
    CHECK_EQ(lines("starts"), 1);

    /* a non-zero exit after the start window is started again */
    p = start("late");
    CHECK_EQ(finish(p, 9), 0);
    CHECK_EQ(lines("starts"), 2);

    /* SIGHUP reaches the child; SIGTERM reaches it and ends the supervisor without a new start */
    p = start("wait");
    CHECK(wait_lines("ready", 1, 3));
    kill(p, SIGHUP);
    CHECK(wait_lines("signals", 1, 3));
    kill(p, SIGTERM);
    CHECK_EQ(finish(p, 3), 0);
    CHECK_EQ(lines("signals"), 2);
    usleep(1200000);                    /* longer than the restart delay: no start follows */
    CHECK_EQ(lines("starts"), 1);

    /* a child that sends requests and reads no answer: the supervisor still passes SIGHUP to it and ends at SIGTERM
     * (a supervisor that waits for room for its answer holds both up) */
    char self[1024];
    snprintf(self, sizeof self, "SUP_TEST_SELF=%s", argv[0]);
    putenv(self);
    p = start("flood");
    CHECK(wait_lines("ready", 1, 25));
    kill(p, SIGHUP);
    CHECK(wait_lines("signals", 1, 3));
    kill(p, SIGTERM);
    int fr = finish(p, 3);
    CHECK_EQ(fr, 0);
    CHECK_EQ(lines("starts"), 1);
    char sp[256];
    snprintf(sp, sizeof sp, "%s/starts", dir);
    FILE *sf = fopen(sp, "r");
    int child = 0;
    if (fr != 0 && sf && fscanf(sf, "%d", &child) == 1 && child > 1)
        kill(child, SIGKILL);                   /* left by a supervisor that was held up */
    if (sf)
        fclose(sf);

    /* the titer that asked for an upgrade ends with 0 before it is decided: the new one is killed, and the end is
     * judged by the status of the one that served (0: final, one start each), not by the new one's SIGKILL */
    p = start("upexit");
    fr = finish(p, 4);
    CHECK_EQ(fr, 0);
    CHECK_EQ(lines("starts"), 2);
    if (fr != 0)
        kill_starts();

#ifndef __OpenBSD__
    /* the binary replaced by rename(2) between two starts, as a package upgrade does: the second start runs the new
     * file (a binary opened once and started from its descriptor would run the old one) */
    char script[PATH_MAX], bin[300], tmp[300], ver[300];
    CHECK(realpath("tests/unit/supervise-child.sh", script) != NULL);
    snprintf(bin, sizeof bin, "%s/bin", dir);
    snprintf(tmp, sizeof tmp, "%s/bin.new", dir);
    snprintf(ver, sizeof ver, "%s/version", dir);
    for (int v = 1; v <= 2; v++) {
        FILE *bf = fopen(tmp, "w");
        CHECK(bf != NULL);
        if (bf) {
            fprintf(bf, "#!/bin/sh\necho v%d >> \"$2/version\"\nexec /bin/sh %s \"$@\"\n", v, script);
            fclose(bf);
        }
        CHECK(chmod(tmp, 0755) == 0 && rename(tmp, bin) == 0);
        if (v == 1) {
            setenv("SUP_TEST_BIN", bin, 1);
            p = start("wait");
            CHECK(wait_lines("ready", 1, 3));
        }
    }
    char rdy[300];
    snprintf(rdy, sizeof rdy, "%s/ready", dir);
    unlink(rdy);
    pid_t first = nth_start(1);
    kill(first, SIGKILL);                       /* titer ended by a signal: started again 1 s later */
    CHECK(wait_lines("ready", 1, 4));
    /* the ended titer reaped, no zombie left (a process of the test's user: kill(2) finds it until it is reaped) */
    double reap_end = now() + 2;
    while (kill(first, 0) == 0 && now() < reap_end)
        usleep(20000);
    CHECK(kill(first, 0) != 0 && errno == ESRCH);
    kill(p, SIGTERM);
    CHECK_EQ(finish(p, 3), 0);
    char vs[64] = "";
    FILE *vf = fopen(ver, "r");
    size_t vn = vf ? fread(vs, 1, sizeof vs - 1, vf) : 0;
    vs[vn] = 0;
    if (vf)
        fclose(vf);
    CHECK(!strcmp(vs, "v1\nv2\n"));
    unsetenv("SUP_TEST_BIN");
    unlink(bin);
#endif

#ifndef __OpenBSD__
    /* --syslog TAG: titer's stdout and stderr and the supervisor's own message reach syslog as datagrams of their own
     * (facility daemon, severity err, the tag and the supervisor's pid), the last line without a newline too; read
     * after the supervisor has ended, so nothing of them was left to a socket that closed */
    struct sockaddr_un la = { .sun_family = AF_UNIX };
    char lp[sizeof la.sun_path], all[8192], want[256];
    snprintf(lp, sizeof lp, "%.*s/log", (int)sizeof lp - 5, dir);
    memcpy(la.sun_path, lp, sizeof lp);
    log_fd = socket(AF_UNIX, SOCK_DGRAM, 0);
    CHECK(log_fd >= 0 && bind(log_fd, (struct sockaddr *)&la, sizeof la) == 0);
    setenv("SUP_TEST_LOG", lp, 1);
    p = start_log("say", -1);
    CHECK_EQ(finish(p, 5), 3);
    CHECK_EQ(lines("starts"), 1);
    log_read(all, sizeof all);
    snprintf(want, sizeof want, "<27>sup-test[%ld]: out-line ", (long)p);
    CHECK(strstr(all, want) != NULL);
    snprintf(want, sizeof want, "<27>sup-test[%ld]: err-line ", (long)p);
    CHECK(strstr(all, want) != NULL);
    snprintf(want, sizeof want, "<27>sup-test[%ld]: last-without-newline|", (long)p);
    CHECK(strstr(all, want) != NULL);
    snprintf(want, sizeof want, "<27>sup-test[%ld]: titer-supervise: titer (pid ", (long)p);
    CHECK(strstr(all, want) != NULL && strstr(all, "exited with status 3 at its start; not started again|"));
    /* titer's stderr flooded by a child of its own that outlives it: the pipe is never empty, yet
     * the titer killed 4 s later is started again while the flood still runs (a pump that read the pipe until it
     * was empty held up the restart for as long as the flood ran; on FreeBSD the launcher, held up the same way,
     * missed the start's 5 s and was killed: the supervisor then ended with 1) */
    p = start_spew();
    CHECK(wait_flooding(12));
    touch("go");
    fr = finish_reading(p, 5);
    CHECK_EQ(fr, 0);
    CHECK_EQ(lines("starts"), 2);
    CHECK_EQ(lines("flooding"), 1);
    kill_yes();
    if (fr != 0)
        kill_starts();
    {
        double drain_end = now() + 3;           /* the datagrams of the flood that are still on their way */
        char d[2048];
        while (now() < drain_end) {
            if (recv(log_fd, d, sizeof d, MSG_DONTWAIT) <= 0) {
                usleep(50000);
                if (recv(log_fd, d, sizeof d, MSG_DONTWAIT) <= 0)
                    break;
            }
        }
    }

    /* the same flood with a syslog that takes nothing (a socket never read): the sends of one wake-up end after
     * LOG_PUMP_MS, the lines left over are dropped and counted, so the second start still happens while the flood
     * runs (a send retried for 200 ms per line, up to 512 lines a read, missed the start's 5 s on FreeBSD; a blocking
     * send held the supervisor on Linux); once the socket is read again the count arrives before the next line */
    {
        struct sockaddr_un fa = { .sun_family = AF_UNIX };
        char fp[sizeof fa.sun_path], got[8192];
        snprintf(fp, sizeof fp, "%.*s/full", (int)sizeof fp - 6, dir);
        memcpy(fa.sun_path, fp, sizeof fp);
        int full = socket(AF_UNIX, SOCK_DGRAM, 0);
        CHECK(full >= 0 && bind(full, (struct sockaddr *)&fa, sizeof fa) == 0);
        setenv("SUP_TEST_LOG", fp, 1);
        p = start_spew();
        CHECK(wait_lines("flooding", 1, 12));
        int keep = log_fd;
        log_fd = full;                          /* read from now on */
        char d[2048];
        /* The last line is sent after the simulated syslog has caught up with the flood. */
        struct pollfd ready = { full, POLLIN, 0 };
        int resumed = 0;
        size_t at = 0;
        got[0] = 0;
        double end = now() + 5;
        int st = 0;
        fr = -1;
        while (now() < end) {
            /* A final datagram may arrive between an empty receive and the supervisor's exit.
             * The socket is drained after the exit has been observed. */
            int exited = waitpid(p, &st, WNOHANG) == p;
            ssize_t r;
            while ((r = recv(full, d, sizeof d - 1, MSG_DONTWAIT)) > 0) {
                if (strstr((d[r] = 0, d), "dropped") || strstr(d, "after-flood")) {
                    at += (size_t)snprintf(got + at, sizeof got - at, "%s|", d);
                    if (at >= sizeof got)
                        at = sizeof got - 1;
                }
            }
            if (exited) {
                fr = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
                break;
            }
            if (poll(&ready, 1, resumed ? 2 : 50) == 0 && !resumed) {
                touch("go");
                resumed = 1;
            }
        }
        if (fr == -1 && waitpid(p, &st, WNOHANG) == 0) {
            kill(p, SIGKILL);
            waitpid(p, &st, 0);
        }
        log_fd = keep;
        CHECK_EQ(fr, 0);
        CHECK_EQ(lines("starts"), 2);
        CHECK_EQ(lines("flooding"), 1);
        /* the count, then the line it came before */
        char *dr = strstr(got, "titer-supervise: ");
        CHECK(dr != NULL && strstr(got, " line(s) of titer's output dropped: syslog did not take them in time|"));
        CHECK(dr != NULL && strstr(dr, "after-flood") != NULL);
        kill_yes();
        if (fr != 0)
            kill_starts();
        close(full);
        unlink(fp);
        setenv("SUP_TEST_LOG", lp, 1);
    }
#ifdef __FreeBSD__
    /* capability mode after the set-up: the calls it refuses fail with ECAPMODE in the supervisor (the test build's
     * probe: an open by path, a kill(2) of its parent, a connect(2) to the test's socket; through all three before),
     * procstat -s shows the flag C, and the titer started is not in capability mode (it could not start in it) */
    setenv("SUP_TEST_PROBE", "1", 1);
    p = start_log("wait", -1);
    CHECK(wait_lines("ready", 1, 3));
    char probe[128];
    snprintf(probe, sizeof probe, "probe open %d kill %d connect %d|", ECAPMODE, ECAPMODE, ECAPMODE);
    CHECK(log_wait(all, sizeof all, "probe ", 3));
    CHECK(strstr(all, probe) != NULL);
    if (!strstr(all, probe))
        fprintf(stderr, "log: %s\n", all);
    CHECK_EQ(capmode(p), 1);
    CHECK_EQ(capmode(nth_start(1)), 0);
    kill(p, SIGTERM);
    CHECK_EQ(finish(p, 3), 0);
    unsetenv("SUP_TEST_PROBE");
    log_read(all, sizeof all);
#endif
    /* --stdin LEVEL: the lines of its input, severity warning, and the end */
    int ip[2];
    CHECK(pipe(ip) == 0);
    fcntl(ip[1], F_SETFD, FD_CLOEXEC);          /* the writing end stays the test's alone: its close is the end */
    p = start_log("warning", ip[0]);
    close(ip[0]);
    CHECK(write(ip[1], "one\ntwo", 7) == 7);
    close(ip[1]);
    CHECK_EQ(finish(p, 3), 0);
    log_read(all, sizeof all);
    snprintf(want, sizeof want, "<28>sup-test[%ld]: one|<28>sup-test[%ld]: two|", (long)p, (long)p);
    CHECK(strstr(all, want) != NULL);
    close(log_fd);
    unlink(lp);
#else
    /* OpenBSD: --syslog is refused at the start with the reason (rc.d's daemon_logger takes titer's output; such a
     * supervisor started no titer before) */
    {
        char ep[512], eb[512] = "";
        reset();
        snprintf(ep, sizeof ep, "%.*s/syslog.err", (int)sizeof ep - 12, dir);
        pid_t q = fork();
        if (q == 0) {
            int e = open(ep, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            dup2(e, 2);
            execl(sup, sup, "--syslog", "sup-test", "say", dir, (char *)NULL);
            _exit(127);
        }
        int qs = 0;
        CHECK(waitpid(q, &qs, 0) == q && WIFEXITED(qs) && WEXITSTATUS(qs) == 2);
        FILE *ef = fopen(ep, "r");
        if (ef) {
            size_t n = fread(eb, 1, sizeof eb - 1, ef);
            eb[n] = 0;
            fclose(ef);
        }
        CHECK(strstr(eb, "--syslog is not used on OpenBSD") != NULL);
        (void)log_read, (void)finish_reading, (void)start_spew, (void)kill_yes, (void)touch, (void)wait_flooding;
        CHECK_EQ(lines("starts"), 0);
        unlink(ep);
    }
#endif

    reset();
    rmdir(dir);
    return T_DONE();
}
