/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The seccomp filter (src/seccomp.c). First the program itself, run by a small classic BPF
 * interpreter written here (independent of the kernel, so it can check other architectures'
 * builds under qemu-user): calls titer makes are allowed, dangerous ones refused, another
 * architecture's numbers and x32 refused, every jump stays inside the program. Then the kernel,
 * in child processes: a refused call stops the process with SIGSYS after naming the call on
 * stderr (also from another thread), threads and child processes start while clone with a namespace flag is refused,
 * ioctl works with the requests made for titer (FIONREAD, SIOCGIFINDEX, TCGETS, TCGETS2, TIOCGWINSZ) and stops the process
 * with any other (TIOCSTI), seccomp
 * log lets it through, seccomp no installs nothing, and the filter that came
 * with a binary upgrade is not added again unless the mode is stricter, and a failed install
 * (the kernel's limit on stacked filters) is an error with the reason (not under valgrind or
 * qemu-user, which have no seccomp). The refused call leaves an audit record of type 1326 in the
 * kernel log (skipped with a note where that log cannot show it).
 */
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <dirent.h>
#include <time.h>
#include <stdlib.h>
#include <net/if.h>
#include <grp.h>
#include <netdb.h>
#include <pwd.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#include <linux/audit.h>
#include <linux/seccomp.h>

#include "t.h"
#include "feature.h"
#include "seccomp.h"
#include "util.h"

/* sanitizer builds allow ptrace and personality (the same test as src/seccomp.c: gcc and clang macros) */
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define SANITIZED 1
#endif
#endif

/* only names every architecture has (aarch64 and riscv64 have no link or chown, 32-bit arm no mmap) */
#ifdef __NR_mmap2
#define NR_MMAP __NR_mmap2
#else
#define NR_MMAP __NR_mmap
#endif

/* runs prog on (nr, arch, arguments); returns the RET value, or 0xdead when the program is malformed */
static uint32_t run_args(const struct sock_filter *f, size_t n, uint32_t arch, uint32_t nr, uint64_t a0, uint64_t a1)
{
    struct seccomp_data d = { .nr = (int)nr, .arch = arch, .args = { a0, a1 } };
    uint32_t a = 0;
    for (size_t pc = 0; pc < n; pc++) {
        const struct sock_filter *i = &f[pc];
        switch (i->code) {
        case BPF_LD | BPF_W | BPF_ABS:
            if (i->k + 4 > sizeof d || i->k % 4)
                return 0xdead;
            memcpy(&a, (const char *)&d + i->k, 4);
            break;
        case BPF_JMP | BPF_JEQ | BPF_K:
            pc += a == i->k ? i->jt : i->jf;
            break;
        case BPF_JMP | BPF_JGE | BPF_K:
            pc += a >= i->k ? i->jt : i->jf;
            break;
        case BPF_JMP | BPF_JSET | BPF_K:
            pc += a & i->k ? i->jt : i->jf;
            break;
        case BPF_RET | BPF_K:
            return i->k;
        default:
            return 0xdead;
        }
    }
    return 0xdead;                                  /* fell off the end, or jumped past it */
}

static uint32_t run(const struct sock_filter *f, size_t n, uint32_t arch, uint32_t nr)
{
    return run_args(f, n, arch, nr, 0, 0);
}

static struct sock_filter f[512];
static size_t nf;

static uint32_t verdict(uint32_t nr) { return run(f, nf, seccomp_arch(), nr); }

/* clone with these flags (in the argument the architecture passes them in) */
static uint32_t clone_verdict(uint64_t flags)
{
#ifdef __s390__
    return run_args(f, nf, seccomp_arch(), __NR_clone, 0, flags);
#else
    return run_args(f, nf, seccomp_arch(), __NR_clone, flags, 0);
#endif
}

/* ioctl with this request */
static uint32_t ioctl_verdict(uint64_t req) { return run_args(f, nf, seccomp_arch(), __NR_ioctl, 0, req); }

/* filters already in place when the test starts: a container runtime or a build sandbox
 * (docker's default profile, systemd-nspawn) installs its own; titer's are counted on top */
static int base_filters;

static int filters_raw(void)
{
    FILE *s = fopen("/proc/self/status", "r");
    char line[256];
    int n = -1;
    while (s && fgets(line, sizeof line, s))
        if (!strncmp(line, "Seccomp_filters:", 16))
            n = atoi(line + 16);
    if (s)
        fclose(s);
    return n;
}

static int filters(void)
{
    int n = filters_raw();
    return n < 0 ? n : n - base_filters;
}

/* runs body in a child with stderr in a pipe; returns its wait status, the start of its stderr in out */
static pid_t child_pid;

static int child(int (*body)(void), char *out, size_t outlen)
{
    int p[2];
    if (pipe(p) != 0)
        return -1;
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        close(p[0]);
        dup2(p[1], 2);
        _exit(body());
    }
    child_pid = pid;
    close(p[1]);
    size_t n = 0;
    char rest[4096];
    for (ssize_t k; (k = n + 1 < outlen ? read(p[0], out + n, outlen - 1 - n) : read(p[0], rest, sizeof rest)) > 0;)
        n += n + 1 < outlen ? (size_t)k : 0;       /* the rest is read too, so the child never gets SIGPIPE */
    out[n] = '\0';
    close(p[0]);
    int st = -1;
    waitpid(pid, &st, 0);
    return st;
}

static char err[256];

static int count(const char *s, const char *needle)
{
    int n = 0;
    for (const char *p = s; (p = strstr(p, needle)); p++)
        n++;
    return n;
}

/* the kernel log through journalctl: 1 the line holding all of needles, 0 none, -1 not readable */
static int klog_has(const char *const *needles, size_t n)
{
    FILE *fp = popen("journalctl -k -q --no-pager -o cat --since=-5min 2>/dev/null", "r");
    if (!fp)
        return -1;
    char line[2048];
    int found = 0, lines = 0;
    while (fgets(line, sizeof line, fp)) {
        lines++;
        size_t i = 0;
        while (i < n && strstr(line, needles[i]))
            i++;
        found |= i == n;
    }
    return pclose(fp) != 0 || !lines ? -1 : found;
}

static bool auditd_running(void)
{
    DIR *d = opendir("/proc");
    bool yes = false;
    for (struct dirent *e; d && !yes && (e = readdir(d));) {
        char path[300], comm[32] = "";
        snprintf(path, sizeof path, "/proc/%s/comm", e->d_name);
        FILE *cf = e->d_name[0] >= '1' && e->d_name[0] <= '9' ? fopen(path, "r") : NULL;
        if (cf) {
            yes = fgets(comm, sizeof comm, cf) && strcmp(comm, "auditd\n") == 0;
            fclose(cf);
        }
    }
    if (d)
        closedir(d);
    return yes;
}

/* The audit record of a trapped call (titer.conf(5) seccomp): the filter is installed with
 * SECCOMP_FILTER_FLAG_LOG, so the kernel logs type 1326 with code 0x30000 (SECCOMP_RET_TRAP).
 * Not judged where the kernel log cannot show it: journal not readable, auditd takes the
 * records, trap missing from actions_logged, or kauditd's printk rate limit dropped lines. */
static void audit_record(pid_t pid, int nr)
{
    char spid[32], snr[32], logged[128] = "";
    snprintf(spid, sizeof spid, " pid=%d ", (int)pid);
    snprintf(snr, sizeof snr, " syscall=%d ", nr);
    const char *rec[] = { "type=1326", spid, snr, "code=0x30000" };
    const char *dropped[] = { "kauditd_printk_skb", "callbacks suppressed" };
    FILE *a = fopen("/proc/sys/kernel/seccomp/actions_logged", "r");
    if (a) {
        if (!fgets(logged, sizeof logged, a))
            logged[0] = '\0';
        fclose(a);
    }
    const char *why = !strstr(logged, "trap") ? "trap is not in /proc/sys/kernel/seccomp/actions_logged"
                    : auditd_running()        ? "auditd takes the audit records"
                    : klog_has(rec, 0) < 0    ? "the kernel log is not readable with journalctl -k" : NULL;
    int r = 0;
    struct timespec t0, now, pause = { 0, 100000000 };
    clock_gettime(CLOCK_MONOTONIC, &t0);
    do {                                            /* kauditd writes it asynchronously: up to 5 s */
        if (why || (r = klog_has(rec, 4)) == 1)
            break;
        nanosleep(&pause, NULL);
        clock_gettime(CLOCK_MONOTONIC, &now);
    } while (now.tv_sec - t0.tv_sec < 5);
    if (!why && r != 1 && klog_has(dropped, 2) == 1)
        why = "kauditd's printk rate limit dropped records";
    if (why) {
        fprintf(stderr, "%s: audit record of the trapped call not checked: %s\n", __FILE__, why);
        return;
    }
    CHECK(r == 1);
    if (r != 1)
        fprintf(stderr, "%s: no type=1326 record for pid %d, syscall %d in journalctl -k\n", __FILE__, (int)pid, nr);
}

/* valgrind runs the calls itself and has no seccomp: the kernel part is skipped under it */
static bool under_valgrind(void)
{
    FILE *m = fopen("/proc/self/maps", "r");
    char line[512];
    bool vg = false;
    while (m && !vg && fgets(line, sizeof line, m))
        vg = strstr(line, "vgpreload") != NULL;
    if (m)
        fclose(m);
    return vg;
}

static int refused(void)
{
    if (!seccomp_apply(SC_YES, false, err, sizeof err))
        return 10;
    if (getpid() <= 0 || filters() != 1)            /* allowed calls work, also reading /proc */
        return 11;
    syscall(__NR_unshare, 0);
    return 12;                                      /* not reached: SIGSYS */
}

static int logged(void)
{
    if (!seccomp_apply(SC_LOG, false, err, sizeof err))
        return 10;
    /* allowed and logged; an outer filter (base_filters) may refuse it with EPERM itself */
    long r = syscall(__NR_unshare, 0);
    return (r == 0 || (base_filters && errno == EPERM)) && filters() == 1 ? 0 : 11;
}

static int none(void)
{
    if (!seccomp_apply(SC_NO, false, err, sizeof err))
        return 10;
    return filters() == 0 && !getenv("TITER_SECCOMP") ? 0 : 11;
}

/* a binary upgrade: the new titer finds the old filter and TITER_SECCOMP */
static int upgraded(void)
{
    if (!seccomp_apply(SC_LOG, false, err, sizeof err) || filters() != 1)
        return 10;
    if (!seccomp_apply(SC_LOG, true, err, sizeof err) || filters() != 1)    /* same mode: kept */
        return 11;
    if (!seccomp_apply(SC_NO, true, err, sizeof err) || filters() != 1)     /* weaker: kept, warning */
        return 12;
    if (!seccomp_apply(SC_YES, true, err, sizeof err) || filters() != 2)    /* stricter: added */
        return 13;
    if (strncmp(getenv("TITER_SECCOMP"), "yes:", 4))
        return 14;
    if (!seccomp_apply(SC_YES, false, err, sizeof err) || filters() != 3)   /* not from an upgrade: added */
        return 15;
    syscall(__NR_unshare, 0);
    return 16;
}

/* a binary upgrade from a titer whose filter is another binary's (another version or build: another identity in
 * TITER_SECCOMP) is refused, since that filter stays and would end this process at a call it does not allow; the
 * same identity, and the mode alone that a titer before the identity sets, are taken */
static int other_filter(void)
{
    if (!seccomp_apply(SC_YES, false, err, sizeof err) || filters() != 1)
        return 10;
    const char *v = getenv("TITER_SECCOMP");
    if (!v || strncmp(v, "yes:", 4) || strlen(v) != 20 || strspn(v + 4, "0123456789abcdef") != 16)
        return 11;
    char mine[32], other[32];
    snprintf(mine, sizeof mine, "%s", v);
    if (!seccomp_apply(SC_YES, true, err, sizeof err) || filters() != 1)            /* the same binary: kept */
        return 12;
    snprintf(other, sizeof other, "yes:%016llx", strtoull(mine + 4, NULL, 16) ^ 1);
    setenv("TITER_SECCOMP", other, 1);
    err[0] = '\0';
    if (seccomp_apply(SC_YES, true, err, sizeof err) || !strstr(err, "is not this binary's") || filters() != 1)
        return 13;
    err[0] = '\0';
    if (seccomp_apply(SC_NO, true, err, sizeof err) || !strstr(err, "is not this binary's"))  /* weaker: refused too */
        return 14;
    setenv("TITER_SECCOMP", "yes", 1);              /* the form of a titer before the identity: taken as before */
    if (!seccomp_apply(SC_YES, true, err, sizeof err) || filters() != 1)
        return 15;
    return 0;
}

/* filters pile up until the kernel's limit (32768 instructions on a path): then the install
 * fails, with the reason, and titer does not claim a filter it does not have. The kernel counts its own
 * instructions: with net.core.bpf_jit_harden=2 the constants are blinded and about 80 filters fit, not 230 */
static int full(void)
{
    for (int i = 0; i < 1000; i++)
        if (!seccomp_apply(SC_YES, false, err, sizeof err))
            return i > (base_filters ? 10 : 40) && strstr(err, "seccomp: cannot install the system call filter: ") &&
                   !getenv("TITER_SECCOMP") ? 0 : 11;
    return 10;
}

static void *thread_body(void *arg) { return arg; }

/* a thread of titer's (thread_signals) makes a refused call: the line names it there too */
static void *refusing_thread(void *arg)
{
    thread_signals();
    syscall(__NR_unshare, 0);
    return arg;
}

static int refused_in_thread(void)
{
    if (!seccomp_apply(SC_YES, false, err, sizeof err))
        return 10;
    pthread_t th;
    if (pthread_create(&th, NULL, refusing_thread, NULL) != 0)
        return 11;
    pthread_join(th, NULL);
    return 12;                                      /* not reached: SIGSYS */
}

/* threads and a child process start under the filter (clone without CLONE_NEW* flags; the C
 * library falls back to it from clone3, which fails with ENOSYS); clone with CLONE_NEWUSER is
 * refused like unshare */
static int namespaces(void)
{
    if (!seccomp_apply(SC_YES, false, err, sizeof err))
        return 10;
    pthread_t th;
    if (pthread_create(&th, NULL, thread_body, NULL) != 0 || pthread_join(th, NULL) != 0)
        return 11;
    if (FEAT_upgrade) {                             /* fork and wait4 only for the binary upgrade */
        pid_t pid = fork();
        if (pid == 0)
            _exit(0);
        int st = -1;
        if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st))
            return 12;
    }
#ifdef __NR_clone3
    if (syscall(__NR_clone3, NULL, 0) != -1 || errno != ENOSYS)
        return 13;
#endif
    syscall(__NR_clone, (unsigned long)(CLONE_NEWUSER | SIGCHLD), 0, 0, 0, 0);
    return 14;                                      /* not reached: SIGSYS */
}

/* the requests made for titer work under the filter (the resolver's FIONREAD, if_nametoindex's
 * SIOCGIFINDEX, bash's TCGETS or newer glibc's TCGETS2 in tcgetattr(), musl's TIOCGWINSZ in isatty() and
 * stdout); TIOCSTI, which pushes input
 * into a terminal, stops the process */
static int ioctls(void)
{
    if (!seccomp_apply(SC_YES, false, err, sizeof err))
        return 10;
    int p[2], n = -1;
    if (pipe(p) != 0 || write(p[1], "abc", 3) != 3 || ioctl(p[0], FIONREAD, &n) != 0 || n != 3)
        return 11;
    struct termios t;
    if (if_nametoindex("lo") == 0 || ioctl(p[0], TCGETS, &t) != -1 || errno != ENOTTY)
        return 12;
    struct winsize ws;
    if (isatty(p[0]) || ioctl(p[0], TIOCGWINSZ, &ws) != -1 || errno != ENOTTY)
        return 15;
    if (tcgetattr(p[0], &t) != -1 || errno != ENOTTY)   /* TCGETS2 in newer glibc (2.44) */
        return 16;
    fputs("ioctls: the allowed requests worked\n", stderr);   /* the SIGSYS below is TIOCSTI's */
    char c = 'x';
    ioctl(p[0], TIOCSTI, &c);
    return 13;                                      /* not reached: SIGSYS */
}

/* the C library's lookups read and set extended attributes through systemd's nss-resolve (names) and nss-systemd
 * (users, groups): they tag their socket to systemd-resolved or systemd-userdbd with user.varlink (systemd 262).
 * Those calls fail with EOPNOTSUPP, which the modules take as "not supported" and stop trying, and titer goes on;
 * on another thread too. Where nsswitch.conf names the module and its daemon's socket exists, lookups through it
 * are made: _localdnsstub (systemd-resolved's own address, expected) and a name of .invalid (no network); a user
 * and a group no file holds */
static void *xattr_calls_thread(void *arg)
{
    int s = *(int *)arg;
    char v[16];
    long r = fgetxattr(s, "user.varlink", v, sizeof v) == -1 && errno == EOPNOTSUPP &&
             fsetxattr(s, "user.varlink", "x", 1, 0) == -1 && errno == EOPNOTSUPP;
    return (void *)r;
}

/* the database's line of nsswitch.conf names the module, and the daemon's socket exists */
static bool nss_module_here(const char *db, const char *module, const char *socket_path)
{
    FILE *fp = fopen("/etc/nsswitch.conf", "r");
    char line[512], word[64];
    bool named = false;
    snprintf(word, sizeof word, " %s", module);
    while (fp && fgets(line, sizeof line, fp))
        if (!strncmp(line, db, strlen(db)) && line[strlen(db)] == ':') {
            line[strcspn(line, "\n")] = ' ';
            for (char *p = line; (p = strstr(p, word)); p++)
                named |= p[strlen(word)] == ' ' || p[strlen(word)] == '\t';
        }
    if (fp)
        fclose(fp);
    return named && access(socket_path, F_OK) == 0;
}

static int xattrs(void)
{
    bool resolve = nss_module_here("hosts", "resolve", "/run/systemd/resolve/io.systemd.Resolve");
    bool userdb = nss_module_here("passwd", "systemd", "/run/systemd/userdb/io.systemd.Multiplexer");
    if (!seccomp_apply(SC_YES, false, err, sizeof err))
        return 10;
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    char v[16];
    if (s < 0)
        return 11;
    if (fgetxattr(s, "user.testxxx", v, sizeof v) != -1 || errno != EOPNOTSUPP ||
        fsetxattr(s, "user.testxxx", "x", 1, 0) != -1 || errno != EOPNOTSUPP ||
        getxattr("/proc/self/exe", "user.x", v, sizeof v) != -1 || errno != EOPNOTSUPP ||
        lgetxattr("/proc/self/exe", "user.x", v, sizeof v) != -1 || errno != EOPNOTSUPP ||
        setxattr("/proc/self/exe", "user.x", "x", 1, 0) != -1 || errno != EOPNOTSUPP ||
        lsetxattr("/proc/self/exe", "user.x", "x", 1, 0) != -1 || errno != EOPNOTSUPP)
        return 12;
    pthread_t th;
    void *ok = NULL;
    if (pthread_create(&th, NULL, xattr_calls_thread, &s) != 0 || pthread_join(th, &ok) != 0 || !ok)
        return 13;
    close(s);
    if (resolve) {
        struct addrinfo h = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM }, *res = NULL;
        for (int i = 0; i < 2; i++) {               /* the second after nss-resolve has its answer cached */
            if (getaddrinfo("_localdnsstub", "53", &h, &res) != 0 || !res)
                return 14;
            freeaddrinfo(res);
            res = NULL;
            if (getaddrinfo("titer-seccomp-test.invalid", "443", &h, &res) == 0)
                freeaddrinfo(res);
        }
        fputs("xattrs: _localdnsstub found and a .invalid name looked up through nss-resolve\n", stderr);
    } else
        fputs("xattrs: no nss-resolve here, the name lookups are not made\n", stderr);
    if (userdb) {
        for (int i = 0; i < 2; i++)
            if (getpwnam("titer-seccomp-test-user") || getgrgid(4000000007u))
                return 15;
        fputs("xattrs: an unknown user and group looked up through nss-systemd\n", stderr);
    } else
        fputs("xattrs: no nss-systemd here, the user and group lookups are not made\n", stderr);
    return 0;
}

/* TITER_SECCOMP without a filter (set by hand) does not stop titer from installing one */
static int spoofed(void)
{
    setenv("TITER_SECCOMP", "yes", 1);
    if (!seccomp_apply(SC_YES, true, err, sizeof err) || filters() != 1)
        return 10;
    return 0;
}

/* the clock call of the C library: clock_gettime64 on 32-bit targets with a 64-bit time_t */
#ifdef __NR_clock_gettime64
#define NR_CLOCK __NR_clock_gettime64
#else
#define NR_CLOCK __NR_clock_gettime
#endif

int main(void)
{
    /* proves: F-SECCOMP */
    base_filters = filters_raw() > 0 ? filters_raw() : 0;
    nf = seccomp_build(SC_YES, f, sizeof f / sizeof f[0]);
    CHECK(seccomp_arch() != 0);                     /* every architecture the tests run on has a filter */
    CHECK(nf > 50);
    CHECK_EQ(seccomp_build(SC_YES, f, nf - 1), 0);  /* too small: nothing */
    CHECK_EQ(seccomp_build(SC_YES, f, sizeof f / sizeof f[0]), nf);

    static const int allowed[] = {
        __NR_read, __NR_write, __NR_close, __NR_openat, __NR_epoll_ctl, __NR_epoll_pwait, __NR_accept4,
        __NR_connect, __NR_splice, __NR_setsockopt, __NR_futex, __NR_clone, __NR_exit_group, NR_MMAP,
        __NR_rt_sigreturn, __NR_getrandom, __NR_inotify_add_watch, __NR_eventfd2, __NR_pipe2, __NR_prctl,
        NR_CLOCK, __NR_sendmsg, __NR_recvfrom, __NR_mkdirat, __NR_unlinkat, __NR_capget,
        __NR_timerfd_create,                        /* nss-systemd, with timerfd_settime below */
    };
#ifdef __NR_timerfd_settime64
    CHECK_EQ(verdict(__NR_timerfd_settime64), SECCOMP_RET_ALLOW);
#endif
#ifdef __NR_timerfd_settime
    CHECK_EQ(verdict(__NR_timerfd_settime), SECCOMP_RET_ALLOW);
#endif
    /* musl's names of the 32-bit time calls: its fallback where the *_time64 forms fail with ENOSYS */
#ifdef __NR_clock_gettime32
    CHECK_EQ(verdict(__NR_clock_gettime32), SECCOMP_RET_ALLOW);
    CHECK_EQ(verdict(__NR_clock_nanosleep_time32), SECCOMP_RET_ALLOW);
    CHECK_EQ(verdict(__NR_gettimeofday_time32), SECCOMP_RET_ALLOW);
#endif
    for (size_t i = 0; i < sizeof allowed / sizeof allowed[0]; i++)
        if (verdict((uint32_t)allowed[i]) != SECCOMP_RET_ALLOW) {
            fprintf(stderr, "system call %d is refused\n", allowed[i]);
            CHECK(0);
        }
    static const int refused_calls[] = {
        __NR_mount, __NR_umount2, __NR_unshare, __NR_setns, __NR_setuid, __NR_setgid, __NR_setgroups,
        __NR_setresuid, __NR_capset, __NR_chroot, __NR_pivot_root, __NR_kexec_load, __NR_init_module,
        __NR_finit_module, __NR_delete_module, __NR_bpf, __NR_perf_event_open, __NR_keyctl, __NR_add_key,
        __NR_userfaultfd, __NR_process_vm_writev, __NR_open_by_handle_at, __NR_personality, __NR_reboot,
        __NR_swapon, __NR_io_uring_setup, __NR_fchownat,
        __NR_linkat, __NR_symlinkat, __NR_ptrace,
    };
    for (size_t i = 0; i < sizeof refused_calls / sizeof refused_calls[0]; i++) {
#ifdef SANITIZED
        if (refused_calls[i] == __NR_ptrace || refused_calls[i] == __NR_personality)   /* the sanitizers' */
            continue;
#endif
        if (verdict((uint32_t)refused_calls[i]) != SECCOMP_RET_TRAP) {
            fprintf(stderr, "system call %d is allowed\n", refused_calls[i]);
            CHECK(0);
        }
    }
    /* clone: threads and processes, not namespaces; clone3 (flags in memory) fails with ENOSYS */
    const uint64_t thread_flags = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM |
                                  CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;
    CHECK_EQ(clone_verdict(thread_flags), SECCOMP_RET_ALLOW);
    CHECK_EQ(clone_verdict(CLONE_CHILD_SETTID | CLONE_CHILD_CLEARTID | SIGCHLD), SECCOMP_RET_ALLOW);   /* fork */
    static const uint64_t ns_flags[] = { CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC, CLONE_NEWUSER,
                                         CLONE_NEWPID, CLONE_NEWNET };
    for (size_t i = 0; i < sizeof ns_flags / sizeof ns_flags[0]; i++) {
        CHECK_EQ(clone_verdict(ns_flags[i] | SIGCHLD), SECCOMP_RET_TRAP);
        CHECK_EQ(clone_verdict(ns_flags[i] | thread_flags), SECCOMP_RET_TRAP);
    }
#ifdef __NR_clone3
    CHECK_EQ(verdict(__NR_clone3), SECCOMP_RET_ERRNO | ENOSYS);
#endif
    /* reading and setting extended attributes fails with EOPNOTSUPP (user.varlink of systemd's nss-resolve and
     * nss-systemd) in modes yes and log, getxattrat and setxattrat (464, 463 past the architecture's base, taken
     * from io_uring_setup, 425) also where the headers lack them; listing and removing them stays refused */
    static const int xattr_get_set[] = {
        __NR_getxattr, __NR_lgetxattr, __NR_fgetxattr, __NR_setxattr, __NR_lsetxattr, __NR_fsetxattr,
        __NR_io_uring_setup - 425 + 464, __NR_io_uring_setup - 425 + 463,
    };
#ifdef __NR_getxattrat
    CHECK_EQ(__NR_getxattrat, __NR_io_uring_setup - 425 + 464);
    CHECK_EQ(__NR_setxattrat, __NR_io_uring_setup - 425 + 463);
#endif
    for (size_t i = 0; i < sizeof xattr_get_set / sizeof xattr_get_set[0]; i++)
        if (verdict((uint32_t)xattr_get_set[i]) != (SECCOMP_RET_ERRNO | EOPNOTSUPP)) {
            fprintf(stderr, "system call %d: verdict %#x, not EOPNOTSUPP\n", xattr_get_set[i],
                    verdict((uint32_t)xattr_get_set[i]));
            CHECK(0);
        }
    CHECK_EQ(verdict(__NR_listxattr), SECCOMP_RET_TRAP);
    CHECK_EQ(verdict(__NR_flistxattr), SECCOMP_RET_TRAP);
    CHECK_EQ(verdict(__NR_removexattr), SECCOMP_RET_TRAP);
    CHECK_EQ(verdict(__NR_fremovexattr), SECCOMP_RET_TRAP);
    /* ioctl: the C library's requests only */
    CHECK_EQ(ioctl_verdict(FIONREAD), SECCOMP_RET_ALLOW);
    CHECK_EQ(ioctl_verdict(SIOCGIFINDEX), SECCOMP_RET_ALLOW);
    CHECK_EQ(ioctl_verdict(TCGETS), SECCOMP_RET_ALLOW);             /* bash in a wrapper script */
    CHECK_EQ(ioctl_verdict(TIOCGPGRP), SECCOMP_RET_ALLOW);
    CHECK_EQ(ioctl_verdict(TIOCGWINSZ), SECCOMP_RET_ALLOW);         /* musl: isatty(), stdout */
    static const uint64_t refused_ioctls[] = { TIOCSTI, TCSETS, TIOCSWINSZ, TIOCSPGRP, FIONBIO, TIOCSCTTY, TIOCLINUX, TIOCSETD,
                                               SIOCSIFFLAGS, SIOCSIFADDR, SIOCADDRT, 0 };
    for (size_t i = 0; i < sizeof refused_ioctls / sizeof refused_ioctls[0]; i++)
        if (ioctl_verdict(refused_ioctls[i]) != SECCOMP_RET_TRAP) {
            fprintf(stderr, "ioctl %#llx is allowed\n", (unsigned long long)refused_ioctls[i]);
            CHECK(0);
        }
    CHECK_EQ(ioctl_verdict(FIONREAD + 1), SECCOMP_RET_TRAP);
    CHECK_EQ(run_args(f, nf, seccomp_arch(), __NR_read, 0, TIOCSTI), SECCOMP_RET_ALLOW);   /* only ioctl's request */
    CHECK_EQ(verdict(__NR_execve), FEAT_upgrade ? SECCOMP_RET_ALLOW : SECCOMP_RET_TRAP);
    CHECK_EQ(verdict(__NR_kill), FEAT_upgrade ? SECCOMP_RET_ALLOW : SECCOMP_RET_TRAP);
    CHECK_EQ(verdict(__NR_fchown), SECCOMP_RET_TRAP);
    CHECK_EQ(verdict(__NR_memfd_create), SECCOMP_RET_TRAP);
    CHECK_EQ(verdict(0xffffffffu), SECCOMP_RET_TRAP);
    CHECK_EQ(verdict(4096), SECCOMP_RET_TRAP);
    /* another architecture's numbers: refused even when the number is allowed here */
    uint32_t other = seccomp_arch() == AUDIT_ARCH_I386 ? AUDIT_ARCH_X86_64 : AUDIT_ARCH_I386;
    CHECK_EQ(run(f, nf, other, __NR_read), SECCOMP_RET_TRAP);
    CHECK_EQ(run(f, nf, 0, __NR_read), SECCOMP_RET_TRAP);
#ifdef __x86_64__
    CHECK_EQ(verdict(__X32_SYSCALL_BIT | __NR_read), SECCOMP_RET_TRAP);
    CHECK_EQ(verdict(__X32_SYSCALL_BIT + 0x10000u), SECCOMP_RET_TRAP);
#endif
    /* every number up to 1024 gets a verdict: no jump leaves the program */
    for (uint32_t nr = 0; nr < 1024; nr++) {
#ifdef __NR_clone3
        if (nr == __NR_clone3)
            continue;
#endif
        if (verdict(nr) == (SECCOMP_RET_ERRNO | EOPNOTSUPP)) {
            bool listed = false;
            for (size_t i = 0; i < sizeof xattr_get_set / sizeof xattr_get_set[0]; i++)
                listed |= (uint32_t)xattr_get_set[i] == nr;
            if (!listed) {
                fprintf(stderr, "system call %u: EOPNOTSUPP but not an xattr read or set\n", nr);
                CHECK(0);
            }
            continue;
        }
        if (verdict(nr) != SECCOMP_RET_ALLOW && verdict(nr) != SECCOMP_RET_TRAP) {
            fprintf(stderr, "system call %u: verdict %#x\n", nr, verdict(nr));
            CHECK(0);
        }
    }
    nf = seccomp_build(SC_LOG, f, sizeof f / sizeof f[0]);
    CHECK_EQ(verdict(__NR_mount), SECCOMP_RET_LOG);
    CHECK_EQ(verdict(__NR_read), SECCOMP_RET_ALLOW);
    CHECK_EQ(verdict(__NR_fgetxattr), SECCOMP_RET_ERRNO | EOPNOTSUPP);
    CHECK_EQ(verdict(__NR_listxattr), SECCOMP_RET_LOG);
    CHECK_EQ(clone_verdict(CLONE_NEWUSER | SIGCHLD), SECCOMP_RET_LOG);
    CHECK_EQ(clone_verdict(thread_flags), SECCOMP_RET_ALLOW);
    CHECK_EQ(ioctl_verdict(TIOCSTI), SECCOMP_RET_LOG);
    CHECK_EQ(ioctl_verdict(FIONREAD), SECCOMP_RET_ALLOW);
    CHECK_EQ(run(f, nf, other, __NR_read), SECCOMP_RET_LOG);

    /* the kernel */
    if (under_valgrind() || prctl(PR_GET_SECCOMP, 0L, 0L, 0L, 0L) < 0) {   /* qemu-user has none either */
        fprintf(stderr, "%s: no seccomp here (valgrind, qemu-user): the checks against the kernel are skipped\n",
                __FILE__);
        return T_DONE();
    }
    char out[1024], want[128];
    int st = child(refused, out, sizeof out);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS);
    snprintf(want, sizeof want, "titer: seccomp: system call %d is not allowed", __NR_unshare);
    CHECK(strstr(out, want) != NULL);
    CHECK(strstr(out, "filter in place (seccomp yes") != NULL);
    audit_record(child_pid, __NR_unshare);
    st = child(logged, out, sizeof out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    st = child(none, out, sizeof out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    st = child(upgraded, out, sizeof out);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS);
    CHECK(strstr(out, "seccomp no: the filter of the titer before the binary upgrade (seccomp log) stays") != NULL);
    CHECK_EQ(count(out, "stays until a restart"), 1);        /* only for the weaker mode, not the same one */
    st = child(other_filter, out, sizeof out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st))
        fprintf(stderr, "other_filter: status %d: %s", st, out);
    st = child(refused_in_thread, out, sizeof out);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS);
    snprintf(want, sizeof want, "titer: seccomp: system call %d is not allowed", __NR_unshare);
    CHECK(strstr(out, want) != NULL);
    st = child(namespaces, out, sizeof out);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS);
    snprintf(want, sizeof want, "titer: seccomp: system call %d is not allowed", __NR_clone);
    CHECK(strstr(out, want) != NULL);
    if (!WIFSIGNALED(st))
        fprintf(stderr, "namespaces: status %d: %s", st, out);
    st = child(ioctls, out, sizeof out);
    CHECK(WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS);
    snprintf(want, sizeof want, "titer: seccomp: system call %d is not allowed", __NR_ioctl);
    CHECK(strstr(out, want) != NULL);
    CHECK(strstr(out, "ioctls: the allowed requests worked") != NULL);
    if (!WIFSIGNALED(st))
        fprintf(stderr, "ioctls: status %d: %s", st, out);
    st = child(xattrs, out, sizeof out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st))
        fprintf(stderr, "xattrs: status %d: %s", st, out);
    else
        fputs(out, stderr);
    st = child(full, out, sizeof out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    /* with a filter from outside (a container) titer cannot tell it from its own old one: an upgrade
     * there keeps the hand-set mode, so the check needs a process without filters */
    if (base_filters) {
        fprintf(stderr, "%s: %d seccomp filter(s) from outside (container): TITER_SECCOMP set by hand not checked\n",
                __FILE__, base_filters);
        return T_DONE();
    }
    st = child(spoofed, out, sizeof out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st))
        fprintf(stderr, "%s", out);
    return T_DONE();
}
