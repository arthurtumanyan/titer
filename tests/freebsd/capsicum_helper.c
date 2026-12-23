/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The requests of the sandbox helper (src/capsicum.c) that titer's own calls never make, sent as a process in
 * capability mode could send them: O_EXEC with a truncation, control data of SOL_SOCKET (SCM_RIGHTS would name the
 * helper's descriptors), a datagram to a socket of the file system; a directory of the path swapped for a link to a
 * place the rules do not allow, by another process, while the helper opens it (the check and the open of a path by
 * name again); and a socket's name swapped for a link to a socket outside while the helper connects to it. Started
 * as root by tests/freebsd/test_capsicum.sh: capsicum_helper DIR OUTSIDE (DIR.x: a directory of "rx" alone, with the file
 * f of 6 bytes, mode 755; DIR.w: a directory of "w" alone, with the file f).
 * The security review of the helper (A-1, A-2, A-5, A-6, A-7): a mode with set-ID or sticky bits made, set or given
 * to a directory keeps only its permission bits, also through a directory or a file descriptor titer holds; such a
 * descriptor creates nothing and changes no mode itself, and a file's descriptor opens nothing again (O_EMPTY_PATH);
 * the system log's sockets are connected to, never bound; a request without the path it needs ends the channel; a
 * name of a "w" directory removed while the helper opens it is not made again.
 */
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "capsicum.h"
#include "log.h"

#ifndef O_EMPTY_PATH
#define O_EMPTY_PATH 0x02000000
#endif

static int fails;

static void ck(const char *what, int ok)
{
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    fails += !ok;
}

/* a sendmsg request as capwrap.c builds it: name length, control length, name, control, the data */
static int64_t send_req(int fd, const void *name, uint32_t nl, const void *ctl, uint32_t cl, const char *data)
{
    char b[1024];
    size_t dl = strlen(data);
    memcpy(b, &nl, 4);
    memcpy(b + 4, &cl, 4);
    memcpy(b + 8, name, nl);
    memcpy(b + 8 + nl, ctl, cl);
    memcpy(b + 8 + nl + cl, data, dl);
    return capsicum_call(OP_SENDMSG, 0, 0, NULL, NULL, b, 8 + nl + cl + dl, fd, NULL, 0, NULL, NULL);
}

int main(int argc, char **argv)
{
    if (argc != 3)
        return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *dir = argv[1], *outside = argv[2];
    char ro[512], f[512], sw[512], real[512], sp[512], of[512];
    snprintf(ro, sizeof ro, "%s.x", dir);
    snprintf(f, sizeof f, "%s.x/f", dir);
    snprintf(sw, sizeof sw, "%s/sw", dir);
    snprintf(real, sizeof real, "%s/real", dir);
    snprintf(sp, sizeof sp, "%s/sock", dir);
    snprintf(of, sizeof of, "%s/f", outside);
    /* the swapper: before capability mode, a process of its own (a path is renamed by name) */
    char lnk[512], tmp[512];
    snprintf(lnk, sizeof lnk, "%s/lnk", dir);
    snprintf(tmp, sizeof tmp, "%s/tmp", dir);
    /* ended by the pipe's end (capability mode has no kill(2) of another process), or with the test */
    int stop[2];
    if (pipe(stop) != 0)
        return perror("pipe"), 2;
    pid_t parent = getpid(), sp_pid = fork();
    if (sp_pid == 0) {
        char ch;
        close(stop[1]);
        fcntl(stop[0], F_SETFL, O_NONBLOCK);
        while (getppid() == parent && read(stop[0], &ch, 1) < 0 && errno == EAGAIN) {
            rename(sw, tmp);            /* sw: the real directory, then a link to outside, again and again */
            rename(lnk, sw);
            rename(sw, lnk);
            rename(tmp, sw);
        }
        _exit(0);
    }
    /* the socket swapped for a link to a socket outside: cs is the inside socket or that link, by turns */
    char cs[512], cslnk[512], cstmp[512], outs[512];
    snprintf(cs, sizeof cs, "%s/cs", dir);
    snprintf(cslnk, sizeof cslnk, "%s/cslnk", dir);
    snprintf(cstmp, sizeof cstmp, "%s/cstmp", dir);
    snprintf(outs, sizeof outs, "%s/out.sock", outside);
    int lin = socket(AF_UNIX, SOCK_STREAM, 0), lout = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un ua = { .sun_family = AF_UNIX };
    snprintf(ua.sun_path, sizeof ua.sun_path, "%s", cs);
    ua.sun_len = (uint8_t)SUN_LEN(&ua);
    struct sockaddr_un ub = { .sun_family = AF_UNIX };
    snprintf(ub.sun_path, sizeof ub.sun_path, "%s", outs);
    ub.sun_len = (uint8_t)SUN_LEN(&ub);
    unlink(cs);
    unlink(outs);
    unlink(cslnk);
    if (lin < 0 || lout < 0 || bind(lin, (struct sockaddr *)&ua, ua.sun_len) != 0 || listen(lin, 1024) != 0 ||
        bind(lout, (struct sockaddr *)&ub, ub.sun_len) != 0 || listen(lout, 1024) != 0 || symlink(outs, cslnk) != 0)
        return perror("unix listeners"), 2;
    fcntl(lin, F_SETFL, O_NONBLOCK);
    fcntl(lout, F_SETFL, O_NONBLOCK);
    /* a socket no one swaps: the connect the rules give must work */
    int lst = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un us_ = { .sun_family = AF_UNIX };
    snprintf(us_.sun_path, sizeof us_.sun_path, "%s/stable.sock", dir);
    us_.sun_len = (uint8_t)SUN_LEN(&us_);
    unlink(us_.sun_path);
    if (lst < 0 || bind(lst, (struct sockaddr *)&us_, us_.sun_len) != 0 || listen(lst, 8) != 0)
        return perror("stable listener"), 2;
    pid_t cs_pid = fork();
    if (cs_pid == 0) {
        char ch;
        close(stop[1]);
        fcntl(stop[0], F_SETFL, O_NONBLOCK);
        while (getppid() == parent && read(stop[0], &ch, 1) < 0 && errno == EAGAIN) {
            rename(cs, cstmp);
            rename(cslnk, cs);
            rename(cs, cslnk);
            rename(cstmp, cs);
        }
        _exit(0);
    }
    /* A-7: DIR.w/f removed and made again (mode 0644) by turns; the helper must never make it (mode 0601) */
    char wd[512], wf[512];
    snprintf(wd, sizeof wd, "%s.w", dir);
    snprintf(wf, sizeof wf, "%s.w/f", dir);
    pid_t rm_pid = fork();
    if (rm_pid == 0) {
        char ch;
        close(stop[1]);
        fcntl(stop[0], F_SETFL, O_NONBLOCK);
        while (getppid() == parent && read(stop[0], &ch, 1) < 0 && errno == EAGAIN) {
            unlink(wf);
            int x = open(wf, O_WRONLY | O_CREAT | O_EXCL, 0644);
            if (x >= 0)
                close(x);
        }
        _exit(0);
    }
    close(stop[0]);
    /* a socket of the file system to send to */
    int us = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct sockaddr_un un = { .sun_family = AF_UNIX };
    snprintf(un.sun_path, sizeof un.sun_path, "%s", sp);
    un.sun_len = (uint8_t)SUN_LEN(&un);
    unlink(sp);
    if (us < 0 || bind(us, (struct sockaddr *)&un, un.sun_len) != 0)
        return perror("bind"), 2;
    int u4 = socket(AF_INET, SOCK_DGRAM, 0), sp2[2];
    struct sockaddr_in any = { .sin_len = sizeof any, .sin_family = AF_INET };   /* IP_SENDSRCADDR wants INADDR_ANY */
    if (u4 < 0 || bind(u4, (struct sockaddr *)&any, sizeof any) != 0 || socketpair(AF_UNIX, SOCK_DGRAM, 0, sp2) != 0)
        return perror("socket"), 2;
    char err[256];
    /* directories held from before capability mode, as titer holds its logs' and state directories: one of a
     * "rwc" rule, one of an "rx" rule, one no rule names (the other tree) */
    int held_c = open(dir, O_RDONLY | O_DIRECTORY), held_r = open(ro, O_RDONLY | O_DIRECTORY),
        held_o = open(outside, O_RDONLY | O_DIRECTORY);
    if (held_c < 0 || held_r < 0 || held_o < 0)
        return perror("open"), 2;
    if (!capsicum_allow(dir, "rwc") || !capsicum_allow(ro, "rx") || !capsicum_allow(wd, "w") ||
        !capsicum_enter(err, sizeof err)) {
        fprintf(stderr, "capsicum: %s\n", err);
        kill(sp_pid, SIGKILL);
        return 2;
    }
    cap_rights_t hc, hr, ho;
    bool held_ok = cap_rights_get(held_c, &hc) == 0 && cap_rights_get(held_r, &hr) == 0 && cap_rights_get(held_o, &ho) == 0;
    ck("held directory of an \"rwc\" rule: lookups, removal and rename kept; nothing made or chmod through it",
       held_ok && cap_rights_is_set(&hc, CAP_LOOKUP, CAP_READ, CAP_UNLINKAT, CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET) &&
       !cap_rights_is_set(&hc, CAP_CREATE) && !cap_rights_is_set(&hc, CAP_MKDIRAT) && !cap_rights_is_set(&hc, CAP_FCHMOD));
    errno = 0;
    int sl = symlinkat("/etc/master.passwd", held_r, "planted");
    ck("held directory of an \"rx\" rule: lookups and reading only (no link, symlink, removal, bind or write; "
       "symlinkat(2) ENOTCAPABLE)",
       held_ok && cap_rights_is_set(&hr, CAP_LOOKUP, CAP_READ) && !cap_rights_is_set(&hr, CAP_SYMLINKAT) &&
       !cap_rights_is_set(&hr, CAP_LINKAT_TARGET) && !cap_rights_is_set(&hr, CAP_UNLINKAT) &&
       !cap_rights_is_set(&hr, CAP_BINDAT) && !cap_rights_is_set(&hr, CAP_WRITE) && sl < 0 && errno == ENOTCAPABLE);
    ck("held directory no rule names: lookups and stat alone (no reading of its entries)",
       held_ok && cap_rights_is_set(&ho, CAP_LOOKUP, CAP_FSTAT) && !cap_rights_is_set(&ho, CAP_READ) &&
       !cap_rights_is_set(&ho, CAP_UNLINKAT));
    int fd = -1;
    int64_t r = capsicum_call(OP_OPEN, O_RDONLY, 0, f, NULL, NULL, 0, -1, NULL, 0, NULL, &fd);
    ck("a file of an \"rx\" directory is opened for reading", r == 0 && fd >= 0);
    if (fd >= 0)
        close(fd);
    fd = -1;
    errno = 0;
    r = capsicum_call(OP_OPEN, O_EXEC | O_TRUNC, 0, f, NULL, NULL, 0, -1, NULL, 0, NULL, &fd);
    ck("O_EXEC with O_TRUNC in an \"rx\" directory is refused (no \"w\" there)", r < 0 && fd < 0);
    struct stat st;
    ck("... and the file keeps its content", capsicum_call(OP_STAT, 1, 0, f, NULL, NULL, 0, -1, &st, sizeof st, NULL,
                                                           NULL) == 0 && st.st_size == 6);

    /* the directories above a rule: O_PATH alone and lookups only (the walk of titer system's accepted plans) */
    char up[512];
    snprintf(up, sizeof up, "%s", dir);
    char *upsl = strrchr(up, '/');
    *upsl = '\0';
    int ufd = -1, d2 = -1, rf = -1;
    r = capsicum_call(OP_OPEN, O_PATH | O_NOFOLLOW, 0, up, NULL, NULL, 0, -1, NULL, 0, NULL, &ufd);
    ck("the directory above a rule is opened as the step of a walk (O_PATH | O_NOFOLLOW)", r == 0 && ufd >= 0);
    struct stat ust;
    ck("... for fstat(2)", ufd >= 0 && fstat(ufd, &ust) == 0 && S_ISDIR(ust.st_mode));
    char sub[600];
    snprintf(sub, sizeof sub, "%s/sw/f", upsl + 1);
    errno = 0;
    if (ufd >= 0)
        d2 = openat(ufd, upsl + 1, O_PATH | O_DIRECTORY | O_CLOEXEC);
    int e2 = errno;
    errno = 0;
    if (ufd >= 0)
        rf = openat(ufd, sub, O_RDONLY | O_CLOEXEC);
    printf("     through it: O_PATH %s, O_RDONLY %s\n", d2 < 0 ? strerror(e2) : "opened",
           rf < 0 ? strerror(errno) : "opened");
    ck("... and nothing is opened through it, not even with O_PATH (lookups go to the helper by name)",
       ufd >= 0 && d2 < 0 && e2 == ENOTCAPABLE && rf < 0 && errno == ENOTCAPABLE);
    fd = -1;
    r = capsicum_call(OP_OPEN, O_PATH | O_DIRECTORY | O_NOFOLLOW, 0, up, NULL, NULL, 0, -1, NULL, 0, NULL, &fd);
    ck("... but not with O_DIRECTORY (refused as before: the licence's walk goes on by name then)", r < 0 && fd < 0);
    fd = -1;
    r = capsicum_call(OP_OPEN, O_RDONLY | O_DIRECTORY, 0, up, NULL, NULL, 0, -1, NULL, 0, NULL, &fd);
    ck("the directory above a rule is not opened to be listed", r < 0 && fd < 0);
    fd = -1;
    r = capsicum_call(OP_OPEN, O_PATH | O_NOFOLLOW, 0, "/usr/share", NULL, NULL, 0, -1, NULL, 0, NULL, &fd);
    ck("a directory not above a rule is not opened, not even as the step of a walk", r < 0 && fd < 0);
    char miss[600];
    snprintf(miss, sizeof miss, "%s/titer-no-such-name", up);
    fd = -1;
    errno = 0;
    r = capsicum_call(OP_OPEN, O_PATH | O_NOFOLLOW, 0, miss, NULL, NULL, 0, -1, NULL, 0, NULL, &fd);
    ck("a name missing in a directory above a rule: ENOENT to the step of a walk", r < 0 && errno == ENOENT);
    errno = 0;
    r = capsicum_call(OP_OPEN, O_PATH | O_NOFOLLOW, 0, "/usr/share/titer-no-such-name", NULL, NULL, 0, -1, NULL, 0,
                      NULL, &fd);
    ck("... elsewhere EACCES, missing or not", r < 0 && errno == EACCES);
    fd = -1;
    r = capsicum_call(OP_OPEN, O_PATH | O_NOFOLLOW, 0, "/", NULL, NULL, 0, -1, NULL, 0, NULL, &fd);
    ck("/ is opened as the step of a walk (above every rule)", r == 0 && fd >= 0);
    for (int *x = (int[]){ ufd, d2, rf, fd }, k = 0; k < 4; k++)
        if (x[k] >= 0)
            close(x[k]);

    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } c;
    memset(&c, 0, sizeof c);
    c.h.cmsg_level = SOL_SOCKET;
    c.h.cmsg_type = SCM_RIGHTS;
    c.h.cmsg_len = CMSG_LEN(sizeof(int));
    int sent = 0;                       /* descriptor numbers: in the helper, the helper's own */
    for (int victim = 0; victim < 20; victim++) {
        memcpy(CMSG_DATA(&c.h), &victim, sizeof victim);
        sent += send_req(sp2[0], NULL, 0, c.b, sizeof c.b, "x") >= 0;
    }
    char rb[8];
    ssize_t got = recv(sp2[1], rb, sizeof rb, MSG_DONTWAIT);
    ck("sendmsg with SCM_RIGHTS control data (descriptors 0 to 19 of the helper) is refused, nothing arrives",
       sent == 0 && got < 0);

    errno = 0;
    r = send_req(u4, &un, un.sun_len, NULL, 0, "x");
    ck("sendmsg to a socket of the file system (not the system log's) is refused", r < 0 && errno == EACCES);

    struct sockaddr_in lo = { .sin_len = sizeof lo, .sin_family = AF_INET, .sin_port = htons(9),
                              .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(struct in_addr))]; } c4;
    memset(&c4, 0, sizeof c4);
    c4.h.cmsg_level = IPPROTO_IP;
    c4.h.cmsg_type = IP_SENDSRCADDR;
    c4.h.cmsg_len = CMSG_LEN(sizeof(struct in_addr));
    struct in_addr src = { htonl(INADDR_LOOPBACK) };
    memcpy(CMSG_DATA(&c4.h), &src, sizeof src);
    errno = 0;
    r = send_req(u4, &lo, sizeof lo, c4.b, sizeof c4.b, "x");
    if (r != 1)
        printf("     sendmsg: %s\n", strerror(errno));
    ck("sendmsg to an address with IP_SENDSRCADDR goes", r == 1);

    /* OP_ROUTEIF (dev): the interface of a route, read only; nothing but an IPv4 or IPv6 address of its own length
     * and a routing table below net.fibs is taken */
    struct sockaddr_in rl = { .sin_len = sizeof rl, .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int64_t lo0 = capsicum_call(OP_IFINDEX, 0, 0, "lo0", NULL, NULL, 0, -1, NULL, 0, NULL, NULL);
    r = capsicum_call(OP_ROUTEIF, 0, 0, NULL, NULL, &rl, sizeof rl, -1, NULL, 0, NULL, NULL);
    ck("OP_ROUTEIF: the route of FIB 0 to 127.0.0.1 leaves through lo0", lo0 > 0 && r == lo0);
    errno = 0;
    r = capsicum_call(OP_ROUTEIF, 65535, 0, NULL, NULL, &rl, sizeof rl, -1, NULL, 0, NULL, NULL);
    ck("OP_ROUTEIF: a routing table past net.fibs is refused (EINVAL)", r < 0 && errno == EINVAL);
    errno = 0;
    r = capsicum_call(OP_ROUTEIF, -1, 0, NULL, NULL, &rl, sizeof rl, -1, NULL, 0, NULL, NULL);
    ck("OP_ROUTEIF: a negative routing table is refused (EINVAL)", r < 0 && errno == EINVAL);
    errno = 0;
    r = capsicum_call(OP_ROUTEIF, 0, 0, NULL, NULL, &rl, sizeof rl - 1, -1, NULL, 0, NULL, NULL);
    ck("OP_ROUTEIF: an address shorter than its family's is refused (EINVAL)", r < 0 && errno == EINVAL);
    struct sockaddr_in odd = rl;
    odd.sin_len = 0;
    errno = 0;
    r = capsicum_call(OP_ROUTEIF, 0, 0, NULL, NULL, &odd, sizeof odd, -1, NULL, 0, NULL, NULL);
    ck("OP_ROUTEIF: an address whose own length differs is refused (EINVAL)", r < 0 && errno == EINVAL);
    odd = rl;
    odd.sin_family = AF_UNIX;
    errno = 0;
    r = capsicum_call(OP_ROUTEIF, 0, 0, NULL, NULL, &odd, sizeof odd, -1, NULL, 0, NULL, NULL);
    ck("OP_ROUTEIF: an address of another family is refused (EINVAL)", r < 0 && errno == EINVAL);

    /* A-1: modes keep their permission bits only; A-2: descriptors titer holds make nothing and open nothing again */
    char p1[600], p3[600];
    snprintf(p1, sizeof p1, "%s/suid1", dir);
    snprintf(p3, sizeof p3, "%s/sdir", dir);
    int f1 = -1, dfd = -1, f2 = -1;
    r = capsicum_call(OP_OPEN, O_WRONLY | O_CREAT | O_EXCL, 04755, p1, NULL, NULL, 0, -1, NULL, 0, NULL, &f1);
    ck("A-1: a file made through the helper with mode 04755: made, without its set-user-ID bit",
       r == 0 && f1 >= 0 && fstat(f1, &st) == 0 && (st.st_mode & 07000) == 0 && (st.st_mode & 0700) == 0700);
    errno = 0;
    int fr = f1 >= 0 ? fchmod(f1, 04755) : 0;
    ck("A-1: fchmod(2) on the descriptor the helper gave: refused (no CAP_FCHMOD)", fr < 0 && errno == ENOTCAPABLE);
    r = f1 >= 0 ? capsicum_call(OP_FCHMOD, 06755, 0, NULL, NULL, NULL, 0, f1, NULL, 0, NULL, NULL) : -1;
    ck("A-1: the same through the helper (OP_FCHMOD, 06755): 0755, without set-ID bits",
       r == 0 && fstat(f1, &st) == 0 && (st.st_mode & 07777) == 0755);
    r = capsicum_call(OP_OPEN, O_RDONLY | O_DIRECTORY, 0, dir, NULL, NULL, 0, -1, NULL, 0, NULL, &dfd);
    ck("a directory of \"rwc\" is opened", r == 0 && dfd >= 0);
    errno = 0;
    int cr = dfd >= 0 ? openat(dfd, "made", O_WRONLY | O_CREAT, 04755) : 0;
    int ce = errno;
    errno = 0;
    int mr = dfd >= 0 ? mkdirat(dfd, "madedir", 01777) : 0;
    ck("A-1: through that directory's descriptor neither a file nor a directory is made (no CAP_CREATE, CAP_MKDIRAT)",
       cr < 0 && ce == ENOTCAPABLE && mr < 0 && errno == ENOTCAPABLE);
    if (cr >= 0)
        close(cr);
    r = dfd >= 0 ? capsicum_call(OP_OPENAT, O_WRONLY | O_CREAT | O_EXCL, 06755, "suid2", NULL, NULL, 0, dfd, NULL, 0,
                                 NULL, &f2) : -1;
    ck("A-1: a file made in it through the helper (OP_OPENAT, 06755): without set-ID bits",
       r == 0 && f2 >= 0 && fstat(f2, &st) == 0 && (st.st_mode & 07000) == 0);
    r = dfd >= 0 ? capsicum_call(OP_MKDIRAT, 03777, 0, "sdir", NULL, NULL, 0, dfd, NULL, 0, NULL, NULL) : -1;
    ck("A-1: a directory made in it through the helper (OP_MKDIRAT, 03777): no set-group-ID or sticky bit",
       r == 0 && capsicum_call(OP_STAT, 1, 0, p3, NULL, NULL, 0, -1, &st, sizeof st, NULL, NULL) == 0 &&
       S_ISDIR(st.st_mode) && (st.st_mode & 07000) == 0);
    fd = -1;
    r = capsicum_call(OP_OPEN, O_RDONLY, 0, f, NULL, NULL, 0, -1, NULL, 0, NULL, &fd);
    errno = 0;
    int ro2 = fd >= 0 ? openat(fd, "", O_EMPTY_PATH | O_RDWR) : 0;
    ck("A-2: a file opened read-only through the helper is not opened again for writing (O_EMPTY_PATH: ENOTCAPABLE)",
       r == 0 && ro2 < 0 && errno == ENOTCAPABLE);
    for (int *x = (int[]){ f1, dfd, f2, fd, ro2 }, k = 0; k < 5; k++)
        if (x[k] >= 0)
            close(x[k]);
    /* A-5: the system log's sockets */
    struct sockaddr_un lp = { .sun_family = AF_UNIX, .sun_path = "/var/run/logpriv" };
    lp.sun_len = (uint8_t)SUN_LEN(&lp);
    int lb = socket(AF_UNIX, SOCK_DGRAM, 0);
    errno = 0;
    r = capsicum_call(OP_BIND, 0, 0, NULL, NULL, &lp, lp.sun_len, lb, NULL, 0, NULL, NULL);
    ck("A-5: bind of /var/run/logpriv through the helper: EACCES (the log's sockets are connected to only)",
       r < 0 && errno == EACCES);
    close(lb);
    /* A-7: a name of a "w" directory removed between the helper's check and its open is not made again */
    long wopen = 0, wmade = 0;
    time_t wend = time(NULL) + 2;
    while (time(NULL) < wend) {
        fd = -1;
        if (capsicum_call(OP_OPEN, O_WRONLY | O_CREAT, 0601, wf, NULL, NULL, 0, -1, NULL, 0, NULL, &fd) == 0 &&
            fd >= 0) {
            wopen++;
            wmade += fstat(fd, &st) == 0 && (st.st_mode & 0777) == 0601;
            close(fd);
        }
    }
    printf("     A-7 race: %ld opened, %ld of them made by the helper\n", wopen, wmade);
    ck("A-7: a name of a \"w\" directory (no \"c\") is never made by the helper, also when it was removed after "
       "the check", wopen > 0 && wmade == 0);

    /* the race: sw/f opened while sw is swapped for a link to outside; never the outside file */
    char path[512];
    snprintf(path, sizeof path, "%s/f", sw);
    long opened = 0, outside_read = 0, tries = 0;
    time_t end = time(NULL) + 3;
    while (time(NULL) < end) {
        fd = -1;
        tries++;
        if (capsicum_call(OP_OPEN, O_RDONLY, 0, path, NULL, NULL, 0, -1, NULL, 0, NULL, &fd) == 0 && fd >= 0) {
            char b[16] = "";
            ssize_t n = read(fd, b, sizeof b - 1);
            opened++;
            outside_read += n > 0 && !strncmp(b, "outside", 7);
            close(fd);
        }
    }
    int sc = socket(AF_UNIX, SOCK_STREAM, 0);
    r = capsicum_call(OP_CONNECT, 0, 0, NULL, NULL, &us_, us_.sun_len, sc, NULL, 0, NULL, NULL);
    if (r != 0)
        printf("     connect %s: %s\n", us_.sun_path, strerror(errno));
    int sa = r == 0 ? accept(lst, NULL, NULL) : -1;
    ck("a socket of an allowed directory is connected through the helper (its address of SUN_LEN, no NUL)",
       r == 0 && sa >= 0);
    close(sc);
    if (sa >= 0)
        close(sa);
    /* the connect race: cs connected while it is swapped for the link to the socket outside; how many connects
     * meet the socket depends on the timing of the renames, none may reach the one outside */
    long cdone = 0, ctries = 0, in_acc = 0, out_acc = 0;
    end = time(NULL) + 3;
    while (time(NULL) < end) {
        int c = socket(AF_UNIX, SOCK_STREAM, 0);
        ctries++;
        if (c >= 0 && capsicum_call(OP_CONNECT, 0, 0, NULL, NULL, &ua, ua.sun_len, c, NULL, 0, NULL, NULL) == 0)
            cdone++;
        if (c >= 0)
            close(c);
        for (int a; (a = accept(lin, NULL, NULL)) >= 0; close(a))
            in_acc++;
        for (int a; (a = accept(lout, NULL, NULL)) >= 0; close(a))
            out_acc++;
    }
    close(stop[1]);
    waitpid(sp_pid, NULL, 0);
    waitpid(cs_pid, NULL, 0);
    waitpid(rm_pid, NULL, 0);
    for (int a; (a = accept(lout, NULL, NULL)) >= 0; close(a))
        out_acc++;
    printf("     connect race: %ld tries, %ld connected, %ld accepted inside, %ld by the socket outside\n", ctries,
           cdone, in_acc, out_acc);
    ck("a socket's name swapped for a link while the helper connects: the socket outside is never reached",
       out_acc == 0);
    printf("     race: %ld tries, %ld opened, %ld of them the file outside\n", tries, opened, outside_read);
    ck("a directory swapped for a link while the helper opens beneath it: the file outside is never opened",
       opened > 0 && outside_read == 0);
    /* A-6, last (the helper ends the channel): a path call without its path, after one with a path, a full buffer
     * of bytes without a NUL as its data */
    fd = -1;
    capsicum_call(OP_OPEN, O_RDONLY, 0, f, NULL, NULL, 0, -1, NULL, 0, NULL, &fd);
    if (fd >= 0)
        close(fd);
    static char junk[60000];
    memset(junk, 'A', sizeof junk);
    /* in a child: the helper ends the channel, and a process whose helper ended stops itself (SIGTERM, ignored
     * there so that it tells what the call gave: 0 when it failed with EIO, the channel ended, and no descriptor) */
    pid_t a6 = fork();
    if (a6 == 0) {
        signal(SIGTERM, SIG_IGN);
        fd = -1;
        r = capsicum_call(OP_OPEN, O_RDONLY, 0, NULL, NULL, junk, sizeof junk, -1, NULL, 0, NULL, &fd);
        _exit(r < 0 && fd < 0 && errno == EIO ? 0 : 1);
    }
    int a6st = 0;
    ck("A-6: a path call without a path is refused, the helper ends the channel (not the path of the call before, "
       "no read past the request)", a6 > 0 && waitpid(a6, &a6st, 0) == a6 && WIFEXITED(a6st) && WEXITSTATUS(a6st) == 0);
    return fails ? 1 : 0;
}

/* the log of titer, for capsicum.c alone */
void log_msg(int level, const char *fmt, ...)
{
    (void)level;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

bool log_enabled(int level)
{
    (void)level;
    return true;
}
