/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netinet/in.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#include <sys/syscall.h>

#include <linux/capability.h>
#endif
#ifdef __FreeBSD__
#include <sys/procctl.h>
#include "pfnat.h"
#endif

#include "feature.h"
#include "log.h"
#include "priv.h"
#include "titer.h"

static bool fail(char *err, size_t errlen, const char *what, const char *user)
{
    snprintf(err, errlen, "user %s: %s: %s", user, what, strerror(errno));
    return false;
}

/* priv_service_start: titer is the service's user for good before it reads anything; a helper of root's, forked
 * first, binds the ports below 1024 on sockets titer sends it (priv_bind) and ends at priv_drop. So root reads no
 * file and parses nothing: what titer.conf, its files and network sources hold can at most ask for such a bind. */
static struct {
    bool  on;
    int   fd;                   /* titer's end of the helper's socket pair */
    pid_t pid;
    uid_t uid;
    gid_t gid;
} g_svc = { .fd = -1 };

static unsigned sa_port(const struct sockaddr *a)
{
    if (a->sa_family == AF_INET)
        return ntohs(((const struct sockaddr_in *)(const void *)a)->sin_port);
    if (a->sa_family == AF_INET6)
        return ntohs(((const struct sockaddr_in6 *)(const void *)a)->sin6_port);
    return 0;
}

#ifndef __linux__
/* The helper: one request is a socket (SCM_RIGHTS) and its address, the answer the errno of bind(2) (0: bound).
 * Nothing but an IPv4 or IPv6 address with a port from 1 to 1023 is bound; the end of titer's socket ends it. */
static void __attribute__((noreturn)) bind_helper(int sp)
{
#ifdef __OpenBSD__
    if (pledge("stdio inet recvfd", NULL) != 0)
        _exit(1);
#endif
    for (;;) {
        struct sockaddr_storage ss;
        union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } cm;
        struct iovec iov = { .iov_base = &ss, .iov_len = sizeof ss };
        struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cm.b, .msg_controllen = sizeof cm.b };
        memset(&ss, 0, sizeof ss);
        ssize_t n = recvmsg(sp, &m, 0);
        if (n <= 0)
            _exit(0);
        int fd = -1;
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        if (h && h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS && h->cmsg_len == CMSG_LEN(sizeof(int)))
            memcpy(&fd, CMSG_DATA(h), sizeof fd);
        int e = EINVAL;
        socklen_t l = ss.ss_family == AF_INET ? sizeof(struct sockaddr_in) :
                      ss.ss_family == AF_INET6 ? sizeof(struct sockaddr_in6) : 0;
        unsigned port = l ? sa_port((const struct sockaddr *)&ss) : 0;
        if (fd >= 0 && !(m.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) && l && (size_t)n >= l && port && port < 1024)
            e = bind(fd, (const struct sockaddr *)&ss, l) == 0 ? 0 : errno;
        if (fd >= 0)
            close(fd);
        if (write(sp, &e, sizeof e) != (ssize_t)sizeof e)
            _exit(1);
    }
}
#endif

bool priv_service_start(char *err, size_t errlen)
{
#ifdef __linux__
    (void)err; (void)errlen;
    return true;                                /* systemd gives CAP_NET_BIND_SERVICE: never started so */
#else
    const char *svc = getenv("TITER_SERVICE_USER");
    if (!svc || !*svc || geteuid() != 0)
        return true;
    errno = 0;
    const struct passwd *pw = getpwnam(svc);
    if (!pw || pw->pw_uid == 0) {
        snprintf(err, errlen, "TITER_SERVICE_USER=%.64s: %s", svc, pw ? "not root's account, a service user" :
                 errno ? strerror(errno) : "no such user");
        return false;
    }
    g_svc.uid = pw->pw_uid;
    g_svc.gid = pw->pw_gid;
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sp) != 0) {
        snprintf(err, errlen, "TITER_SERVICE_USER: socketpair: %s", strerror(errno));
        return false;
    }
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        snprintf(err, errlen, "TITER_SERVICE_USER: fork: %s", strerror(errno));
        return false;
    }
    if (pid == 0) {
        if (dup2(sp[1], 3) < 0)
            _exit(1);
        closefrom(4);                           /* stdin, stdout and stderr stay: the helper writes nothing */
        bind_helper(3);
    }
    close(sp[1]);
#ifdef __FreeBSD__
    /* /dev/pf is root's (mode 600): the descriptor of the original destinations of pf's rdr-to (DIOCNATLOOK alone,
     * read-only) is opened before the switch, as the start of a titer run as root opens it before priv_drop */
    pfnat_open();
#endif
    if (fcntl(sp[0], F_SETFD, FD_CLOEXEC) != 0 || initgroups(svc, g_svc.gid) != 0 ||
        setresgid(g_svc.gid, g_svc.gid, g_svc.gid) != 0 || setresuid(g_svc.uid, g_svc.uid, g_svc.uid) != 0) {
        snprintf(err, errlen, "TITER_SERVICE_USER=%.64s: cannot switch to it: %s", svc, strerror(errno));
        return false;
    }
    errno = EPERM;
    if (setuid(0) == 0 || setgid(0) == 0) {
        snprintf(err, errlen, "TITER_SERVICE_USER=%.64s: titer could switch back to root", svc);
        return false;
    }
    g_svc.fd = sp[0];
    g_svc.pid = pid;
    g_svc.on = true;
    return true;
#endif
}

int priv_bind(int fd, const struct sockaddr *a, socklen_t len)
{
    unsigned port = sa_port(a);
    if (!g_svc.on || !port || port >= 1024 || len > sizeof(struct sockaddr_storage))
        return bind(fd, a, len);
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } cm;
    memset(&cm, 0, sizeof cm);
    struct iovec iov = { .iov_base = (void *)(uintptr_t)a, .iov_len = len };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = cm.b, .msg_controllen = sizeof cm.b };
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(h), &fd, sizeof fd);
    int e;
    if (sendmsg(g_svc.fd, &m, 0) != (ssize_t)len || read(g_svc.fd, &e, sizeof e) != (ssize_t)sizeof e) {
        errno = EACCES;                         /* the helper is gone: the port is not bound */
        return -1;
    }
    if (e) {
        errno = e;
        return -1;
    }
    return 0;
}

#ifdef __linux__
static int caps_get(struct __user_cap_data_struct d[2])
{
    struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
    memset(d, 0, 2 * sizeof d[0]);      /* filled by the kernel; set first, so that no tool sees bytes unwritten */
    return (int)syscall(SYS_capget, &h, d);
}

static int caps_set(uint64_t keep)
{
    struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct d[2];
    for (int i = 0; i < 2; i++)
        d[i].effective = d[i].permitted = d[i].inheritable = (uint32_t)(keep >> (32 * i));
    return (int)syscall(SYS_capset, &h, d);
}

bool priv_has_cap(int cap)
{
    struct __user_cap_data_struct d[2];
    return caps_get(d) == 0 && (d[cap / 32].effective >> (cap % 32) & 1);
}

#else
/* No capabilities here (OpenBSD): root has them all, another user none. */
bool priv_has_cap(int cap)
{
    (void)cap;
    return geteuid() == 0;
}
#endif

#ifndef __linux__
/* keep_client_ip binds to the client's address (SO_BINDANY, IP_BINDANY), which only root may do on OpenBSD and
 * FreeBSD: refused together with user, by titer -t as by the start (a user titer already runs as included) */
static bool bindany_as_root(const config *c, char *err, size_t errlen)
{
    for (uint32_t i = 0; c->user[0] && i < c->n_listeners; i++)
        if (c->listeners[i].keep_client_ip) {
#ifdef __FreeBSD__
            snprintf(err, errlen, "user %s: keep_client_ip binds to the client's address (IP_BINDANY), which only "
                     "root may do here: leave 'user' out (capability mode restricts titer as root too)", c->user);
#else
            snprintf(err, errlen, "user %s: keep_client_ip binds to the client's address (SO_BINDANY), which only "
                     "root may do here: leave 'user' out (pledge and unveil restrict titer as root too)", c->user);
#endif
            return false;
        }
    return true;
}
#endif

#ifdef __OpenBSD__
/* keep_client_ip on a quic listener: the server's answers to the client's address never reach titer (pf has a
 * divert-reply for TCP only), and SO_BINDANY is set by titer-opener alone. Refused by titer -t as by the start, with
 * or without user */
static bool bindany_quic_openbsd(const config *c, char *err, size_t errlen)
{
    for (uint32_t i = 0; i < c->n_listeners; i++)
        if (c->listeners[i].keep_client_ip && c->listeners[i].mode == LM_QUIC) {
            snprintf(err, errlen, "keep_client_ip on a quic listener: not on OpenBSD (pf sends no UDP answer to the "
                     "client's address back to titer)");
            return false;
        }
    return true;
}
#endif

bool priv_check(const config *c, char *err, size_t errlen)
{
#ifdef __OpenBSD__
    if (!bindany_quic_openbsd(c, err, errlen))
        return false;
#endif
    /* TITER_SERVICE_USER: the service script started titer as root only to bind ports below 1024 (titer system
     * needs-root); titer then always ends as that user, whatever titer.conf, a file that user may write, names */
    const char *svc = getenv("TITER_SERVICE_USER");
    if (svc && *svc && (geteuid() == 0 || g_svc.on) && strcmp(c->user, svc)) {
        snprintf(err, errlen, "started as root by the service for its ports below 1024 (TITER_SERVICE_USER=%.64s): "
                 "'user %.64s' is required in titer.conf (it names %s)", svc, svc,
                 c->user[0] ? c->user : "no user");
        return false;
    }
    if (!c->user[0])
        return true;
    errno = 0;
    const struct passwd *pw = getpwnam(c->user);
    if (!pw) {
        if (errno)
            return fail(err, errlen, "cannot look it up", c->user);
        snprintf(err, errlen, "user %s does not exist", c->user);
        return false;
    }
    if (geteuid() != 0 && geteuid() != pw->pw_uid) {
        snprintf(err, errlen, "user %s: titer runs as uid %u and can switch to another user only as root",
                 c->user, (unsigned)geteuid());
        return false;
    }
#ifndef __linux__
    return bindany_as_root(c, err, errlen);
#else
    return true;
#endif
}

#ifdef __linux__
static uint64_t caps_needed(const config *c, const ruleset *rs)
{
    uint64_t m = 0;
    for (uint32_t i = 0; i < c->n_listeners; i++)
        /* quic: IP_TRANSPARENT per flow; handover: the queues' verdicts and connection tracking */
        if (c->listeners[i].keep_client_ip || c->listeners[i].mode == LM_QUIC || c->listeners[i].handover)
            m |= 1ULL << CAP_NET_ADMIN;
    for (size_t i = 0; rs && i < rules_count(rs); i++) {
        const rule_t *r = rules_get(rs, i);
        if (r->has_mark)
            m |= 1ULL << CAP_NET_ADMIN;
        if (r->dev[0])
            m |= 1ULL << CAP_NET_RAW;
    }
    return m;
}

/* The bounding set down to keep: no later execve (a binary upgrade) gets another capability back.
 * Dropping needs CAP_SETPCAP; without it the set stays, and no_new_privs keeps an execve from
 * gaining what is not in the permitted set (file capabilities, set-user-ID). */
static bool bound_caps(uint64_t keep)
{
    if (!priv_has_cap(CAP_SETPCAP))
        return true;
    for (int cap = 0; cap < 64; cap++)
        if (!(keep >> cap & 1) && prctl(PR_CAPBSET_DROP, (long)cap, 0L, 0L, 0L) != 0)
            return errno == EINVAL;             /* past the kernel's last capability */
    return true;
}

/* no_new_privs and the bounding set cut to the permitted set, whatever seccomp and landlock say */
static bool no_new_privs(uint64_t keep, char *err, size_t errlen)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0 || !bound_caps(keep)) {
        snprintf(err, errlen, "cannot restrict the capabilities of later programs (no_new_privs, bounding set): %s",
                 strerror(errno));
        return false;
    }
    return true;
}

static uint64_t caps_permitted(void)
{
    struct __user_cap_data_struct d[2];
    return caps_get(d) == 0 ? (uint64_t)d[1].permitted << 32 | d[0].permitted : ~0ULL;
}

/* The admin socket titer bound at path, handed to uid:gid on its own descriptor: whatever someone who
 * may write its directory put at path since then (a link to a file of root's, a hard link) is not
 * changed. False with errno, ESTALE when path is not that socket any more. */
static bool hand_socket(const char *path, uid_t uid, gid_t gid)
{
    int fd = open(path, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return false;
    struct stat st;
    bool ok = fstat(fd, &st) == 0;
    if (ok && (!S_ISSOCK(st.st_mode) || st.st_nlink != 1 || st.st_uid != geteuid())) {
        errno = ESTALE;
        ok = false;
    }
    ok = ok && fchownat(fd, "", uid, gid, AT_EMPTY_PATH) == 0;
    int e = errno;
    close(fd);
    errno = e;
    return ok;
}

bool priv_drop(const config *c, const ruleset *rs, char *err, size_t errlen)
{
    const struct passwd *pw = c->user[0] ? getpwnam(c->user) : NULL;
    if (c->user[0] && !pw)
        return priv_check(c, err, errlen);
    if (!pw || geteuid() == pw->pw_uid) {       /* no user, already that user (root as root, an upgrade) */
        if (!no_new_privs(caps_permitted(), err, errlen))
            return false;
        if (pw)                                 /* said as after a switch: the check of who titer runs as */
            log_info("running as user %s (uid %u, gid %u), started as that user: nothing to switch", c->user,
                     (unsigned)pw->pw_uid, (unsigned)getegid());
        return true;
    }
    uid_t uid = pw->pw_uid;
    gid_t gid = pw->pw_gid;
    uint64_t keep = caps_needed(c, rs);
    if (!no_new_privs(keep, err, errlen))
        return false;
    if (c->admin_unix[0] && !hand_socket(c->admin_unix, uid, gid)) {
        if (errno == ESTALE) {
            snprintf(err, errlen, "user %s: cannot hand the admin socket over: %s is not the socket titer made "
                     "(a link or another file took its place)", c->user, c->admin_unix);
            return false;
        }
        return fail(err, errlen, "cannot hand the admin socket over", c->user);
    }
    if (initgroups(c->user, gid) != 0)
        return fail(err, errlen, "cannot set its groups", c->user);
    if (setgid(gid) != 0)
        return fail(err, errlen, "cannot switch the group", c->user);
    if (keep && prctl(PR_SET_KEEPCAPS, 1L, 0L, 0L, 0L) != 0)
        return fail(err, errlen, "cannot keep capabilities", c->user);
    if (setuid(uid) != 0)
        return fail(err, errlen, "cannot switch to it", c->user);
    if (keep) {
        prctl(PR_SET_KEEPCAPS, 0L, 0L, 0L, 0L);
        if (caps_set(keep) != 0)
            return fail(err, errlen, "cannot set the capabilities it keeps", c->user);
        for (int cap = 0; cap < 64; cap++)
            if (keep >> cap & 1 && prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, (long)cap, 0L, 0L) != 0)
                return fail(err, errlen, "cannot make the capabilities it keeps ambient", c->user);
    }
    errno = EPERM;
    if (setuid(0) == 0 || (gid != 0 && setgid(0) == 0)) {
        snprintf(err, errlen, "user %s: titer could switch back to root after switching to it", c->user);
        return false;
    }
    log_info("running as user %s (uid %u, gid %u)%s%s", c->user, (unsigned)uid, (unsigned)gid,
             keep & 1ULL << CAP_NET_ADMIN ? ", keeping CAP_NET_ADMIN" : "",
             keep & 1ULL << CAP_NET_RAW ? ", keeping CAP_NET_RAW" : "");
    return true;
}
#else
/* The admin socket titer bound at path, handed to uid:gid. One bound as uid already (admin.c bind_as_user, in a
 * directory uid may write) is left as it is. Without O_PATH a socket cannot be opened: its name is
 * changed (AT_SYMLINK_NOFOLLOW) in its directory, and only where no one but root or titer may change that
 * directory, so that no other file can take the name between the check and the change. False with errno:
 * EPERM for such a directory, ESTALE when path is not that socket any more. */
static bool hand_socket(const char *path, uid_t uid, gid_t gid)
{
    char dir[CFG_PATH_MAX];
    const char *slash = strrchr(path, '/'), *name = slash ? slash + 1 : path;
    snprintf(dir, sizeof dir, "%.*s", slash ? (slash == path ? 1 : (int)(slash - path)) : 1, slash ? path : ".");
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0)
        return false;
    struct stat d, st;
    if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0 && S_ISSOCK(st.st_mode) && st.st_uid == uid &&
        st.st_gid == gid) {
        close(dfd);
        return true;
    }
    bool ok = fstat(dfd, &d) == 0;
    if (ok && ((d.st_uid != 0 && d.st_uid != geteuid()) || (d.st_mode & (S_IWGRP | S_IWOTH)))) {
        errno = EPERM;
        ok = false;
    }
    ok = ok && fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) == 0;
    if (ok && (!S_ISSOCK(st.st_mode) || st.st_nlink != 1 || st.st_uid != geteuid())) {
        errno = ESTALE;
        ok = false;
    }
    ok = ok && fchownat(dfd, name, uid, gid, AT_SYMLINK_NOFOLLOW) == 0;
    int e = errno;
    close(dfd);
    errno = e;
    return ok;
}

/* The switch without capabilities (OpenBSD, FreeBSD): the user keeps no privilege. keep_client_ip binds to the
 * client's address (SO_BINDANY, IP_BINDANY), which only root may do; such a configuration keeps root, restricted
 * by pledge and unveil (capability mode on FreeBSD). */
bool priv_drop(const config *c, const ruleset *rs, char *err, size_t errlen)
{
    (void)rs;
    const struct passwd *pw = c->user[0] ? getpwnam(c->user) : NULL;
    if (c->user[0] && !pw)
        return priv_check(c, err, errlen);
#ifdef __FreeBSD__
    /* as no_new_privs on Linux, with or without a user and capability mode: no program started by titer or by a
     * process it starts gains privileges from a set-user-ID or set-group-ID bit (procctl(2), inherited by children) */
    int nnp = PROC_NO_NEW_PRIVS_ENABLE;
    if (procctl(P_PID, getpid(), PROC_NO_NEW_PRIVS_CTL, &nnp) != 0) {
        snprintf(err, errlen, "cannot restrict the privileges of later programs (PROC_NO_NEW_PRIVS_CTL): %s",
                 strerror(errno));
        return false;
    }
#endif
    if (g_svc.on) {                             /* priv_service_start: the helper's binds are done */
        close(g_svc.fd);
        g_svc.fd = -1;
        g_svc.on = false;
        while (waitpid(g_svc.pid, NULL, 0) < 0 && errno == EINTR)
            ;
        log_info("running as user %s (uid %u, gid %u) since its start; the ports below 1024 were bound by a helper "
                 "of root's, which has ended", c->user, (unsigned)g_svc.uid, (unsigned)g_svc.gid);
        return true;
    }
    if (!pw || geteuid() == pw->pw_uid) {       /* no user, already that user (root as root) */
        if (pw)
            log_info("running as user %s (uid %u, gid %u), started as that user: nothing to switch", c->user,
                     (unsigned)pw->pw_uid, (unsigned)getegid());
        return true;
    }
    if (!bindany_as_root(c, err, errlen))
        return false;
    uid_t uid = pw->pw_uid;
    gid_t gid = pw->pw_gid;
    if (c->admin_unix[0] && !hand_socket(c->admin_unix, uid, gid)) {
        if (errno == ESTALE) {
            snprintf(err, errlen, "user %s: cannot hand the admin socket over: %s is not the socket titer made "
                     "(a link or another file took its place)", c->user, c->admin_unix);
            return false;
        }
        if (errno == EPERM) {
            snprintf(err, errlen, "user %s: cannot hand the admin socket over: users other than root may change "
                     "the directory of %s; put the socket in a directory of root's (/var/run) or of %s alone "
                     "(/var/run/titer of rc.d)", c->user, c->admin_unix, c->user);
            return false;
        }
        return fail(err, errlen, "cannot hand the admin socket over", c->user);
    }
    if (initgroups(c->user, gid) != 0)
        return fail(err, errlen, "cannot set its groups", c->user);
    if (setresgid(gid, gid, gid) != 0)
        return fail(err, errlen, "cannot switch the group", c->user);
    if (setresuid(uid, uid, uid) != 0)
        return fail(err, errlen, "cannot switch to it", c->user);
    errno = EPERM;
    if (setuid(0) == 0 || (gid != 0 && setgid(0) == 0)) {
        snprintf(err, errlen, "user %s: titer could switch back to root after switching to it", c->user);
        return false;
    }
    log_info("running as user %s (uid %u, gid %u)", c->user, (unsigned)uid, (unsigned)gid);
    return true;
}
#endif

static char g_default_user[64];

void priv_default_user(const char *name) { snprintf(g_default_user, sizeof g_default_user, "%s", name); }

uid_t priv_uid(const config *c)
{
    const char *name = c->user[0] ? c->user : g_default_user[0] ? g_default_user : NULL;
    const struct passwd *pw = name ? getpwnam(name) : NULL;
    return pw ? pw->pw_uid : geteuid();
}

void priv_warn_files(const config *c, uid_t uid)
{
    struct stat st;
    char dir[CFG_PATH_MAX];
    const char *slash = strrchr(c->pid_file, '/');
    if (c->pid_file[0] && slash) {
        size_t n = slash == c->pid_file ? 1 : (size_t)(slash - c->pid_file);
        snprintf(dir, sizeof dir, "%.*s", (int)n, c->pid_file);
        if (stat(dir, &st) == 0 && st.st_uid != uid)
            log_warn("pid_file %s: its directory %s is owned by uid %u, not by uid %u that titer runs as; titer may "
                     "create and remove files in it after the user switch (landlock): use a directory owned by "
                     "titer's user", c->pid_file, dir, (unsigned)st.st_uid, (unsigned)uid);
    }
    if (FEAT_explicit && c->proxy_users[0] && stat(c->proxy_users, &st) == 0 && st.st_mode & (S_IRGRP | S_IROTH))
        log_warn("proxy_users %s: the logins are readable by %s (mode %04o); keep the file readable by titer only "
                 "(chmod 600)", c->proxy_users, (st.st_mode & S_IRGRP) && (st.st_mode & S_IROTH) ? "group and others"
                 : st.st_mode & S_IRGRP ? "its group" : "others", (unsigned)(st.st_mode & 07777));
    if (FEAT_admin && c->admin_users[0] && stat(c->admin_users, &st) == 0 && st.st_mode & (S_IRGRP | S_IROTH))
        log_warn("admin_users %s: the logins are readable by %s (mode %04o); keep the file readable by titer only "
                 "(chmod 600)", c->admin_users, (st.st_mode & S_IRGRP) && (st.st_mode & S_IROTH) ? "group and others"
                 : st.st_mode & S_IRGRP ? "its group" : "others", (unsigned)(st.st_mode & 07777));
}

static unsigned port_of(const struct sockaddr_storage *a)
{
    if (a->ss_family == AF_INET)
        return ntohs(((const struct sockaddr_in *)(const void *)a)->sin_port);
    if (a->ss_family == AF_INET6)
        return ntohs(((const struct sockaddr_in6 *)(const void *)a)->sin6_port);
    return 0;
}

/* The lowest port below 1024 titer binds by c (listeners, the admin endpoint and the others), 0 for none */
static unsigned low_port(const config *c)
{
    unsigned low = 0, p;
    for (uint32_t i = 0; i < c->n_listeners; i++)
        if ((p = port_of(&c->listeners[i].addr)) && p < 1024 && (!low || p < low))
            low = p;
    if (c->has_admin && (p = port_of(&c->admin)) && p < 1024 && (!low || p < low))
        low = p;
    return low;
}

int priv_needs_root_main(int argc, char **argv)
{
    const char *conf = TITER_CONF_DEFAULT;
    if (argc == 4 && !strcmp(argv[2], "-c"))
        conf = argv[3];
    else if (argc != 2) {
        fprintf(stderr, "usage: titer system needs-root [-c FILE]\n");
        return 2;
    }
    static config c;
    char err[1536];
    if (!config_load(conf, &c, err, sizeof err)) {
        fprintf(stderr, "titer system needs-root: %s\n", err);
        return 2;
    }
    unsigned low = low_port(&c);
    if (!low)
        return 1;
    if (!c.user[0]) {
        fprintf(stderr, "titer system needs-root: %s: port %u is below 1024, which only root may bind here: titer is "
                "started as root for it and switches to its user, which 'user' names (none given)\n", conf, low);
        return 2;
    }
    printf("port %u: started as root, switches to user %s\n", low, c.user);
    return 0;
}

/* ---- titer system run-as (titer ca run-as) -----------------------------------------------------------------------
 * A step of root's scripts done as titer's service user (the rc(8) script of FreeBSD) is detached from root's
 * terminal and session here, where the system has no setsid(1) (FreeBSD); the
 * callers give it an environment of their own (env -i). As root only, for a uid other than 0 that has a passwd entry, a child in a session of its own (setsid(2): no controlling terminal, so no TIOCSTI
 * into root's), stdin /dev/null and a terminal on stdout or stderr replaced by /dev/null, every descriptor above 2
 * closed, the user's groups, gid and uid (real, effective and saved), root checked to be gone, no new privileges from
 * set-id files and (FreeBSD) no tracing of it or of what it runs, then COMMAND with the environment given. The parent
 * waits at most SECONDS (-t, default 300) and then ends every process the command left (FreeBSD: all its descendants,
 * as their reaper; elsewhere its process group): exit status the command's, 128 + N for its signal N, 124 when the
 * time ran out, 126 when the switch failed and nothing was run. */
static int closed_above_2(void)
{
#if defined(__FreeBSD__) || defined(__OpenBSD__)
    closefrom(3);
    return 0;
#else
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3U, ~0U, 0U) == 0)
        return 0;
#endif
    /* without close_range: the open descriptors as /proc lists them, closed until none above 2 is left */
    for (int round = 0; round < 64; round++) {
        DIR *d = opendir("/proc/self/fd");
        if (!d)
            return -1;
        int dfd = dirfd(d), left = 0;
        struct dirent *e;
        while ((e = readdir(d))) {
            char *end;
            long fd = strtol(e->d_name, &end, 10);
            if (*end || e->d_name[0] == '\0' || fd <= 2 || fd == dfd)
                continue;
            close((int)fd);
            left = 1;
        }
        closedir(d);
        if (!left)
            return 0;
    }
    return -1;
#endif
}

int priv_run_as_main(const char *prog, int argc, char **argv)
{
    long secs = 300;
    if (argc >= 3 && !strcmp(argv[1], "-t")) {
        char *e;
        errno = 0;
        secs = strtol(argv[2], &e, 10);
        if (errno || *e || e == argv[2] || secs < 1 || secs > 86400) {
            fprintf(stderr, "%s: -t takes 1 to 86400 seconds\n", prog);
            return 2;
        }
        argc -= 2;
        argv += 2;
    }
    if (argc < 4 || strcmp(argv[2], "--")) {
        fprintf(stderr, "usage: %s [-t SECONDS] UID -- COMMAND [ARG...]\n", prog);
        return 2;
    }
    if (getuid() != 0 || geteuid() != 0) {
        fprintf(stderr, "%s: root only\n", prog);
        return 126;
    }
    char *end;
    errno = 0;
    unsigned long long u = strtoull(argv[1], &end, 10);
    if (errno || end == argv[1] || *end || argv[1][0] < '0' || argv[1][0] > '9' || u == 0 ||
        u >= (unsigned long long)(uid_t)-1) {
        fprintf(stderr, "%s: '%s' is not a uid other than 0\n", prog, argv[1]);
        return 126;
    }
    uid_t uid = (uid_t)u;
    struct passwd *pw = getpwuid(uid);
    if (!pw) {
        fprintf(stderr, "%s: uid %s has no user\n", prog, argv[1]);
        return 126;
    }
    char name[256];
    if (strlen(pw->pw_name) >= sizeof name) {
        fprintf(stderr, "%s: the name of uid %s is too long\n", prog, argv[1]);
        return 126;
    }
    memcpy(name, pw->pw_name, strlen(pw->pw_name) + 1);
    gid_t gid = pw->pw_gid;
    /* descriptors 0, 1 and 2 exist (/dev/null where one was closed), so that none of the child's is a file it opens */
    for (;;) {
        int fd = open("/dev/null", O_RDWR);
        if (fd < 0) {
            fprintf(stderr, "%s: /dev/null: %s\n", prog, strerror(errno));
            return 126;
        }
        if (fd > 2) {
            close(fd);
            break;
        }
    }
#if defined(__FreeBSD__)
    /* the reaper of everything the command starts, so that all of it can be ended (PROC_REAP_KILL) */
    if (procctl(P_PID, getpid(), PROC_REAP_ACQUIRE, NULL) != 0) {
        fprintf(stderr, "%s: procctl PROC_REAP_ACQUIRE: %s\n", prog, strerror(errno));
        return 126;
    }
#endif
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "%s: fork: %s\n", prog, strerror(errno));
        return 126;
    }
    if (pid == 0) {
        int null = open("/dev/null", O_RDWR);
        if (setsid() < 0 || null < 0 || dup2(null, 0) < 0 || (isatty(1) && dup2(null, 1) < 0) ||
            (isatty(2) && dup2(null, 2) < 0))
            _exit(126);
        if (closed_above_2() != 0)
            _exit(126);
        if (initgroups(name, gid) != 0 || setresgid(gid, gid, gid) != 0 || setresuid(uid, uid, uid) != 0)
            _exit(126);
        if (setuid(0) == 0 || seteuid(0) == 0 || getuid() != uid || geteuid() != uid)  /* root must be gone */
            _exit(126);
#if defined(__FreeBSD__)
        int on = PROC_NO_NEW_PRIVS_ENABLE, notrace = PROC_TRACE_CTL_DISABLE_EXEC;
        if (procctl(P_PID, getpid(), PROC_NO_NEW_PRIVS_CTL, &on) != 0 ||
            procctl(P_PID, getpid(), PROC_TRACE_CTL, &notrace) != 0)   /* kept across execve, inherited */
            _exit(126);
#elif defined(__linux__)
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
            _exit(126);
#endif
        execvp(argv[3], argv + 3);
        _exit(127);
    }
    int st = 0, rc = 124;
    struct timespec t0, now, nap = { 0, 20 * 1000 * 1000 };
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (;;) {
        /* seen without reaping it (WNOWAIT): until it is reaped its pid and process group stay its own, so that the
         * group is ended below and no other process that took the number after it */
        siginfo_t si;
        memset(&si, 0, sizeof si);
        int r = waitid(P_PID, (id_t)pid, &si, WEXITED | WNOHANG | WNOWAIT);
        if (r == 0 && si.si_pid == pid) {
            rc = si.si_code == CLD_EXITED ? si.si_status : 128 + si.si_status;
            break;
        }
        if (r < 0 && errno != EINTR) {
            rc = 126;
            break;
        }
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - t0.tv_sec >= secs) {
            fprintf(stderr, "%s: %s took longer than %ld s: ended\n", prog, argv[3], secs);
            break;
        }
        nanosleep(&nap, NULL);
    }
    /* what the command left (or the command itself, at the time limit) ended */
#if defined(__FreeBSD__)
    /* again until a round finds none: a process forking at the time of one round is in the next; the ones that come
     * back to this reaper are reaped */
    for (int round = 0; round < 100; round++) {
        struct procctl_reaper_kill rk = { .rk_sig = SIGKILL };
        int killed = procctl(P_PID, getpid(), PROC_REAP_KILL, &rk) == 0 ? (int)rk.rk_killed : 0;
        while (waitpid(-1, NULL, WNOHANG) > 0)
            ;
        if (!killed && round > 0)
            break;
        nanosleep(&nap, NULL);
    }
#else
    (void)kill(-pid, SIGKILL);                  /* the child not reaped yet: its group is still its own */
#endif
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
        ;
    return rc;
}
