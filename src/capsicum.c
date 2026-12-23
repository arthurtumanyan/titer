/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Capsicum on FreeBSD (capsicum.h): the helper process, and the requests of the wrappers (src/capwrap.c).
 * Each thread of titer has its own unix socket (SOCK_SEQPACKET) to the helper, made at its first call and handed
 * over the first one; the helper serves each in a thread of its own, so that the workers do not wait for each other.
 * A request is a header, up to two strings and data, with a descriptor (the socket to connect, bind or send from);
 * a reply is the result, errno and data, with a descriptor (an opened file). A path is resolved by the helper
 * (realpath(3); a name to create or remove: its directory's) and then allowed by the rules above it, joined as
 * Landlock joins them; the call is made on the resolved path, its last part not followed. A helper that ends ends titer (SIGTERM),
 * which its supervisor starts again.
 */
#ifdef __FreeBSD__
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/mount.h>
#include <sys/procdesc.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/user.h>
#include <sys/utsname.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <kenv.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "capsicum.h"
#include "egress.h"
#include "log.h"

enum { P_R = 1, P_W = 2, P_C = 4, P_X = 8 };

#define MAX_RULES 512
#define SOCK_BUF  (256 * 1024)

typedef struct { char path[PATH_MAX]; unsigned perms; } rule;
static rule *g_rules;
static size_t g_nrules;
static bool g_ruled;                        /* landlock on: only the paths of the rules */

static bool g_on;                           /* titer is in capability mode */
static int g_master = -1;
static pthread_mutex_t g_master_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_key_t g_key;
static __thread int t_ch = -1;
static struct utsname g_uname;

typedef struct cap_req req;
typedef struct { int64_t ret; int32_t err; uint32_t n; } rep;

/* ---- the rules ---- */

bool capsicum_allow(const char *path, const char *perms)
{
    if (!g_rules && !(g_rules = calloc(MAX_RULES, sizeof *g_rules)))
        return false;
    g_ruled = true;
    if (!path[0])
        return false;
    char real[PATH_MAX];
    if (g_nrules >= MAX_RULES)
        return false;
    if (!realpath(path, real)) {
        /* a last name not there yet in a directory that is (a unix socket whose receiver starts later): the rule
         * for that name, as unveil(2) takes it; a missing directory: nothing to allow, as under unveil */
        const char *slash = strrchr(path, '/');
        char dir[PATH_MAX], rd[PATH_MAX];
        if (errno != ENOENT || !slash || !slash[1] || (size_t)(slash - path) >= sizeof dir)
            return false;
        snprintf(dir, sizeof dir, "%.*s", slash == path ? 1 : (int)(slash - path), path);
        if (!realpath(dir, rd) || (size_t)snprintf(real, sizeof real, "%s%s%s", rd, strcmp(rd, "/") ? "/" : "",
                                                   slash + 1) >= sizeof real)
            return false;
    }
    unsigned p = 0;
    for (const char *c = perms; *c; c++)
        p |= *c == 'r' ? P_R : *c == 'w' ? P_W : *c == 'c' ? P_C : *c == 'x' ? P_X : 0;
    for (size_t i = 0; i < g_nrules; i++)
        if (!strcmp(g_rules[i].path, real)) {
            g_rules[i].perms |= p;
            return true;
        }
    snprintf(g_rules[g_nrules].path, sizeof g_rules[0].path, "%s", real);
    g_rules[g_nrules++].perms = p;
    return true;
}

/* the rights of a resolved path: those of every rule it is beneath, joined, as Landlock grants them (the rules are
 * landlock_rules': a list directory read beneath a directory written keeps the write; unveil(2) would take the most
 * specific rule alone) */
static unsigned perms_of(const char *real)
{
    if (!g_ruled)
        return P_R | P_W | P_C | P_X;
    unsigned p = 0;
    for (size_t i = 0; i < g_nrules; i++) {
        size_t l = strlen(g_rules[i].path);
        if (!strcmp(g_rules[i].path, "/") ||
            (!strncmp(real, g_rules[i].path, l) && (real[l] == '\0' || real[l] == '/')))
            p |= g_rules[i].perms;
    }
    return p;
}

/* path resolved into out: wholly (follow) or its directory and its last part as it is (an entry to create, remove
 * or not follow); 0 or an errno */
static int resolve(const char *path, bool follow, char *out)
{
    if (follow) {
        if (realpath(path, out))
            return 0;
        if (errno != ENOENT)
            return errno;
    }
    char dir[PATH_MAX];
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    if (!slash)
        snprintf(dir, sizeof dir, ".");
    else if (slash == path)
        snprintf(dir, sizeof dir, "/");
    else
        snprintf(dir, sizeof dir, "%.*s", (int)(slash - path), path);
    if (!base[0] || !strcmp(base, ".") || !strcmp(base, ".."))
        return realpath(path, out) ? 0 : errno;
    char rd[PATH_MAX];
    if (!realpath(dir, rd))
        return errno;
    if (snprintf(out, PATH_MAX, "%s/%s", strcmp(rd, "/") ? rd : "", base) >= PATH_MAX)
        return ENAMETOOLONG;
    return 0;
}

static int allow_at(const char *path, bool follow, unsigned need, char *real, int *dfd, const char **base);

/* The directory of a path that allow() resolved, walked from / one name at a time with O_NOFOLLOW, and the last
 * name in *base: what is then done is done to base relative to *dfd, never to the path by name again. The path was
 * checked with no link in it; a link found now (titer made it in a directory it may write, between the check and
 * the call) ends the walk with ELOOP or ENOTDIR, so that no call reaches a place the rules did not allow. */
static int parent_at(const char *real, int *dfd, const char **base)
{
    if (real[0] != '/')
        return EINVAL;
    const char *last = strrchr(real, '/');
    int fd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return errno;
    for (const char *p = real + 1; p < last;) {
        const char *sl = strchr(p, '/');
        size_t l = (size_t)(sl - p);
        char name[NAME_MAX + 1];
        if (l == 0 || l > NAME_MAX || (l == 1 && p[0] == '.') || (l == 2 && p[0] == '.' && p[1] == '.')) {
            close(fd);
            return l > NAME_MAX ? ENAMETOOLONG : EINVAL;    /* resolve() gives a canonical path: never */
        }
        memcpy(name, p, l);
        name[l] = '\0';
        int n = openat(fd, name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int e = errno;
        close(fd);
        if (n < 0)
            return e;
        fd = n;
        p = sl + 1;
    }
    *base = last[1] ? last + 1 : ".";
    *dfd = fd;
    return 0;
}

/* resolve and allow: 0, or the errno of the refusal */
static int allow(const char *path, bool follow, unsigned need, char *out)
{
    int e = resolve(path, follow, out);
    if (e)
        return e;
    unsigned p = perms_of(out);
    return (need ? (p & need) != need : !p) ? EACCES : 0;     /* the helper does not log: titer's logs are closed */
}

/* allow(), then parent_at() on what it resolved */
static int allow_at(const char *path, bool follow, unsigned need, char *real, int *dfd, const char **base)
{
    int e = allow(path, follow, need, real);
    return e ? e : parent_at(real, dfd, base);
}

/* true when real is a directory above the path of a rule (/ above every rule): a walk from / to an allowed
 * directory, one name at a time by name with O_PATH (the accepted plans of titer system apply), examines it */
static bool above_rule(const char *real)
{
    size_t l = strlen(real);
    for (size_t i = 0; i < g_nrules; i++) {
        const char *r = g_rules[i].path;
        if (!strcmp(real, "/") ? strcmp(r, "/") != 0 : !strncmp(r, real, l) && r[l] == '/')
            return true;
    }
    return false;
}

/* A directory handed to titer reaches what is beneath it by openat(2) without the helper: its rights are those
 * of its rule (capability rights pass on to what is opened through it), so that a directory of "r" cannot be
 * written beneath; kevent(2) on it (the watch of a reload's files) is allowed. It gives no right to make a file or
 * a directory or to change a mode (CAP_CREATE, CAP_MKDIRAT, CAP_FCHMOD): those are asked of the helper (OP_OPENAT,
 * OP_MKDIRAT, OP_FCHMOD), which keeps only the permission bits. Capability mode lets a process set its umask, and
 * a titer that runs as root (keep_client_ip, no user) could otherwise make a set-user-ID file of root's in a
 * directory it may write, as pledge(2) forbids on OpenBSD. */
static int limit_file(int fd, int fl);
/* The rights of a directory of the rules' permissions p: its lookups and stat always; what it may make (files,
 * directories, modes) the helper makes (OP_OPENAT, OP_MKDIRAT, OP_FCHMOD), never through it */
static cap_rights_t *dir_rights(cap_rights_t *r, unsigned p)
{
    cap_rights_init(r, CAP_FSTAT, CAP_FSTATAT, CAP_FSTATFS, CAP_FCNTL, CAP_FCHDIR, CAP_LOOKUP, CAP_SEEK, CAP_EVENT);
    if (p & P_R)
        cap_rights_set(r, CAP_READ, CAP_FPATHCONF);
    if (p & P_W)
        cap_rights_set(r, CAP_WRITE, CAP_FTRUNCATE, CAP_FSYNC, CAP_FUTIMES, CAP_FUTIMESAT, CAP_FLOCK);
    if (p & P_C)
        cap_rights_set(r, CAP_UNLINKAT, CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET, CAP_FCHOWN, CAP_FCHOWNAT,
                       CAP_BINDAT, CAP_SYMLINKAT, CAP_LINKAT_SOURCE, CAP_LINKAT_TARGET);
    if (p & P_W && p & P_C)
        cap_rights_set(r, CAP_CONNECTAT);
    if (p & P_X)
        cap_rights_set(r, CAP_FEXECVE);
    return r;
}

static int limit_dir(int fd, unsigned p, int fl)
{
    struct stat st;
    if (fstat(fd, &st) != 0)
        return -1;
    if (!S_ISDIR(st.st_mode))
        return limit_file(fd, fl);
    cap_rights_t r;
    return cap_rights_limit(fd, dir_rights(&r, p));
}

/* A file handed to titer: the rights of the mode it was opened with, and no CAP_LOOKUP (openat(fd, "",
 * O_EMPTY_PATH) would open it again with another mode) and no CAP_FCHMOD (OP_FCHMOD); fchown stays for a file opened
 * for writing (a file written whole gets the old one's owner). */
static int limit_file(int fd, int fl)
{
    cap_rights_t r;
    cap_rights_init(&r, CAP_FSTAT, CAP_FSTATFS, CAP_FCNTL, CAP_SEEK, CAP_EVENT, CAP_FLOCK, CAP_FPATHCONF);
    int am = fl & O_ACCMODE;
    if (fl & O_EXEC)
        cap_rights_set(&r, CAP_FEXECVE);
    else if (am == O_RDONLY || am == O_RDWR)
        cap_rights_set(&r, CAP_READ, CAP_MMAP_R);
    if (!(fl & O_EXEC) && (am == O_WRONLY || am == O_RDWR))
        cap_rights_set(&r, CAP_WRITE, CAP_FTRUNCATE, CAP_FSYNC, CAP_FUTIMES, CAP_FCHOWN, CAP_MMAP_W);
    return cap_rights_limit(fd, &r);
}

/* a directory above a rule, opened with O_PATH: fstat(2) alone. Nothing is opened through it (FreeBSD's openat(2)
 * asks CAP_READ for O_PATH, given to no directory above a rule): the next name of a walk is asked of the helper.
 * Landlock does not restrict O_PATH and fstat on Linux, nor unveil(2) the lookups above a path */
static int limit_lookup(int fd)
{
    cap_rights_t r;
    cap_rights_init(&r, CAP_FSTAT, CAP_FCNTL);
    return cap_rights_limit(fd, &r);
}

/* ---- messages ---- */

static void bufs(int fd)
{
    int sz = SOCK_BUF;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz);
}

static ssize_t send_iov(int fd, struct iovec *iov, int n, int pass_fd)
{
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } u;
    struct msghdr m = { .msg_iov = iov, .msg_iovlen = n };
    if (pass_fd >= 0) {
        memset(&u, 0, sizeof u);
        m.msg_control = u.b;
        m.msg_controllen = sizeof u.b;
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &pass_fd, sizeof(int));
    }
    ssize_t r;
    do
        r = sendmsg(fd, &m, MSG_NOSIGNAL);
    while (r < 0 && errno == EINTR);
    return r;
}

static ssize_t recv_iov(int fd, struct iovec *iov, int n, int *got_fd)
{
    union { struct cmsghdr h; char b[CMSG_SPACE(sizeof(int))]; } u;
    struct msghdr m = { .msg_iov = iov, .msg_iovlen = n, .msg_control = u.b, .msg_controllen = sizeof u.b };
    ssize_t r;
    do
        r = recvmsg(fd, &m, MSG_CMSG_CLOEXEC);
    while (r < 0 && errno == EINTR);
    *got_fd = -1;
    if (r > 0)
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
            if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS)
                memcpy(got_fd, CMSG_DATA(c), sizeof(int));
    return r;
}

/* ---- the helper ---- */

static void put(char *out, size_t *n, const void *p, size_t l)
{
    if (*n + l <= MSG_MAX - sizeof(rep)) {
        memcpy(out + *n, p, l);
        *n += l;
    }
}

static int64_t do_sendmsg(int fd, int flags, const char *d, size_t n)
{
    uint32_t nl, cl;
    if (n < 8)
        return errno = EINVAL, -1;
    memcpy(&nl, d, 4);
    memcpy(&cl, d + 4, 4);
    if ((size_t)nl + cl + 8 > n)
        return errno = EINVAL, -1;
    /* the destination: an address of the network; a socket of the file system only the system log's (its path is
     * not walked here: titer connects to the others, connect checks them) */
    struct sockaddr_storage to;
    if (nl > sizeof to || (nl && nl < 2))
        return errno = EINVAL, -1;
    memset(&to, 0, sizeof to);
    memcpy(&to, d + 8, nl);
    if (nl && to.ss_family == AF_UNIX) {
        const struct sockaddr_un *un = (const struct sockaddr_un *)&to;
        char p[sizeof un->sun_path + 1];
        snprintf(p, sizeof p, "%.*s", (int)sizeof un->sun_path, un->sun_path);
        if (strcmp(p, "/var/run/log") && strcmp(p, "/var/run/logpriv") && strcmp(p, "/dev/log"))
            return errno = EACCES, -1;
    }
    /* the control data: of IP and IPv6 alone (the source address of a datagram); never of SOL_SOCKET, whose
     * SCM_RIGHTS would name the helper's own descriptors */
    _Alignas(struct cmsghdr) char ctl[512];
    if (cl > sizeof ctl)
        return errno = EINVAL, -1;
    memcpy(ctl, d + 8 + nl, cl);
    struct iovec iov = { (void *)(uintptr_t)(d + 8 + nl + cl), n - 8 - nl - cl };
    struct msghdr m = { .msg_name = nl ? &to : NULL, .msg_namelen = nl, .msg_iov = &iov, .msg_iovlen = 1,
                        .msg_control = cl ? ctl : NULL, .msg_controllen = cl };
    for (size_t off = 0; off < cl;) {
        struct cmsghdr h;
        if (cl - off < sizeof h)
            return errno = EINVAL, -1;
        memcpy(&h, ctl + off, sizeof h);
        if (h.cmsg_len < sizeof h || h.cmsg_len > cl - off ||
            (h.cmsg_level != IPPROTO_IP && h.cmsg_level != IPPROTO_IPV6))
            return errno = EINVAL, -1;
        off += _ALIGN(h.cmsg_len);
    }
    return sendmsg(fd, &m, flags | MSG_NOSIGNAL);
}

static int64_t do_gai(const char *host, const char *serv, const char *d, size_t n, char *out, size_t *on)
{
    struct addrinfo h, *res = NULL;
    memset(&h, 0, sizeof h);
    if (n >= 4 * sizeof(int32_t)) {
        int32_t v[4];
        memcpy(v, d, sizeof v);
        h.ai_flags = v[0];
        h.ai_family = v[1];
        h.ai_socktype = v[2];
        h.ai_protocol = v[3];
    }
    int rc = getaddrinfo(host, serv, n ? &h : NULL, &res);
    if (rc)
        return rc;
    for (struct addrinfo *a = res; a; a = a->ai_next) {
        int32_t v[6] = { a->ai_flags, a->ai_family, a->ai_socktype, a->ai_protocol, (int32_t)a->ai_addrlen,
                         a->ai_canonname ? (int32_t)strlen(a->ai_canonname) + 1 : 0 };
        put(out, on, v, sizeof v);
        put(out, on, a->ai_addr, a->ai_addrlen);
        if (v[5])
            put(out, on, a->ai_canonname, (size_t)v[5]);
    }
    freeaddrinfo(res);
    return 0;
}

static void put_sa(char *out, size_t *on, const struct sockaddr *sa)
{
    uint8_t l = sa ? sa->sa_len : 0;
    put(out, on, &l, 1);
    if (l)
        put(out, on, sa, l);
}

static int64_t do_ifaddrs(char *out, size_t *on)
{
    struct ifaddrs *all;
    if (getifaddrs(&all) != 0)
        return -1;
    for (struct ifaddrs *i = all; i; i = i->ifa_next) {
        uint32_t fl = i->ifa_flags;
        uint8_t nl = (uint8_t)strnlen(i->ifa_name, IFNAMSIZ);
        put(out, on, &fl, 4);
        put(out, on, &nl, 1);
        put(out, on, i->ifa_name, nl);
        put_sa(out, on, i->ifa_addr);
        put_sa(out, on, i->ifa_netmask);
        put_sa(out, on, i->ifa_dstaddr);
        uint8_t hd = i->ifa_data && i->ifa_addr && i->ifa_addr->sa_family == AF_LINK;
        put(out, on, &hd, 1);
        if (hd)
            put(out, on, i->ifa_data, sizeof(struct if_data));
    }
    freeifaddrs(all);
    return 0;
}

/* the path of a descriptor titer sent (F_KINFO, which capability mode refuses titer itself): 0, or an errno */
static int fd_path(int fd, char *out)
{
    struct kinfo_file kf;
    memset(&kf, 0, sizeof kf);
    kf.kf_structsize = sizeof kf;
    if (fcntl(fd, F_KINFO, &kf) != 0)
        return errno;
    if (kf.kf_path[0] != '/')
        return ENOENT;                      /* no name known for it (removed, or not in the name cache) */
    snprintf(out, PATH_MAX, "%s", kf.kf_path);
    return 0;
}

static int64_t serve_one(const req *q, const char *s1, const char *s2, const char *d, int in_fd, char *out,
                         size_t *on, int *out_fd)
{
    char real[PATH_MAX], real2[PATH_MAX];
    int e, dfd = -1, dfd2 = -1;
    const char *b = NULL, *b2 = NULL;
    int64_t r;
    *on = 0;
    *out_fd = -1;
    switch (q->op) {
    case OP_OPEN: {
        int fl = q->a;
        struct stat st;
        unsigned need = (fl & O_ACCMODE) == O_RDONLY ? P_R : (fl & O_ACCMODE) == O_WRONLY ? P_W : P_R | P_W;
        if (fl & O_EXEC) {                  /* to run or search, read alone: never with a write, a truncation */
            if ((fl & O_ACCMODE) != O_RDONLY || (fl & O_TRUNC))
                return errno = EINVAL, -1;
            need = P_X;
        }
        if (fl & O_TRUNC)
            need |= P_W;
        bool nofollow = fl & O_NOFOLLOW;
        if ((fl & O_CREAT) && ((e = resolve(s1, !nofollow, real)) || lstat(real, &st) != 0))
            need |= P_C;
        /* a directory above a rule, asked as the step of a walk that examines what is there (O_PATH | O_NOFOLLOW,
         * no O_DIRECTORY: the walk to titer system's accepted plans): fstat alone. Any other open of it stays refused
         * (the licence's walk takes that refusal to go on by name) */
        bool lookup = false;
        if ((e = allow_at(s1, !nofollow, need, real, &dfd, &b))) {
            if (e != EACCES || (fl & (O_PATH | O_NOFOLLOW | O_DIRECTORY | O_CREAT | O_TRUNC | O_EXEC | O_ACCMODE)) !=
                (O_PATH | O_NOFOLLOW) || resolve(s1, !nofollow, real) != 0)
                return errno = e, -1;
            if (!above_rule(real)) {
                /* a name missing in a directory above a rule: ENOENT, as the walk finds it without the helper
                 * (Landlock does not hide it either); the walk then knows the directory is not there */
                char up[PATH_MAX];
                snprintf(up, sizeof up, "%s", real);
                char *sl = strrchr(up, '/');
                if (sl && sl != up)
                    *sl = '\0';
                else
                    snprintf(up, sizeof up, "/");
                struct stat ms;
                if (above_rule(up) && lstat(real, &ms) != 0 && errno == ENOENT)
                    e = ENOENT;
                return errno = e, -1;
            }
            if ((e = parent_at(real, &dfd, &b)))
                return errno = e, -1;
            lookup = true;
        }
        if ((fl & O_CREAT) && !(need & P_C)) {      /* there at the check: no file made without the right "c" */
            if (fl & O_EXCL) {
                close(dfd);
                return errno = EEXIST, -1;
            }
            fl &= ~O_CREAT;                     /* removed since: ENOENT, not a file made */
        }
        /* resolved: no link left to follow; the permission bits alone (no set-user-ID, set-group-ID, sticky) */
        int fd = openat(dfd, b, fl | O_NOFOLLOW | O_CLOEXEC, (mode_t)q->b & ACCESSPERMS);
        e = errno;
        close(dfd);
        errno = e;
        if (fd >= 0 && (lookup ? limit_lookup(fd) : limit_dir(fd, perms_of(real), fl)) != 0) {
            e = errno;
            close(fd);
            return errno = e, -1;
        }
        *out_fd = fd;
        return fd < 0 ? -1 : 0;
    }
    case OP_STAT: {
        struct stat st;
        if ((e = allow_at(s1, q->a, 0, real, &dfd, &b)))
            return errno = e, -1;
        r = fstatat(dfd, b, &st, AT_SYMLINK_NOFOLLOW);     /* a followed path was resolved: no link left */
        e = errno;
        close(dfd);
        if (r != 0)
            return errno = e, -1;
        put(out, on, &st, sizeof st);
        return 0;
    }
    case OP_ACCESS:
        if ((e = allow_at(s1, !(q->b & AT_SYMLINK_NOFOLLOW), (q->a & R_OK ? P_R : 0) | (q->a & W_OK ? P_W : 0) |
                       (q->a & X_OK ? P_X : 0), real, &dfd, &b)))
            return errno = e, -1;
        r = faccessat(dfd, b, q->a, (q->b & AT_EACCESS) | AT_RESOLVE_BENEATH);
        break;
    case OP_REALPATH:
        if ((e = allow(s1, true, 0, real)))
            return errno = e, -1;
        put(out, on, real, strlen(real) + 1);
        return 0;
    case OP_READLINK: {
        if ((e = allow_at(s1, false, 0, real, &dfd, &b)))
            return errno = e, -1;
        ssize_t l = readlinkat(dfd, b, real2, sizeof real2);
        if (l >= 0)
            put(out, on, real2, (size_t)l);
        r = l;
        break;
    }
    case OP_UNLINK:
        if ((e = allow_at(s1, false, P_C, real, &dfd, &b)))
            return errno = e, -1;
        r = unlinkat(dfd, b, q->a & AT_REMOVEDIR);
        break;
    case OP_MKDIR:
        if ((e = allow_at(s1, false, P_C, real, &dfd, &b)))
            return errno = e, -1;
        r = mkdirat(dfd, b, (mode_t)q->a & ACCESSPERMS);
        break;
    case OP_CHMOD:
        if ((e = allow_at(s1, true, P_W, real, &dfd, &b)))
            return errno = e, -1;
        r = fchmodat(dfd, b, (mode_t)q->a & ACCESSPERMS, AT_SYMLINK_NOFOLLOW);
        break;
    case OP_RENAME:
        if ((e = allow_at(s1, false, P_C, real, &dfd, &b)))
            return errno = e, -1;
        if ((e = allow_at(s2, false, P_C, real2, &dfd2, &b2))) {
            close(dfd);
            return errno = e, -1;
        }
        r = renameat(dfd, b, dfd2, b2);
        e = errno;
        close(dfd2);
        errno = e;
        break;
    case OP_STATFS: {
        struct statfs sf;
        int fd;
        if ((e = allow_at(s1, true, 0, real, &dfd, &b)))
            return errno = e, -1;
        fd = openat(dfd, b, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        r = fd >= 0 ? fstatfs(fd, &sf) : -1;
        if (fd >= 0)
            close(fd);
        if (r == 0)
            put(out, on, &sf, sizeof sf);
        break;
    }
    case OP_STATVFS: {
        struct statvfs sv;
        int fd;
        if ((e = allow_at(s1, true, 0, real, &dfd, &b)))
            return errno = e, -1;
        fd = openat(dfd, b, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0 && errno == ENOTDIR)
            fd = openat(dfd, b, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        r = fd >= 0 ? fstatvfs(fd, &sv) : -1;
        if (fd >= 0)
            close(fd);
        if (r == 0)
            put(out, on, &sv, sizeof sv);
        break;
    }
    case OP_CONNECT:
    case OP_BIND: {
        if (in_fd < 0 || q->n3 < 2 || q->n3 > sizeof(struct sockaddr_storage))
            return errno = EBADF, -1;
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof ss);          /* a path of sun_len without its NUL (SUN_LEN) ends with the zeros */
        memcpy(&ss, d, q->n3);
        if (ss.ss_family == AF_UNIX) {      /* a socket of the file system: "w" to connect, "c" to make */
            struct sockaddr_un *un = (struct sockaddr_un *)&ss;
            char p[sizeof un->sun_path + 1];
            snprintf(p, sizeof p, "%.*s", (int)sizeof un->sun_path, un->sun_path);
            /* syslogd's sockets are connected to, never bound: a titer that binds one while syslogd is down would
             * receive the other processes' messages */
            bool log_sock = q->op == OP_CONNECT &&
                            (!strcmp(p, "/var/run/log") || !strcmp(p, "/var/run/logpriv") || !strcmp(p, "/dev/log"));
            if (!log_sock) {                /* the socket's name relative to its walked directory */
                unsigned need = q->op == OP_CONNECT ? P_W : P_C;
                if ((e = allow_at(p, q->op == OP_CONNECT, need, real, &dfd, &b)))
                    return errno = e, -1;
                struct sockaddr_un rel = { .sun_family = AF_UNIX };
                if (strlen(b) >= sizeof rel.sun_path) {
                    close(dfd);
                    return errno = ENAMETOOLONG, -1;
                }
                /* connect(2) follows a link in the last name (bind does not). Through a directory descriptor of
                 * limited rights every lookup is strictly relative: a link to an absolute path or out through ".."
                 * is refused by the kernel (ENOTCAPABLE), so a name swapped for a link between the check and the
                 * call cannot lead outside the directory. A link to another name in it is still followed: where
                 * titer may make names in the directory ("c") but the directory itself does not give the right
                 * the call needs, such a link could reach a socket the rules do not give, and the call is refused.
                 * The name is a socket, no link, when the call is made. */
                cap_rights_t cr;
                char pd[PATH_MAX];
                snprintf(pd, sizeof pd, "%.*s", (int)(b - real - 1 > 0 ? b - real - 1 : 1), real);
                unsigned dp = perms_of(pd);
                struct stat ls;
                if (q->op == OP_CONNECT && (dp & P_C) && (dp & need) != need) {
                    close(dfd);
                    return errno = EACCES, -1;
                }
                e = 0;
                cap_rights_init(&cr, CAP_CONNECTAT, CAP_BINDAT, CAP_LOOKUP, CAP_FSTATAT);
                if (cap_rights_limit(dfd, &cr) != 0)
                    e = errno;
                else if (q->op == OP_CONNECT && fstatat(dfd, b, &ls, AT_SYMLINK_NOFOLLOW) != 0)
                    e = errno;
                else if (q->op == OP_CONNECT && !S_ISSOCK(ls.st_mode))
                    e = ECONNREFUSED;           /* what connect(2) gives for a name that is no socket */
                if (e) {
                    close(dfd);
                    return errno = e, -1;
                }
                snprintf(rel.sun_path, sizeof rel.sun_path, "%s", b);
                rel.sun_len = (uint8_t)SUN_LEN(&rel);
                r = q->op == OP_CONNECT ? connectat(dfd, in_fd, (struct sockaddr *)&rel, rel.sun_len)
                                        : bindat(dfd, in_fd, (struct sockaddr *)&rel, rel.sun_len);
                break;
            }
        }
        return q->op == OP_CONNECT ? connect(in_fd, (struct sockaddr *)&ss, q->n3)
                                   : bind(in_fd, (struct sockaddr *)&ss, q->n3);
    }
    case OP_SENDMSG:
        if (in_fd < 0)
            return errno = EBADF, -1;
        return do_sendmsg(in_fd, q->a, d, q->n3);
    case OP_GETADDRINFO:
        return do_gai(q->n1 ? s1 : NULL, q->n2 ? s2 : NULL, d, q->n3, out, on);
    case OP_GETIFADDRS:
        return do_ifaddrs(out, on);
    case OP_SYSCTL:
    case OP_SYSCTLBYNAME: {
        size_t l = (size_t)q->a;
        if (l > MSG_MAX - sizeof(rep) - sizeof(uint64_t))
            l = MSG_MAX - sizeof(rep) - sizeof(uint64_t);
        char *v = q->b ? out + sizeof(uint64_t) : NULL;
        int sr = q->op == OP_SYSCTL ? sysctl((const int *)(const void *)d, q->n3 / sizeof(int), v, &l, NULL, 0)
                                    : sysctlbyname(s1, v, &l, NULL, 0);
        if (sr != 0 && errno != ENOMEM)
            return -1;
        uint64_t l64 = l;
        memcpy(out, &l64, sizeof l64);
        *on = sizeof l64 + (v ? l : 0);
        return sr;
    }
    case OP_IFINDEX:
        return if_nametoindex(s1);
    case OP_ROUTEIF: {                      /* dev: the interface of a route, read only (RTM_GET), src/egress.c */
        struct sockaddr_storage ss;
        int fibs = 1;
        size_t fl = sizeof fibs;
        if (sysctlbyname("net.fibs", &fibs, &fl, NULL, 0) != 0)
            fibs = 1;
        if (q->a < 0 || q->a >= fibs || q->n3 > sizeof ss)
            return errno = EINVAL, -1;
        memset(&ss, 0, sizeof ss);
        memcpy(&ss, d, q->n3);
        if (!((ss.ss_family == AF_INET && q->n3 == sizeof(struct sockaddr_in)) ||
              (ss.ss_family == AF_INET6 && q->n3 == sizeof(struct sockaddr_in6))) || ss.ss_len != q->n3)
            return errno = EINVAL, -1;
        return egress_route_ifindex(q->a, (const struct sockaddr *)&ss);
    }
    case OP_OPENAT:
    case OP_MKDIRAT: {                      /* a name in a directory titer holds: the directory's path and the name */
        struct stat ds, ps;
        if (in_fd < 0 || fstat(in_fd, &ds) != 0 || !S_ISDIR(ds.st_mode))
            return errno = in_fd < 0 ? EBADF : ENOTDIR, -1;
        if ((e = fd_path(in_fd, real2)) != 0)
            return errno = e, -1;
        /* the path names that directory still (not one moved or made in its place) */
        if (stat(real2, &ps) != 0 || ps.st_dev != ds.st_dev || ps.st_ino != ds.st_ino)
            return errno = ENOENT, -1;
        char full[PATH_MAX];
        if (s1[0] == '/' || snprintf(full, sizeof full, "%s/%s", strcmp(real2, "/") ? real2 : "", s1) >= (int)sizeof full)
            return errno = s1[0] == '/' ? EINVAL : ENAMETOOLONG, -1;
        req q2 = { q->op == OP_OPENAT ? OP_OPEN : OP_MKDIR, q->a, q->b, (uint32_t)strlen(full) + 1, 0, 0 };
        return serve_one(&q2, full, NULL, NULL, -1, out, on, out_fd);
    }
    case OP_FCHMOD: {                       /* a file titer holds: its path, opened again here and checked */
        struct stat fs, ns;
        if (in_fd < 0 || fstat(in_fd, &fs) != 0)
            return errno = EBADF, -1;
        if ((e = fd_path(in_fd, real2)) != 0 || (e = allow_at(real2, false, P_W, real, &dfd, &b)) != 0)
            return errno = e, -1;
        int fd = openat(dfd, b, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC | (S_ISDIR(fs.st_mode) ? O_DIRECTORY : 0));
        e = errno;
        close(dfd);
        if (fd < 0)
            return errno = e, -1;
        if (fstat(fd, &ns) != 0 || ns.st_dev != fs.st_dev || ns.st_ino != fs.st_ino) {
            close(fd);
            return errno = ENOENT, -1;          /* the name is another file's now */
        }
        r = fchmod(fd, (mode_t)q->a & ACCESSPERMS);
        e = errno;
        close(fd);
        return errno = e, r;
    }
    case OP_KENV: {                         /* a variable read, never set */
        char v[KENV_MVALLEN + 1];
        int l = kenv(KENV_GET, s1, v, sizeof v);
        if (l > 0)
            put(out, on, v, (size_t)l);
        return l;
    }
    default:
        return errno = ENOSYS, -1;
    }
    e = errno;                              /* the cases that break: the call's result, its directory closed */
    if (dfd >= 0)
        close(dfd);
    errno = e;
    return r;
}

static void *serve(void *arg)
{
    int ch = (int)(intptr_t)arg;
    char *in = malloc(MSG_MAX + 1), *out = malloc(MSG_MAX);
    while (in && out) {
        req q;
        struct iovec iv[2] = { { &q, sizeof q }, { in, MSG_MAX } };
        int fd;
        ssize_t r = recv_iov(ch, iv, 2, &fd);
        if (r < (ssize_t)sizeof q)
            break;
        size_t body = (size_t)r - sizeof q;
        in[body] = '\0';                    /* never read past what came, whatever the lengths say */
        bool path1 = q.op != OP_CHANNEL && q.op != OP_CONNECT && q.op != OP_BIND && q.op != OP_SENDMSG &&
                     q.op != OP_GETADDRINFO && q.op != OP_GETIFADDRS && q.op != OP_SYSCTL && q.op != OP_FCHMOD &&
                     q.op != OP_ROUTEIF;
        if ((size_t)q.n1 + q.n2 + q.n3 != body || (q.n1 && in[q.n1 - 1]) || (q.n2 && in[q.n1 + q.n2 - 1]) ||
            (path1 && q.n1 < 2) || (q.op == OP_RENAME && q.n2 < 2)) {   /* a name the call takes: not empty */
            if (fd >= 0)
                close(fd);
            break;
        }
        size_t on;
        int ofd;
        errno = 0;
        rep p = { 0, 0, 0 };
        p.ret = serve_one(&q, in, in + q.n1, in + q.n1 + q.n2, fd, out, &on, &ofd);
        p.err = errno;
        p.n = (uint32_t)on;
        if (fd >= 0)
            close(fd);
        struct iovec ov[2] = { { &p, sizeof p }, { out, on } };
        ssize_t s = send_iov(ch, ov, 2, ofd);
        if (ofd >= 0)
            close(ofd);
        if (s < 0)
            break;
    }
    free(in);
    free(out);
    close(ch);
    return NULL;
}

static _Noreturn void helper(int master)
{
    signal(SIGINT, SIG_IGN);
    signal(SIGHUP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGUSR1, SIG_IGN);
    signal(SIGUSR2, SIG_IGN);
    if (master != 3) {
        dup2(master, 3);
        master = 3;
    }
    closefrom(4);                           /* listeners, clients, logs: titer's */
    setproctitle("sandbox helper");
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    for (;;) {
        req q;
        struct iovec iv = { &q, sizeof q };
        int fd;
        ssize_t r = recv_iov(master, &iv, 1, &fd);
        if (r <= 0)
            _exit(0);                       /* titer ended */
        pthread_t t;
        if (fd >= 0 && (q.op != OP_CHANNEL ||
                        pthread_create(&t, &at, serve, (void *)(intptr_t)fd) != 0))
            close(fd);
    }
}

/* ---- titer's side ---- */

static void lost(void)
{
    static atomic_flag once = ATOMIC_FLAG_INIT;
    if (!atomic_flag_test_and_set(&once)) {
        log_error("sandbox: the helper process ended; titer stops (its supervisor starts it again)");
        kill(getpid(), SIGTERM);
    }
}

static void drop_channel(void *p) { close((int)(intptr_t)p - 1); }

/* the helper's process descriptor: readable (POLLHUP) when it ends, also while titer makes no request */
static void *watch(void *arg)
{
    struct pollfd p = { (int)(intptr_t)arg, POLLHUP, 0 };
    while (poll(&p, 1, -1) < 0 && errno == EINTR)
        ;
    lost();
    return NULL;
}

static int channel(void)
{
    if (t_ch >= 0)
        return t_ch;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0)
        return -1;
    bufs(sv[0]);
    bufs(sv[1]);
    req q = { OP_CHANNEL, 0, 0, 0, 0, 0 };
    struct iovec iv = { &q, sizeof q };
    pthread_mutex_lock(&g_master_mu);
    ssize_t r = send_iov(g_master, &iv, 1, sv[1]);
    pthread_mutex_unlock(&g_master_mu);
    close(sv[1]);
    if (r < 0) {
        close(sv[0]);
        lost();
        errno = EIO;
        return -1;
    }
    t_ch = sv[0];
    pthread_setspecific(g_key, (void *)(intptr_t)(sv[0] + 1));
    return t_ch;
}

/* a request to the helper: its result with errno; out (up to outmax) and *outn, *fd_out an opened descriptor */
int64_t capsicum_call(uint32_t op, int32_t a, int32_t b, const char *s1, const char *s2, const void *d, size_t dn,
                    int fd, void *out, size_t outmax, size_t *outn, int *fd_out)
{
    int ch = channel();
    if (ch < 0)
        return -1;
    req q = { op, a, b, s1 ? (uint32_t)strlen(s1) + 1 : 0, s2 ? (uint32_t)strlen(s2) + 1 : 0, (uint32_t)dn };
    if (sizeof q + q.n1 + q.n2 + dn > MSG_MAX)
        return errno = EMSGSIZE, -1;
    struct iovec iv[4] = { { &q, sizeof q }, { (void *)(uintptr_t)s1, q.n1 }, { (void *)(uintptr_t)s2, q.n2 },
                           { (void *)(uintptr_t)d, dn } };
    if (send_iov(ch, iv, 4, fd) < 0) {
        lost();
        return errno = EIO, -1;
    }
    rep p;
    struct iovec ov[2] = { { &p, sizeof p }, { out, outmax } };
    int got;
    ssize_t r = recv_iov(ch, ov, out ? 2 : 1, &got);
    if (r < (ssize_t)sizeof p) {
        if (got >= 0)
            close(got);
        lost();
        return errno = EIO, -1;
    }
    if (outn)
        *outn = (size_t)r - sizeof p;
    if (fd_out)
        *fd_out = got;
    else if (got >= 0)
        close(got);
    errno = p.err;
    return p.ret;
}

/* Every file and directory titer holds before capability mode (the access log and its directory, the state and
 * licence directories, the logs) is limited as the helper's descriptors are: a directory to the rights of its
 * rules' permissions (dir_rights), a file loses making, mode changes and the lookup that opens it again. Rights
 * only shrink. Sockets, pipes, kqueues and devices (/dev/pf: src/pfnat.c, the BPF device: src/fwlog.c) are left alone. */
static bool limit_own(char *err, size_t errlen)
{
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_FILEDESC, (int)getpid() };
    size_t len = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0) != 0) {
        snprintf(err, errlen, "seccomp: the descriptors of titer (kern.proc.filedesc): %s", strerror(errno));
        return false;
    }
    len += len / 4 + 4096;                          /* room for what opens meanwhile */
    char *buf = malloc(len);
    if (!buf || sysctl(mib, 4, buf, &len, NULL, 0) != 0) {
        snprintf(err, errlen, "seccomp: the descriptors of titer (kern.proc.filedesc): %s", strerror(buf ? errno : ENOMEM));
        free(buf);
        return false;
    }
    bool ok = true;
    for (size_t at = 0; at + sizeof(int) <= len && ok;) {
        const struct kinfo_file *kf = (const struct kinfo_file *)(const void *)(buf + at);
        if (kf->kf_structsize <= 0 || at + (size_t)kf->kf_structsize > len)
            break;
        at += (size_t)kf->kf_structsize;
        if (kf->kf_fd < 0 || kf->kf_type != KF_TYPE_VNODE ||
            (kf->kf_vnode_type != KF_VTYPE_VREG && kf->kf_vnode_type != KF_VTYPE_VDIR))
            continue;
        cap_rights_t r;
        if (cap_rights_get(kf->kf_fd, &r) != 0)
            continue;                               /* closed since the list was made */
        if (kf->kf_vnode_type == KF_VTYPE_VDIR) {
            /* a directory: what a directory of its rules gets from the helper (dir_rights; a path the rules do not
             * name: lookups and stat alone), and no more than it has */
            cap_rights_t want, drop;
            CAP_ALL(&drop);
            cap_rights_remove(&drop, dir_rights(&want, kf->kf_path[0] ? perms_of(kf->kf_path) : 0));
            cap_rights_remove(&r, &drop);
        } else {
            /* a file: no lookup (O_EMPTY_PATH would open it again with another mode), no mode change; CAP_MKDIRAT
             * and CAP_FCHMODAT include CAP_LOOKUP (sys/capsicum.h) */
            cap_rights_clear(&r, CAP_CREATE, CAP_MKDIRAT, CAP_FCHMOD, CAP_FCHMODAT);
        }
        if (cap_rights_limit(kf->kf_fd, &r) != 0 && errno != EBADF) {
            snprintf(err, errlen, "seccomp: limiting the rights of descriptor %d (%s): %s", kf->kf_fd, kf->kf_path,
                     strerror(errno));
            ok = false;
        }
    }
    free(buf);
    return ok;
}

bool capsicum_on(void) { return g_on; }

const struct utsname *capsicum_uname(void) { return &g_uname; }

bool capsicum_enter(char *err, size_t errlen)
{
    /* what the C library reads by itself, opened or read before capability mode */
    tzset();
    setpassent(1);
    setgroupent(1);
    getpwuid(getuid());
    getgrgid(getgid());
    uname(&g_uname);
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0 || pthread_key_create(&g_key, drop_channel)) {
        snprintf(err, errlen, "seccomp: the sandbox helper's socket: %s", strerror(errno));
        return false;
    }
    int pd;
    pid_t pid = pdfork(&pd, PD_CLOEXEC);
    if (pid < 0) {
        snprintf(err, errlen, "seccomp: pdfork of the sandbox helper: %s", strerror(errno));
        return false;
    }
    if (pid == 0) {
        close(sv[0]);
        helper(sv[1]);
    }
    close(sv[1]);
    g_master = sv[0];
    if (!limit_own(err, errlen))
        return false;
    if (cap_enter() != 0) {
        snprintf(err, errlen, "seccomp: cap_enter: %s", strerror(errno));
        return false;
    }
    g_on = true;
    if (g_ruled)
        setenv("TITER_LANDLOCK", "yes", 1);         /* landlock_explain: an EACCES of a path is the rules' */
    pthread_t w;
    sigset_t all, old;
    sigfillset(&all);
    pthread_sigmask(SIG_SETMASK, &all, &old);       /* titer's signals stay with its other threads */
    int pe = pthread_create(&w, NULL, watch, (void *)(intptr_t)pd);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    if (pe != 0) {
        snprintf(err, errlen, "seccomp: the thread watching the sandbox helper: %s", strerror(pe));
        return false;
    }
    pthread_detach(w);
    log_info("seccomp: capability mode (Capsicum); paths and connects through the sandbox helper, pid %d%s", (int)pid,
             g_ruled ? "" : ", every path allowed (landlock no)");
    return true;
}

#else
typedef int capsicum_none;                  /* not FreeBSD: nothing */
#endif
