/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The wrappers of the calls capability mode refuses (capsicum.h), linked into titer alone with the linker's
 * --wrap (Makefile CAP_WRAP): before capability mode, and in the helper, each is the call itself; in it, a call by
 * name (a path, or a name relative to the working directory; a name relative to a directory descriptor goes on
 * by itself, beneath that directory) and a connect, bind or send to an address is a request to the helper.
 */
#ifdef __FreeBSD__
#include <sys/types.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <net/if.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <kenv.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "capsicum.h"

int __real_open(const char *, int, ...);
int __real_openat(int, const char *, int, ...);
FILE *__real_fopen(const char *restrict, const char *restrict);
DIR *__real_opendir(const char *);
int __real_scandir(const char *, struct dirent ***, int (*)(const struct dirent *),
                   int (*)(const struct dirent **, const struct dirent **));
int __real_stat(const char *restrict, struct stat *restrict);
int __real_lstat(const char *restrict, struct stat *restrict);
int __real_fstatat(int, const char *, struct stat *, int);
int __real_access(const char *, int);
int __real_eaccess(const char *, int);
int __real_faccessat(int, const char *, int, int);
char *__real_realpath(const char *restrict, char *restrict);
ssize_t __real_readlink(const char *restrict, char *restrict, size_t);
int __real_unlink(const char *);
int __real_unlinkat(int, const char *, int);
int __real_rmdir(const char *);
int __real_mkdir(const char *, mode_t);
int __real_mkdirat(int, const char *, mode_t);
int __real_chmod(const char *, mode_t);
int __real_fchmod(int, mode_t);
int __real_rename(const char *, const char *);
int __real_renameat(int, const char *, int, const char *);
int __real_statfs(const char *, struct statfs *);
int __real_statvfs(const char *restrict, struct statvfs *restrict);
int __real_connect(int, const struct sockaddr *, socklen_t);
int __real_bind(int, const struct sockaddr *, socklen_t);
ssize_t __real_sendto(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
ssize_t __real_sendmsg(int, const struct msghdr *, int);
int __real_getaddrinfo(const char *, const char *, const struct addrinfo *, struct addrinfo **);
int __real_getifaddrs(struct ifaddrs **);
int __real___xuname(int, void *);
int __real_sysctl(const int *, u_int, void *, size_t *, const void *, size_t);
int __real_sysctlbyname(const char *, void *, size_t *, const void *, size_t);
unsigned int __real_if_nametoindex(const char *);
int __real_kenv(int, const char *, char *, int);

int __wrap_open(const char *, int, ...);
int __wrap_openat(int, const char *, int, ...);
FILE *__wrap_fopen(const char *restrict, const char *restrict);
DIR *__wrap_opendir(const char *);
int __wrap_scandir(const char *, struct dirent ***, int (*)(const struct dirent *),
                   int (*)(const struct dirent **, const struct dirent **));
int __wrap_stat(const char *restrict, struct stat *restrict);
int __wrap_lstat(const char *restrict, struct stat *restrict);
int __wrap_fstatat(int, const char *, struct stat *, int);
int __wrap_access(const char *, int);
int __wrap_eaccess(const char *, int);
int __wrap_faccessat(int, const char *, int, int);
char *__wrap_realpath(const char *restrict, char *restrict);
ssize_t __wrap_readlink(const char *restrict, char *restrict, size_t);
int __wrap_unlink(const char *);
int __wrap_unlinkat(int, const char *, int);
int __wrap_rmdir(const char *);
int __wrap_mkdir(const char *, mode_t);
int __wrap_mkdirat(int, const char *, mode_t);
int __wrap_chmod(const char *, mode_t);
int __wrap_fchmod(int, mode_t);
int __wrap_rename(const char *, const char *);
int __wrap_renameat(int, const char *, int, const char *);
int __wrap_statfs(const char *, struct statfs *);
int __wrap_statvfs(const char *restrict, struct statvfs *restrict);
int __wrap_connect(int, const struct sockaddr *, socklen_t);
int __wrap_bind(int, const struct sockaddr *, socklen_t);
ssize_t __wrap_sendto(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
ssize_t __wrap_sendmsg(int, const struct msghdr *, int);
int __wrap_getaddrinfo(const char *, const char *, const struct addrinfo *, struct addrinfo **);
int __wrap_getifaddrs(struct ifaddrs **);
int __wrap___xuname(int, void *);
int __wrap_sysctl(const int *, u_int, void *, size_t *, const void *, size_t);
int __wrap_sysctlbyname(const char *, void *, size_t *, const void *, size_t);
unsigned int __wrap_if_nametoindex(const char *);
int __wrap_kenv(int, const char *, char *, int);

/* a call by name: through the helper (a path, or a name relative to the working directory) */
static bool by_name(int dirfd, const char *path) { return capsicum_on() && path && (dirfd == AT_FDCWD || path[0] == '/'); }

static int h_open(const char *path, int flags, mode_t mode)
{
    int fd = -1;
    int64_t r = capsicum_call(OP_OPEN, flags, (int32_t)mode, path, NULL, NULL, 0, -1, NULL, 0, NULL, &fd);
    if (r < 0 || fd < 0)
        return -1;
    if (!(flags & O_CLOEXEC))
        fcntl(fd, F_SETFD, 0);
    return fd;
}

int __wrap_open(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    return capsicum_on() ? h_open(path, flags, mode) : __real_open(path, flags, mode);
}

int __wrap_openat(int dirfd, const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    if (by_name(dirfd, path))
        return h_open(path, flags, mode);
    if (capsicum_on() && (flags & O_CREAT) && path) {   /* a directory titer holds makes no file: the helper does */
        int fd = -1;
        if (capsicum_call(OP_OPENAT, flags, (int32_t)mode, path, NULL, NULL, 0, dirfd, NULL, 0, NULL, &fd) < 0 || fd < 0)
            return -1;
        if (!(flags & O_CLOEXEC))
            fcntl(fd, F_SETFD, 0);
        return fd;
    }
    return __real_openat(dirfd, path, flags, mode);
}

FILE *__wrap_fopen(const char *restrict path, const char *restrict mode)
{
    if (!capsicum_on())
        return __real_fopen(path, mode);
    int fl = strchr(mode, '+') ? O_RDWR : mode[0] == 'r' ? O_RDONLY : O_WRONLY;
    if (mode[0] == 'w')
        fl |= O_CREAT | O_TRUNC;
    else if (mode[0] == 'a')
        fl |= O_CREAT | O_APPEND;
    if (strchr(mode, 'e'))
        fl |= O_CLOEXEC;
    if (strchr(mode, 'x'))
        fl |= O_EXCL;
    int fd = h_open(path, fl, 0666);
    if (fd < 0)
        return NULL;
    char m[8];
    size_t k = 0;
    for (const char *c = mode; *c && k + 1 < sizeof m; c++)
        if (*c != 'x')
            m[k++] = *c;
    m[k] = '\0';
    FILE *f = fdopen(fd, m);
    if (!f) {
        int e = errno;
        close(fd);
        errno = e;
    }
    return f;
}

DIR *__wrap_opendir(const char *path)
{
    if (!capsicum_on())
        return __real_opendir(path);
    int fd = h_open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    DIR *d = fd < 0 ? NULL : fdopendir(fd);
    if (fd >= 0 && !d) {
        int e = errno;
        close(fd);
        errno = e;
    }
    return d;
}

int __wrap_scandir(const char *path, struct dirent ***list, int (*sel)(const struct dirent *),
                   int (*cmp)(const struct dirent **, const struct dirent **))
{
    if (!capsicum_on())
        return __real_scandir(path, list, sel, cmp);
    int fd = h_open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    int n = fdscandir(fd, list, sel, cmp);
    int e = errno;
    close(fd);
    errno = e;
    return n;
}

static int h_stat(const char *path, struct stat *st, bool follow)
{
    size_t n;
    int64_t r = capsicum_call(OP_STAT, follow, 0, path, NULL, NULL, 0, -1, st, sizeof *st, &n, NULL);
    return r < 0 ? -1 : n == sizeof *st ? 0 : (errno = EIO, -1);
}

int __wrap_stat(const char *restrict path, struct stat *restrict st)
{
    return capsicum_on() ? h_stat(path, st, true) : __real_stat(path, st);
}

int __wrap_lstat(const char *restrict path, struct stat *restrict st)
{
    return capsicum_on() ? h_stat(path, st, false) : __real_lstat(path, st);
}

int __wrap_fstatat(int dirfd, const char *path, struct stat *st, int flag)
{
    return by_name(dirfd, path) ? h_stat(path, st, !(flag & AT_SYMLINK_NOFOLLOW))
                                : __real_fstatat(dirfd, path, st, flag);
}

static int h_access(const char *path, int mode, int flag)
{
    return (int)capsicum_call(OP_ACCESS, mode, flag, path, NULL, NULL, 0, -1, NULL, 0, NULL, NULL);
}

int __wrap_access(const char *path, int mode) { return capsicum_on() ? h_access(path, mode, 0) : __real_access(path, mode); }

int __wrap_eaccess(const char *path, int mode)
{
    return capsicum_on() ? h_access(path, mode, AT_EACCESS) : __real_eaccess(path, mode);
}

int __wrap_faccessat(int dirfd, const char *path, int mode, int flag)
{
    return by_name(dirfd, path) ? h_access(path, mode, flag) : __real_faccessat(dirfd, path, mode, flag);
}

char *__wrap_realpath(const char *restrict path, char *restrict out)
{
    if (!capsicum_on())
        return __real_realpath(path, out);
    char buf[PATH_MAX];
    size_t n;
    if (capsicum_call(OP_REALPATH, 0, 0, path, NULL, NULL, 0, -1, buf, sizeof buf, &n, NULL) < 0)
        return NULL;
    if (!n || buf[n - 1])
        return errno = EIO, NULL;
    if (!out && !(out = malloc(n)))
        return NULL;
    memcpy(out, buf, n);
    return out;
}

ssize_t __wrap_readlink(const char *restrict path, char *restrict buf, size_t len)
{
    if (!capsicum_on())
        return __real_readlink(path, buf, len);
    char t[PATH_MAX];
    size_t n;
    if (capsicum_call(OP_READLINK, 0, 0, path, NULL, NULL, 0, -1, t, sizeof t, &n, NULL) < 0)
        return -1;
    if (n > len)
        n = len;
    memcpy(buf, t, n);
    return (ssize_t)n;
}

static int h_unlink(const char *path, int flag)
{
    return (int)capsicum_call(OP_UNLINK, flag, 0, path, NULL, NULL, 0, -1, NULL, 0, NULL, NULL);
}

int __wrap_unlink(const char *path) { return capsicum_on() ? h_unlink(path, 0) : __real_unlink(path); }
int __wrap_rmdir(const char *path) { return capsicum_on() ? h_unlink(path, AT_REMOVEDIR) : __real_rmdir(path); }

int __wrap_unlinkat(int dirfd, const char *path, int flag)
{
    return by_name(dirfd, path) ? h_unlink(path, flag) : __real_unlinkat(dirfd, path, flag);
}

int __wrap_mkdir(const char *path, mode_t mode)
{
    return capsicum_on() ? (int)capsicum_call(OP_MKDIR, (int32_t)mode, 0, path, NULL, NULL, 0, -1, NULL, 0, NULL, NULL)
                : __real_mkdir(path, mode);
}

int __wrap_mkdirat(int dirfd, const char *path, mode_t mode)
{
    if (by_name(dirfd, path))
        return (int)capsicum_call(OP_MKDIR, (int32_t)mode, 0, path, NULL, NULL, 0, -1, NULL, 0, NULL, NULL);
    return capsicum_on() && path ? (int)capsicum_call(OP_MKDIRAT, (int32_t)mode, 0, path, NULL, NULL, 0, dirfd, NULL, 0,
                                                      NULL, NULL)
                                 : __real_mkdirat(dirfd, path, mode);
}

int __wrap_chmod(const char *path, mode_t mode)
{
    return capsicum_on() ? (int)capsicum_call(OP_CHMOD, (int32_t)mode, 0, path, NULL, NULL, 0, -1, NULL, 0, NULL, NULL)
                : __real_chmod(path, mode);
}

/* no descriptor of titer's changes a mode in capability mode (src/capsicum.c limit_file): the helper does */
int __wrap_fchmod(int fd, mode_t mode)
{
    return capsicum_on() ? (int)capsicum_call(OP_FCHMOD, (int32_t)mode, 0, NULL, NULL, NULL, 0, fd, NULL, 0, NULL, NULL)
                         : __real_fchmod(fd, mode);
}

int __wrap_rename(const char *from, const char *to)
{
    return capsicum_on() ? (int)capsicum_call(OP_RENAME, 0, 0, from, to, NULL, 0, -1, NULL, 0, NULL, NULL) : __real_rename(from, to);
}

int __wrap_renameat(int fd1, const char *from, int fd2, const char *to)
{
    return by_name(fd1, from) && by_name(fd2, to) ?
           (int)capsicum_call(OP_RENAME, 0, 0, from, to, NULL, 0, -1, NULL, 0, NULL, NULL) : __real_renameat(fd1, from, fd2, to);
}

int __wrap_statfs(const char *path, struct statfs *sf)
{
    if (!capsicum_on())
        return __real_statfs(path, sf);
    size_t n;
    int64_t r = capsicum_call(OP_STATFS, 0, 0, path, NULL, NULL, 0, -1, sf, sizeof *sf, &n, NULL);
    return r < 0 ? -1 : n == sizeof *sf ? 0 : (errno = EIO, -1);
}

int __wrap_statvfs(const char *restrict path, struct statvfs *restrict sv)
{
    if (!capsicum_on())
        return __real_statvfs(path, sv);
    size_t n;
    int64_t r = capsicum_call(OP_STATVFS, 0, 0, path, NULL, NULL, 0, -1, sv, sizeof *sv, &n, NULL);
    return r < 0 ? -1 : n == sizeof *sv ? 0 : (errno = EIO, -1);
}

int __wrap_connect(int fd, const struct sockaddr *sa, socklen_t len)
{
    return capsicum_on() ? (int)capsicum_call(OP_CONNECT, 0, 0, NULL, NULL, sa, len, fd, NULL, 0, NULL, NULL)
                : __real_connect(fd, sa, len);
}

int __wrap_bind(int fd, const struct sockaddr *sa, socklen_t len)
{
    return capsicum_on() ? (int)capsicum_call(OP_BIND, 0, 0, NULL, NULL, sa, len, fd, NULL, 0, NULL, NULL) : __real_bind(fd, sa, len);
}

/* a datagram to an address: the address, the control data and the bytes in one request */
static ssize_t h_send(int fd, const void *name, socklen_t nl, const void *ctl, socklen_t cl, const struct iovec *iov,
                      int n_iov, int flags)
{
    size_t total = 8 + nl + cl;
    for (int i = 0; i < n_iov; i++)
        total += iov[i].iov_len;
    if (total > MSG_MAX - sizeof(struct cap_req))
        return errno = EMSGSIZE, -1;
    char *b = malloc(total);
    if (!b)
        return -1;
    uint32_t l32[2] = { nl, cl };
    memcpy(b, l32, 8);
    memcpy(b + 8, name, nl);
    if (cl)
        memcpy(b + 8 + nl, ctl, cl);
    size_t k = 8 + nl + cl;
    for (int i = 0; i < n_iov; i++) {
        memcpy(b + k, iov[i].iov_base, iov[i].iov_len);
        k += iov[i].iov_len;
    }
    ssize_t r = (ssize_t)capsicum_call(OP_SENDMSG, flags & ~MSG_NOSIGNAL, 0, NULL, NULL, b, total, fd, NULL, 0, NULL, NULL);
    int e = errno;
    free(b);
    errno = e;
    return r;
}

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *to, socklen_t tl)
{
    if (!capsicum_on() || !to)
        return __real_sendto(fd, buf, len, flags, to, tl);
    struct iovec iov = { (void *)(uintptr_t)buf, len };
    return h_send(fd, to, tl, NULL, 0, &iov, 1, flags);
}

ssize_t __wrap_sendmsg(int fd, const struct msghdr *m, int flags)
{
    if (!capsicum_on() || !m->msg_name || !m->msg_namelen)
        return __real_sendmsg(fd, m, flags);
    if (m->msg_iovlen > 64)
        return errno = EMSGSIZE, -1;
    return h_send(fd, m->msg_name, m->msg_namelen, m->msg_control, m->msg_controllen, m->msg_iov, (int)m->msg_iovlen,
                  flags);
}

int __wrap_getaddrinfo(const char *host, const char *serv, const struct addrinfo *hints, struct addrinfo **res)
{
    if (!capsicum_on())
        return __real_getaddrinfo(host, serv, hints, res);
    int32_t h[4] = { 0, 0, 0, 0 };
    if (hints) {
        h[0] = hints->ai_flags;
        h[1] = hints->ai_family;
        h[2] = hints->ai_socktype;
        h[3] = hints->ai_protocol;
    }
    char *b = malloc(MSG_MAX);
    if (!b)
        return EAI_MEMORY;
    size_t n = 0;
    int64_t rc = capsicum_call(OP_GETADDRINFO, 0, 0, host, serv, hints ? h : NULL, hints ? sizeof h : 0, -1, b, MSG_MAX, &n,
                      NULL);
    int e = errno;
    if (rc != 0) {
        free(b);
        errno = e;
        return rc < 0 && e == EIO ? EAI_SYSTEM : (int)rc;
    }
    /* nodes as the C library makes them (the address after the node; freeaddrinfo frees both and the name) */
    struct addrinfo *first = NULL, **tail = &first;
    size_t k = 0;
    while (k + 24 <= n) {
        int32_t v[6];
        memcpy(v, b + k, sizeof v);
        k += sizeof v;
        if (v[4] < 0 || v[5] < 0 || k + (size_t)v[4] + (size_t)v[5] > n)
            break;
        struct addrinfo *a = calloc(1, sizeof *a + (size_t)v[4]);
        if (!a)
            break;
        a->ai_flags = v[0];
        a->ai_family = v[1];
        a->ai_socktype = v[2];
        a->ai_protocol = v[3];
        a->ai_addrlen = (socklen_t)v[4];
        a->ai_addr = (struct sockaddr *)(void *)(a + 1);
        memcpy(a->ai_addr, b + k, (size_t)v[4]);
        k += (size_t)v[4];
        if (v[5]) {
            a->ai_canonname = strndup(b + k, (size_t)v[5]);
            k += (size_t)v[5];
        }
        *tail = a;
        tail = &a->ai_next;
    }
    free(b);
    if (!first)
        return EAI_NONAME;
    *res = first;
    return 0;
}

static size_t sa_room(const char *b, size_t n, size_t *k)
{
    if (*k >= n)
        return 0;
    size_t l = (uint8_t)b[*k];
    *k += 1 + l;
    return l ? (l + 7) & ~(size_t)7 : 0;
}

static struct sockaddr *sa_take(const char *b, size_t *k, char **room)
{
    size_t l = (uint8_t)b[*k];
    *k += 1;
    if (!l)
        return NULL;
    struct sockaddr *sa = (struct sockaddr *)(void *)*room;
    memcpy(sa, b + *k, l);
    *k += l;
    *room += (l + 7) & ~(size_t)7;
    return sa;
}

int __wrap_getifaddrs(struct ifaddrs **out)
{
    if (!capsicum_on())
        return __real_getifaddrs(out);
    char *b = malloc(MSG_MAX);
    if (!b)
        return -1;
    size_t n = 0;
    if (capsicum_call(OP_GETIFADDRS, 0, 0, NULL, NULL, NULL, 0, -1, b, MSG_MAX, &n, NULL) != 0) {
        int e = errno;
        free(b);
        errno = e;
        return -1;
    }
    /* one block as the C library's (freeifaddrs frees the first node): the nodes, the names, the addresses */
    size_t cnt = 0, namelen = 0, room = 0, k = 0;
    while (k + 5 <= n) {
        size_t nl = (uint8_t)b[k + 4];
        k += 5 + nl;
        namelen += nl + 1;
        room += sa_room(b, n, &k) + sa_room(b, n, &k) + sa_room(b, n, &k);
        if (k < n && b[k])                  /* the interface's counters and type (AF_LINK) */
            room += (sizeof(struct if_data) + 7) & ~(size_t)7, k += sizeof(struct if_data);
        k++;
        cnt++;
    }
    if (k != n) {
        free(b);
        return errno = EIO, -1;
    }
    size_t head = (cnt * sizeof(struct ifaddrs) + 7) & ~(size_t)7;
    struct ifaddrs *ifs = calloc(1, head + ((namelen + 7) & ~(size_t)7) + room);
    if (!ifs) {
        free(b);
        return -1;
    }
    char *names = (char *)ifs + head, *addrs = names + ((namelen + 7) & ~(size_t)7);
    k = 0;
    for (size_t i = 0; i < cnt; i++) {
        struct ifaddrs *f = &ifs[i];
        uint32_t fl;
        memcpy(&fl, b + k, 4);
        size_t nl = (uint8_t)b[k + 4];
        k += 5;
        f->ifa_flags = fl;
        f->ifa_name = names;
        memcpy(names, b + k, nl);
        names[nl] = '\0';
        names += nl + 1;
        k += nl;
        f->ifa_addr = sa_take(b, &k, &addrs);
        f->ifa_netmask = sa_take(b, &k, &addrs);
        f->ifa_dstaddr = sa_take(b, &k, &addrs);
        if (b[k++]) {
            memcpy(addrs, b + k, sizeof(struct if_data));
            f->ifa_data = addrs;
            addrs += (sizeof(struct if_data) + 7) & ~(size_t)7;
            k += sizeof(struct if_data);
        }
        f->ifa_next = i + 1 < cnt ? &ifs[i + 1] : NULL;
    }
    free(b);
    if (!cnt) {
        free(ifs);
        ifs = NULL;
    }
    *out = ifs;
    return 0;
}

/* uname(3) of FreeBSD is an inline function over __xuname(SIZE, BUF): five fields of SIZE bytes each. In capability
 * mode the copy read before it is given (the sysctls of kern.osrelease and the like are refused there) */
int __wrap___xuname(int namesize, void *namebuf)
{
    if (!capsicum_on())
        return __real___xuname(namesize, namebuf);
    if (namesize <= 0 || !namebuf) {
        errno = EINVAL;
        return -1;
    }
    const struct utsname *u = capsicum_uname();       /* read before capability mode; it does not change */
    const char *f[5] = { u->sysname, u->nodename, u->release, u->version, u->machine };
    for (int i = 0; i < 5; i++)
        snprintf((char *)namebuf + (size_t)i * (size_t)namesize, (size_t)namesize, "%s", f[i]);
    return 0;
}

/* a sysctl that capability mode does not allow: read (never written) by the helper */
static int h_sysctl(uint32_t op, const int *mib, u_int ml, const char *name, void *old, size_t *oldlen)
{
    char *b = malloc(MSG_MAX);
    if (!b)
        return -1;
    size_t n = 0;
    int64_t r = capsicum_call(op, oldlen ? (int32_t)(*oldlen > INT32_MAX ? INT32_MAX : *oldlen) : 0, old != NULL, name, NULL,
                     mib, mib ? ml * sizeof(int) : 0, -1, b, MSG_MAX, &n, NULL);
    int e = errno;
    if (n >= sizeof(uint64_t) && oldlen) {
        uint64_t l;
        memcpy(&l, b, sizeof l);
        if (old)
            memcpy(old, b + sizeof l, l < *oldlen ? l : *oldlen);
        *oldlen = l;
    }
    free(b);
    errno = e;
    return (int)r;
}

int __wrap_sysctl(const int *mib, u_int ml, void *old, size_t *oldlen, const void *new, size_t newlen)
{
    int r = __real_sysctl(mib, ml, old, oldlen, new, newlen);
    if (r != 0 && capsicum_on() && !new && (errno == EPERM || errno == ECAPMODE))
        return h_sysctl(OP_SYSCTL, mib, ml, NULL, old, oldlen);
    return r;
}

int __wrap_sysctlbyname(const char *name, void *old, size_t *oldlen, const void *new, size_t newlen)
{
    int r = __real_sysctlbyname(name, old, oldlen, new, newlen);
    if (r != 0 && capsicum_on() && !new && (errno == EPERM || errno == ECAPMODE))
        return h_sysctl(OP_SYSCTLBYNAME, NULL, 0, name, old, oldlen);
    return r;
}

unsigned int __wrap_if_nametoindex(const char *name)
{
    if (!capsicum_on())
        return __real_if_nametoindex(name);
    int64_t r = capsicum_call(OP_IFINDEX, 0, 0, name, NULL, NULL, 0, -1, NULL, 0, NULL, NULL);
    return r > 0 ? (unsigned)r : 0;
}

/* the kernel's environment (kenv(2): the firmware's smbios.* values among them): read through the helper */
int __wrap_kenv(int action, const char *name, char *value, int len)
{
    if (!capsicum_on())
        return __real_kenv(action, name, value, len);
    if (action != KENV_GET || !name || !value || len <= 0)
        return errno = ECAPMODE, -1;
    char v[KENV_MVALLEN + 1];
    size_t n;
    int64_t r = capsicum_call(OP_KENV, 0, 0, name, NULL, NULL, 0, -1, v, sizeof v, &n, NULL);
    if (r <= 0)
        return (int)r;
    if (n > (size_t)len)
        n = (size_t)len;
    memcpy(value, v, n);
    if (n)
        value[n - 1] = '\0';               /* kenv(2) gives a string ended within len */
    return (int)r;
}

#else
typedef int capwrap_none;                  /* not FreeBSD: nothing */
#endif
