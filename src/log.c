/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <pthread.h>
#include <stdlib.h>

#include "log.h"
#ifdef __FreeBSD__
#include "capsicum.h"
#endif
#ifdef __OpenBSD__
/* <syslog.h> is not included: its LOG_INFO and LOG_DEBUG macros would replace log.h's levels */
int sendsyslog(const char *msg, size_t len, int flags);
#endif
#include "sbuf.h"
#include "upgrade.h"
#include "util.h"

static atomic_int g_level = LOG_INFO;     /* a reload changes it while threads log */
static bool g_ts;
static bool g_err_syslog;
static int g_access = -1;
static bool g_access_syslog;
static int g_syslog = -1;

static const char *const NAMES[] = { "error", "warn", "info", "debug" };

/* RFC 3164 priority: facility daemon (3) * 8 + severity err, warning, info, debug */
static const int PRI[] = { 3 * 8 + 3, 3 * 8 + 4, 3 * 8 + 6, 3 * 8 + 7 };
#define SYSLOG_PATH "/dev/log"

static void syslog_connect(void)
{
    struct sockaddr_un sa = { .sun_family = AF_UNIX, .sun_path = SYSLOG_PATH };
    int r = connect(g_syslog, (struct sockaddr *)&sa, sizeof sa);
    (void)r;
}

/* One datagram per line, never blocking: a full syslog socket drops the line instead of stalling a
 * worker. A restarted syslog daemon refuses the old peer; connect() again on the same socket (the
 * descriptor never changes, so threads sending meanwhile are safe) and send once more. The old peer gone:
 * ECONNREFUSED on Linux; ECONNRESET on FreeBSD, whose closed datagram socket drops its senders (unp_drop),
 * then ENOTCONN. */
static bool syslog_peer_gone(int e)
{
    return e == ECONNREFUSED || e == ECONNRESET || e == ENOTCONN || e == EDESTADDRREQ;
}

/* The time of a syslog line. OpenBSD: none, as syslog(3) sends it there: syslogd stamps the line when it takes it,
 * so that titer's lines carry the system's time whatever zone titer's process sees (a TZ in its environment, the
 * zone of a chroot). Elsewhere the local time, as syslog(3) writes it. Returns the length written. */
static int syslog_stamp(char *out, size_t size)
{
#ifdef __OpenBSD__
    (void)out;
    (void)size;
    return 0;
#else
    struct tm tm;
    time_t now = time(NULL);
    localtime_r(&now, &tm);
    return (int)strftime(out, size, "%b %e %H:%M:%S ", &tm);
#endif
}

static void syslog_send(int level, const char *msg, size_t len)
{
    char line[1200];
    int h = snprintf(line, sizeof line, "<%d>", PRI[level < 0 ? 0 : level > 3 ? 3 : level]);
    h += syslog_stamp(line + h, sizeof line - (size_t)h);
    h += snprintf(line + h, sizeof line - (size_t)h, "titer[%ld]: ", (long)getpid());
    if (len > sizeof line - (size_t)h)
        len = sizeof line - (size_t)h;
    memcpy(line + h, msg, len);
    size_t n = (size_t)h + len;
#ifdef __OpenBSD__
    sendsyslog(line, n, 0);                     /* (a lost line is counted by syslogd itself) */
    return;
#endif
    if (send(g_syslog, line, n, MSG_DONTWAIT | MSG_NOSIGNAL) >= 0)
        return;
    if (syslog_peer_gone(errno)) {
        syslog_connect();
        ssize_t r = send(g_syslog, line, n, MSG_DONTWAIT | MSG_NOSIGNAL);
        (void)r;
    }
}

/* OpenBSD: sendsyslog(2), which needs no socket, no path and nothing beyond pledge "stdio"; but the kernel hands its
 * lines only to a running syslog daemon (none registered: they are dropped). The daemon's /dev/log is reached once,
 * at the first open (the start, before pledge and unveil), as elsewhere: titer does not start without it. */
static bool syslog_open(char *err, size_t errlen, const char *who)
{
#ifdef __OpenBSD__
    static bool reached;
    if (reached)
        return true;
    int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) {
        snprintf(err, errlen, "%s syslog: socket: %s", who, strerror(errno));
        return false;
    }
    struct sockaddr_un sun = { .sun_family = AF_UNIX, .sun_path = SYSLOG_PATH };
    int r = connect(s, (struct sockaddr *)&sun, sizeof sun), e = errno;
    close(s);
    if (r) {
        snprintf(err, errlen, "%s syslog: %s: %s", who, SYSLOG_PATH, strerror(e));
        return false;
    }
    reached = true;
    return true;
#endif
    if (g_syslog >= 0)
        return true;
    g_syslog = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (g_syslog < 0) {
        snprintf(err, errlen, "%s syslog: socket: %s", who, strerror(errno));
        return false;
    }
#ifdef __FreeBSD__
    /* FreeBSD queues a connected datagram socket's unread datagrams in its own send buffer, net.local.dgram.maxdgram
     * (8192 bytes) by default: a burst of lines while syslogd is busy would be dropped (ENOBUFS) past 8 KiB. 256 KiB,
     * about what Linux's receiving socket holds (kern.ipc.maxsockbuf caps it; a refusal keeps the default) */
    int sndbuf = 256 << 10;
    (void)setsockopt(g_syslog, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf);
#endif
    struct sockaddr_un sa = { .sun_family = AF_UNIX, .sun_path = SYSLOG_PATH };
    if (connect(g_syslog, (struct sockaddr *)&sa, sizeof sa)) {
        snprintf(err, errlen, "%s syslog: %s: %s", who, SYSLOG_PATH, strerror(errno));
        close(g_syslog);
        g_syslog = -1;
        return false;
    }
    return true;
}

bool log_init(int level, bool timestamps, bool to_syslog, char *err, size_t errlen)
{
    g_level = level;
    g_ts = timestamps;
    if (to_syslog && !syslog_open(err, errlen, "error_log"))
        return false;
    g_err_syslog = to_syslog;
    return true;
}

bool log_enabled(int level) { return level <= atomic_load_explicit(&g_level, memory_order_relaxed); }

void log_set_level(int level) { atomic_store(&g_level, level); }

void log_msg(int level, const char *fmt, ...)
{
    char line[1024];
    size_t n = 0;
    if (g_err_syslog) {
        va_list ap;
        va_start(ap, fmt);
        int w = vsnprintf(line, sizeof line, fmt, ap);
        va_end(ap);
        if (w > 0) {
            syslog_send(level, line, strlen(line));     /* a long message is cut where vsnprintf cut it */
        }
        return;
    }
    if (g_ts) {
        struct timespec ts;
        struct tm tm;
        clock_gettime(CLOCK_REALTIME, &ts);
        localtime_r(&ts.tv_sec, &tm);
        n = strftime(line, sizeof line, "%Y-%m-%dT%H:%M:%S", &tm);
        n += (size_t)snprintf(line + n, sizeof line - n, ".%03ld ", ts.tv_nsec / 1000000);
    }
    n += (size_t)snprintf(line + n, sizeof line - n, "titer[%s]: ", NAMES[level < 0 ? 0 : level > 3 ? 3 : level]);
    va_list ap;
    va_start(ap, fmt);
    int w = vsnprintf(line + n, sizeof line - n, fmt, ap);
    va_end(ap);
    n = w < 0 ? n : n + (size_t)w;
    if (n > sizeof line - 2)
        n = sizeof line - 2;          /* truncated: keep room for the newline */
    line[n++] = '\n';
    ssize_t r = write(STDERR_FILENO, line, n);
    (void)r;
}

/* A directory opened only to look names up in it: O_PATH on Linux; elsewhere O_RDONLY, which needs read permission
 * on it (titer walks these paths as root). */
#ifdef O_PATH
#define O_DIRLOOKUP O_PATH
#else
#define O_DIRLOOKUP O_RDONLY
#endif

static uid_t g_owner = (uid_t)-1;        /* the user titer switches to (log_file_owner) */

void log_file_owner(uid_t uid) { g_owner = uid; }

/* may own a file or directory titer writes to: root, titer itself or the user it switches to */
static bool owner_ok(uid_t u) { return u == 0 || u == geteuid() || u == g_owner; }

/* the files and directories titer makes as root belong to the user it switches to: reopened by
 * that user at a rotation, a SIGHUP and a binary upgrade */
static bool give(int fd, const char *who, const char *path, char *err, size_t errlen)
{
    if (geteuid() != 0 || g_owner == (uid_t)-1 || g_owner == 0 ||
#ifdef AT_EMPTY_PATH
        fchownat(fd, "", g_owner, (gid_t)-1, AT_EMPTY_PATH) == 0)
#else
        fchown(fd, g_owner, (gid_t)-1) == 0)
#endif
        return true;
    snprintf(err, errlen, "%s %s: cannot hand it over to uid %u: %s", who, path, (unsigned)g_owner, strerror(errno));
    return false;
}

/* a link titer follows: made by root (or titer's own user) in a directory only that user may change,
 * like /var/run -> /run or /dev/stdout; any other link may be one planted to redirect root's writes */
static bool link_ok(int dfd, const char *name)
{
    struct stat d, l;
    return fstat(dfd, &d) == 0 && fstatat(dfd, name, &l, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(l.st_mode) &&
           (l.st_uid == 0 || l.st_uid == geteuid()) && (d.st_uid == 0 || d.st_uid == geteuid()) &&
           !(d.st_mode & (S_IWGRP | S_IWOTH));
}

/* whether the file mode alone refuses titer the access want (S_IWOTH, S_IXOTH bits): then an
 * EACCES is not Landlock's (landlock_explain adds its hint only to the "Permission denied" text) */
static bool mode_refuses(const struct stat *st, mode_t want)
{
    if (geteuid() == 0)
        return false;
    if (st->st_uid == geteuid())
        return (st->st_mode >> 6 & want) != want;
    if (st->st_gid == getegid())
        return (st->st_mode >> 3 & want) != want;
    return (st->st_mode & want) != want && (st->st_mode >> 3 & want) != want;   /* no group may help */
}

/* err for the errno of a step (what: "" or a prefix ending in ": "); an EACCES that the mode of name in
 * dfd (NULL: dfd itself), shown as obj, explains is said so */
static void step_err(int dfd, const char *name, mode_t want, const char *obj, const char *who, const char *path,
                     const char *what, char *err, size_t errlen)
{
    int e = errno;
    struct stat st;
    if (e == EACCES && (name ? fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) : fstat(dfd, &st)) == 0 &&
        mode_refuses(&st, want))
        snprintf(err, errlen, "%s %s: %sno access for uid %u by the mode of %s (owner uid %u, mode %04o)", who, path,
                 what, (unsigned)geteuid(), obj, (unsigned)st.st_uid, (unsigned)(st.st_mode & 07777));
    else
        snprintf(err, errlen, "%s %s: %s%s", who, path, what, strerror(e));
}

/* the directory before the name at p in path, for messages: "/", "." or the path up to it */
static void parent_of(char *out, size_t n, const char *path, const char *p)
{
    size_t len = (size_t)(p - path);
    while (len > 1 && path[len - 1] == '/')
        len--;
    snprintf(out, n, "%.*s", len ? (int)len : 1, len ? path : ".");
}

static void link_err(const char *who, const char *path, const char *link, char *err, size_t errlen)
{
    snprintf(err, errlen, "%s %s: %s is a link titer does not follow as uid %u (only links of root's in "
             "directories only root may change)", who, path, link, (unsigned)geteuid());
}

/* The directory of path (O_DIRLOOKUP), walked one name at a time from / (or the working directory), or from the
 * directory start that the first skip bytes of path name (start -1: none): missing directories made when mkdirs
 * (mode 0750 before the umask, then handed to titer's user), no link followed but those link_ok trusts. *last is
 * the file's name in it; -1 with err naming who. */
static int open_dir_at(int start, size_t skip, const char *path, bool mkdirs, const char **last, const char *who,
                       char *err, size_t errlen)
{
    char buf[CFG_PATH_MAX];
    if ((size_t)snprintf(buf, sizeof buf, "%s", path) >= sizeof buf || skip > strlen(buf)) {
        snprintf(err, errlen, "%s %s: path too long", who, path);
        return -1;
    }
    int dfd = start >= 0 ? fcntl(start, F_DUPFD_CLOEXEC, 3) :
                           open(buf[0] == '/' ? "/" : ".", O_DIRLOOKUP | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) {
        snprintf(err, errlen, "%s %s: %s", who, path, strerror(errno));
        return -1;
    }
    char *p = buf + (start >= 0 ? skip : 0), up[CFG_PATH_MAX + 2];
    for (;;) {
        while (*p == '/')
            p++;
        char *slash = strchr(p, '/');
        if (!slash)
            break;
        *slash = '\0';
        const int fl = O_DIRLOOKUP | O_DIRECTORY | O_CLOEXEC;
        bool made = false;
        parent_of(up, sizeof up, buf, p);           /* the directory dfd is, for messages */
        int fd = openat(dfd, p, fl | O_NOFOLLOW);
        if (fd < 0 && errno == ENOENT && mkdirs) {
            if (mkdirat(dfd, p, 0750) == 0) {
                made = true;
            } else if (errno != EEXIST) {
                char what[CFG_PATH_MAX + 32];
                snprintf(what, sizeof what, "cannot create directory %s: ", buf);
                step_err(dfd, NULL, S_IWOTH | S_IXOTH, up, who, path, what, err, errlen);
                close(dfd);
                return -1;
            }
            fd = openat(dfd, p, fl | O_NOFOLLOW);
        }
        if (fd < 0 && (errno_is_link(errno) || errno == ENOTDIR) && link_ok(dfd, p))
            fd = openat(dfd, p, fl);
        if (fd < 0) {
            struct stat l;
            if ((errno_is_link(errno) || errno == ENOTDIR) && fstatat(dfd, p, &l, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISLNK(l.st_mode))
                link_err(who, path, buf, err, errlen);
            else
                step_err(dfd, NULL, S_IXOTH, up, who, path, "", err, errlen);
            close(dfd);
            return -1;
        }
        close(dfd);
        dfd = fd;
        /* one titer made: still its own (not one someone swapped in), then its user's */
        struct stat st = { .st_uid = (uid_t)-1 };
        if (made && (fstat(dfd, &st) != 0 || st.st_uid != geteuid())) {
            snprintf(err, errlen, "%s %s: the directory %s titer made was replaced by one of uid %u", who, path, buf,
                     (unsigned)st.st_uid);
            close(dfd);
            return -1;
        }
        if (made && !give(dfd, who, buf, err, errlen)) {
            close(dfd);
            return -1;
        }
        *slash = '/';
        p = slash + 1;
    }
    *last = path + (p - buf);
    return dfd;
}

static int open_dir(const char *path, bool mkdirs, const char **last, const char *who, char *err, size_t errlen)
{
    return open_dir_at(-1, 0, path, mkdirs, last, who, err, errlen);
}

#if defined(__OpenBSD__) || defined(__FreeBSD__)
/* The access log's directory, reached by the walk of open_dir at the start (before unveil(2), before capability
 * mode on FreeBSD) and kept open: a reopen under unveil or in capability mode (a reload, a rotation) cannot walk
 * from / again, since the directories above the unveiled ones cannot be opened; it opens the file in this
 * directory, with the same rules for links. */
static bool sandboxed(void)
{
#ifdef __FreeBSD__
    return capsicum_on();
#else
    return getenv("TITER_LANDLOCK") != NULL;
#endif
}
static int g_access_dfd = -1;
static char g_access_dir[CFG_PATH_MAX];

/* a directory beneath the one kept (path starts with it and a slash): walked from the kept one, as Landlock's rule
 * for the access log's directory allows (files and new directories beneath it). unveil(2) holds for everything
 * beneath an unveiled directory, and capability mode lets openat(2) and mkdirat(2) reach beneath a directory's
 * descriptor. 0: path is not beneath it; -1 with err; otherwise the directory's descriptor. */
static int beneath_kept(const char *path, bool mkdirs, const char **last, const char *who, char *err, size_t errlen)
{
    size_t dl = strlen(g_access_dir);
    if (g_access_dfd < 0 || !dl || strncmp(path, g_access_dir, dl) || path[dl] != '/' ||
        !strchr(path + dl + 1, '/'))
        return 0;
    return open_dir_at(g_access_dfd, dl + 1, path, mkdirs, last, who, err, errlen);
}

/* the directory of path, open at the start for the access log: its descriptor and the file's name in it */
static int kept_dir(const char *path, const char **last)
{
    const char *slash = strrchr(path, '/');
    size_t dl = slash ? (size_t)(slash - path) : 0;
    if (g_access_dfd < 0 || !slash || dl != strlen(g_access_dir) || strncmp(path, g_access_dir, dl))
        return -1;
    *last = slash + 1;
    return g_access_dfd;
}
#endif

bool log_sandboxed(void)
{
#if defined(__OpenBSD__) || defined(__FreeBSD__)
    return sandboxed();
#else
    return false;
#endif
}

static void close_dir(int dfd)
{
#if defined(__OpenBSD__) || defined(__FreeBSD__)
    if (dfd == g_access_dfd)
        return;
#endif
    close(dfd);
}

bool log_file_ok(int fd, bool regular, const char *who, const char *path, char *err, size_t errlen)
{
    struct stat st = { 0 };
    if (fstat(fd, &st) != 0) {
        snprintf(err, errlen, "%s %s: %s", who, path, strerror(errno));
        return false;
    }
    if (regular && !S_ISREG(st.st_mode)) {
        snprintf(err, errlen, "%s %s: not a regular file", who, path);
        return false;
    }
    if (S_ISREG(st.st_mode) && (st.st_nlink != 1 || !owner_ok(st.st_uid))) {
        snprintf(err, errlen, "%s %s: a file of uid %u with %u name(s); titer writes only to a file of root, of "
                 "itself or of its user with one name", who, path, (unsigned)st.st_uid, (unsigned)st.st_nlink);
        return false;
    }
    return true;
}

int log_open_file(const char *path, bool append, bool mkdirs, mode_t mode, const char *who, char *err,
                  size_t errlen)
{
    const char *name;
    int dfd;
#if defined(__OpenBSD__) || defined(__FreeBSD__)
    if (sandboxed()) {                          /* unveil or capability mode: only the directory kept since the start */
        if ((dfd = kept_dir(path, &name)) < 0 && (dfd = beneath_kept(path, mkdirs, &name, who, err, errlen)) <= 0) {
            if (dfd < 0)
                return -1;
#ifdef __FreeBSD__
            const char *box = "in capability mode";
#else
            const char *box = "under unveil";
#endif
            snprintf(err, errlen, "%s %s: not in or beneath the directory open since the start; %s a new directory "
                     "elsewhere needs a restart", who, path, box);
            return -1;
        }
    } else
#endif
    if ((dfd = open_dir(path, mkdirs, &name, who, err, errlen)) < 0)
        return -1;
    /* O_NONBLOCK: a FIFO without a reader is refused, not waited on (cleared below) */
    int fl = O_WRONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK | (append ? O_APPEND : 0);
    int fd = openat(dfd, name, fl | O_CREAT | O_EXCL | O_NOFOLLOW, mode);
    bool made = fd >= 0, exists = fd < 0 && errno == EEXIST;
    if (exists)
        fd = openat(dfd, name, fl | O_NOFOLLOW);
    if (fd < 0 && errno_is_link(errno) && link_ok(dfd, name)) {
        fd = openat(dfd, name, fl);
        if (fd < 0 && errno == ENOENT)          /* root's link to a file still to be made */
            made = (fd = openat(dfd, name, fl | O_CREAT, mode)) >= 0;
    }
    if (fd < 0) {
        if (errno_is_link(errno))
            link_err(who, path, path, err, errlen);
        else {                          /* the file's mode, or the directory's for a new one */
            char dir[CFG_PATH_MAX + 2];
            parent_of(dir, sizeof dir, path, name);
            step_err(dfd, exists ? name : NULL, exists ? S_IWOTH : S_IWOTH | S_IXOTH, exists ? path : dir, who, path,
                     "", err, errlen);
        }
        close_dir(dfd);
        return -1;
    }
    close_dir(dfd);
    if (!log_file_ok(fd, false, who, path, err, errlen)) {
        close(fd);
        return -1;
    }
    int f = fcntl(fd, F_GETFL);
    if (f < 0 || fcntl(fd, F_SETFL, f & ~O_NONBLOCK) < 0) {
        snprintf(err, errlen, "%s %s: %s", who, path, strerror(errno));
        close(fd);
        return -1;
    }
    if (made && !give(fd, who, path, err, errlen)) {
        close(fd);
        return -1;
    }
    return fd;
}

/* For upgrade_take: fd is the file at the path arg, open for appending. */
static bool same_file(int fd, const void *arg)
{
    struct stat a, b;
    int fl = fcntl(fd, F_GETFL);
    return fl >= 0 && (fl & O_APPEND) && fstat(fd, &a) == 0 && S_ISREG(a.st_mode) && stat(arg, &b) == 0 &&
           a.st_dev == b.st_dev && a.st_ino == b.st_ino;
}

/* path open for appending (mode 0640, missing directories made), or the previous titer's
 * descriptor of it; -1 with a message naming who in err */
int log_file_open(const char *path, const char *who, char *err, size_t errlen)
{
    int fd = upgrade_take(same_file, path);
    if (fd >= 0)
        return fd;
    return log_open_file(path, true, true, 0640, who, err, errlen);
}

bool log_file_reopen(int fd, const char *path, const char *who, char *err, size_t errlen)
{
    int nfd = log_open_file(path, true, true, 0640, who, err, errlen);
    if (nfd < 0)
        return false;
    /* the same descriptor number from now on: a thread writing at this moment writes to one
     * of the two files, never to a descriptor that was closed or reused */
    int r = dup3(nfd, fd, O_CLOEXEC);
    int e = errno;
    close(nfd);
    if (r < 0) {
        snprintf(err, errlen, "%s %s: %s", who, path, strerror(e));
        return false;
    }
    return true;
}

bool access_log_open(const char *path, char *err, size_t errlen)
{
    if (!path[0])
        return true;
    if (!strcmp(path, "syslog")) {
        if (!syslog_open(err, errlen, "access_log"))
            return false;
        g_access_syslog = true;
        return true;
    }
    if ((g_access = log_file_open(path, "access_log", err, errlen)) < 0)
        return false;
#if defined(__OpenBSD__) || defined(__FreeBSD__)
    const char *name;
    char e[256];
    if (g_access_dfd < 0 && !sandboxed() && (g_access_dfd = open_dir(path, false, &name, "access_log", e,
                                                                                    sizeof e)) >= 0)
        snprintf(g_access_dir, sizeof g_access_dir, "%.*s", (int)(name - path > 0 ? name - path - 1 : 0), path);
#endif
    return true;
}

bool access_log_reopen(const char *path, char *err, size_t errlen)
{
    if (g_access < 0)
        return true;                                 /* off or syslog: nothing to reopen */
    return log_file_reopen(g_access, path, "access_log", err, errlen);
}

bool access_log_enabled(void) { return g_access >= 0 || g_access_syslog; }

int access_log_fd(void) { return g_access; }

void access_log_write(const char *line, size_t len)
{
    if (g_access_syslog) {
        syslog_send(LOG_INFO, line, len && line[len - 1] == '\n' ? len - 1 : len);
    } else if (g_access >= 0) {
        ssize_t r = write(g_access, line, len);    /* O_APPEND: one write is one line */
        (void)r;
    }
}

void access_log_close(void)
{
    if (g_access >= 0)
        close(g_access);
    g_access = -1;
    g_access_syslog = false;
}
