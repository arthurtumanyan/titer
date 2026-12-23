/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * titer-opener: the root daemon that makes the sockets titer, running as its user, may not make itself (OpenBSD:
 * the reply sockets of QUIC flows that pf's divert-to sends to titer, bound to the original destination with
 * SO_BINDANY). titer-opener(8).
 *
 * titer-opener [-u USER] [-p PORTS] [-x PREFIXES] [-n SLOTS]
 *
 * It reads no file of titer's: what it allows is on its command line (rc.conf.local titeropener_flags). It serves
 * the connections of USER and of root only (getpeereid) on /var/run/titer-opener/sock; each request is a fixed record
 * (src/opener.h); a socket is made under USER's effective uid (it carries no right of root's), then bound by root
 * to a foreign address (never one of this machine's, in any rdomain, nor one of -x) with a port of -p, connected to
 * the client and handed over (SCM_RIGHTS); the opener keeps no copy. After its start it reaches no path (unveil)
 * and holds pledge("stdio inet unix sendfd id"). */
#include <sys/types.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "../opener.h"

#define OPENER_LOCK OPENER_DIR "/lock"
#ifndef OPENER_ANCHOR
#define OPENER_ANCHOR "titeropener"             /* a test build (make PF_ANCHOR_TEST=...) names its own */
#endif
#define PFCTL "/sbin/pfctl"
#define SOCK_PATH OPENER_SOCK
#define MAX_SLOTS 64
#define MAX_EXCL 32
#define RATE 1024                               /* sockets a second, after a burst of BURST */
#define BURST 2048
#define HELLO_MS 1000                           /* a connection without HELLO within this is closed */

typedef struct {
    int fd;
    bool hello;
    uint64_t since_ms, last_ms;
} conn;

typedef struct {
    uint8_t fam;                                /* 4 or 6 */
    uint8_t a[16];
    unsigned bits;
} prefix;

static uid_t g_uid;
static uint16_t g_ports[OPENER_PORTS];
static unsigned g_nports;
static prefix g_excl[MAX_EXCL];
static unsigned g_nexcl;
static conn g_conn[MAX_SLOTS];
static unsigned g_slots = 8;
static double g_tokens = BURST;
static uint64_t g_tok_ms;

static uint64_t mono_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

/* ---- the log: one line per reason in 10 s, with the number in between; fixed words and numbers only -------- */

enum { R_USER, R_PROTO, R_ADDR, R_PORT, R_PEER, R_RATE, R_MAKE, R_SLOTS, R_N };
static const char *const g_reason[R_N] = {
    "a connection of another user closed", "a malformed request, the connection closed",
    "an address of this machine or excluded refused", "a port not in -p refused", "a bad peer refused",
    "the rate reached", "a socket could not be made", "a connection closed for a new one (all slots in use)",
};
static uint64_t g_log_ms[R_N], g_log_n[R_N];

static void note(int r, int prio)
{
    uint64_t now = mono_ms();
    g_log_n[r]++;
    if (g_log_ms[r] && now - g_log_ms[r] < 10000)
        return;
    syslog(prio, "%s (%llu time(s) since the last line)", g_reason[r], (unsigned long long)g_log_n[r]);
    g_log_ms[r] = now;
    g_log_n[r] = 0;
}

static void die(const char *what)
{
    syslog(LOG_ERR, "%s: %s", what, strerror(errno));
    fprintf(stderr, "titer-opener: %s: %s\n", what, strerror(errno));
    exit(1);
}

static void usage(void)
{
    fprintf(stderr, "usage: titer-opener [-u USER] [-p PORT,...] [-x PREFIX,...] [-n SLOTS]\n");
    exit(2);
}

/* ---- flags ------------------------------------------------------------------------------------------------ */

static void parse_ports(char *s)
{
    g_nports = 0;
    for (char *t = strtok(s, ","); t; t = strtok(NULL, ",")) {
        char *e;
        long p = strtol(t, &e, 10);
        if (*e || p < 1 || p > 65535 || g_nports == OPENER_PORTS)
            usage();
        g_ports[g_nports++] = (uint16_t)p;
    }
    if (!g_nports)
        usage();
}

static void parse_prefixes(char *s)
{
    for (char *t = strtok(s, ","); t; t = strtok(NULL, ",")) {
        if (g_nexcl == MAX_EXCL)
            usage();
        prefix *p = &g_excl[g_nexcl++];
        char *sl = strchr(t, '/');
        if (sl)
            *sl++ = 0;
        p->fam = strchr(t, ':') ? 6 : 4;
        if (inet_pton(p->fam == 4 ? AF_INET : AF_INET6, t, p->a) != 1)
            usage();
        unsigned max = p->fam == 4 ? 32 : 128;
        p->bits = max;
        if (sl) {
            char *e;
            long b = strtol(sl, &e, 10);
            if (!*sl || *e || b < 0 || b > (long)max)
                usage();
            p->bits = (unsigned)b;
        }
    }
}

/* ---- the checks of an address ---------------------------------------------------------------------------- */

static bool in_prefix(uint8_t fam, const uint8_t a[16], const prefix *p)
{
    if (fam != p->fam)
        return false;
    unsigned full = p->bits / 8, rest = p->bits % 8;
    if (memcmp(a, p->a, full))
        return false;
    return !rest || ((a[full] ^ p->a[full]) & (uint8_t)(0xff << (8 - rest))) == 0;
}

/* never a source: no address of a host's own of any kind, nothing that needs a scope, nothing reserved */
static bool bad_source(uint8_t fam, const uint8_t a[16])
{
    if (fam == 4)
        return a[0] == 0 || a[0] == 127 || (a[0] == 169 && a[1] == 254) || a[0] >= 224;    /* 224/4 and 240/4 */
    static const uint8_t z[12];
    return !memcmp(a, z, 12) ||                                          /* ::, ::1, IPv4-compatible */
           (!memcmp(a, z, 10) && a[10] == 0xff && a[11] == 0xff) ||      /* IPv4-mapped */
           a[0] == 0xff ||                                               /* multicast */
           (a[0] == 0xfe && (a[1] & 0xc0) == 0x80) ||                    /* link-local fe80::/10 */
           (a[0] == 0xfe && (a[1] & 0xc0) == 0xc0);                      /* site-local fec0::/10 */
}

static bool on_this_machine_in(uint8_t fam, const uint8_t a[16], bool own_rdomain);

/* a client is a host of the network: never an address of titer's own rdomain (reached over loopback, which pf.conf
 * usually skips, so that pf's guard would not see a socket connected to a local service; another rdomain is reached
 * over an interface pf sees), nothing reserved */
static bool bad_peer(uint8_t fam, const uint8_t a[16], uint16_t port)
{
    if (!port)
        return true;
    if (fam == 4) {
        if (a[0] == 0 || a[0] == 127 || a[0] >= 224)
            return true;
    } else {
        static const uint8_t z[12];
        if (!memcmp(a, z, 12) || (!memcmp(a, z, 10) && a[10] == 0xff && a[11] == 0xff) || a[0] == 0xff ||
            (a[0] == 0xfe && (a[1] & 0xc0) == 0x80))
            return true;                        /* ::, ::1, IPv4-compatible or -mapped, multicast, link-local */
    }
    return on_this_machine_in(fam, a, true);
}

static socklen_t to_sockaddr(uint8_t fam, const uint8_t a[16], uint16_t port, struct sockaddr_storage *ss)
{
    memset(ss, 0, sizeof *ss);
    if (fam == 4) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        s4->sin_len = sizeof *s4;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        memcpy(&s4->sin_addr, a, 4);
        return sizeof *s4;
    }
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
    s6->sin6_len = sizeof *s6;
    s6->sin6_family = AF_INET6;
    s6->sin6_port = htons(port);
    memcpy(&s6->sin6_addr, a, 16);
    return sizeof *s6;
}

/* an address of an interface of this machine, or a broadcast one: in any rdomain (getifaddrs lists them all), or with
 * own_rdomain only in the opener's (titer's) rdomain */
static bool on_this_machine_in(uint8_t fam, const uint8_t a[16], bool own_rdomain)
{
    struct ifaddrs *all;
    if (getifaddrs(&all) != 0)
        return true;                            /* not known: refused */
    /* the interfaces of other rdomains, from their link entries (getifaddrs lists a link entry before the addresses
     * of its interface): skipped with own_rdomain */
    char other[256][IFNAMSIZ];
    unsigned nother = 0;
    int mine = getrtable();
    bool here = false;
    for (struct ifaddrs *i = all; i && !here; i = i->ifa_next) {
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_LINK) {
            if (own_rdomain && i->ifa_data && (int)((const struct if_data *)i->ifa_data)->ifi_rdomain != mine) {
                if (nother == 256) {            /* more than the table holds: refused rather than guessed */
                    here = true;
                    break;
                }
                strlcpy(other[nother++], i->ifa_name, IFNAMSIZ);
            }
            continue;
        }
        bool skip = false;
        for (unsigned k = 0; own_rdomain && k < nother && !skip; k++)
            skip = !strcmp(other[k], i->ifa_name);
        if (skip)
            continue;
        const struct sockaddr *s[2] = { i->ifa_addr, (i->ifa_flags & IFF_BROADCAST) ? i->ifa_broadaddr : NULL };
        for (int k = 0; k < 2 && !here; k++) {
            if (!s[k])
                continue;
            if (fam == 4 && s[k]->sa_family == AF_INET)
                here = !memcmp(&((const struct sockaddr_in *)(const void *)s[k])->sin_addr, a, 4);
            else if (fam == 6 && s[k]->sa_family == AF_INET6)
                here = !memcmp(&((const struct sockaddr_in6 *)(const void *)s[k])->sin6_addr, a, 16);
        }
    }
    freeifaddrs(all);
    return here;
}

static bool on_this_machine(uint8_t fam, const uint8_t a[16])
{
    return on_this_machine_in(fam, a, false);
}

/* the kernel's word, after the list: a socket without SO_BINDANY bound to the address and port; only
 * EADDRNOTAVAIL means foreign (any success or other error refuses) */
static bool foreign(uint8_t fam, const uint8_t a[16], uint16_t port)
{
    struct sockaddr_storage ss;
    socklen_t l = to_sockaddr(fam, a, port, &ss);
    int s = socket(fam == 4 ? AF_INET : AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0)
        return false;
    int r = bind(s, (const struct sockaddr *)&ss, l), e = errno;
    close(s);
    return r != 0 && e == EADDRNOTAVAIL;
}

static bool port_allowed(uint16_t p)
{
    for (unsigned i = 0; i < g_nports; i++)
        if (g_ports[i] == p)
            return true;
    return false;
}

static bool take_token(void)
{
    uint64_t now = mono_ms();
    g_tokens += (double)(now - g_tok_ms) * RATE / 1000.0;
    if (g_tokens > BURST)
        g_tokens = BURST;
    g_tok_ms = now;
    if (g_tokens < 1)
        return false;
    g_tokens -= 1;
    return true;
}

/* ---- a request -------------------------------------------------------------------------------------------- */

/* the reply socket of q: made as -u's uid, bound by root; -1 with errno */
static int make_reply_socket(const opener_req *q)
{
    struct sockaddr_storage l, p;
    socklen_t ll = to_sockaddr(q->fam, q->local, q->lport, &l), pl = to_sockaddr(q->fam, q->peer, q->pport, &p);
    if (seteuid(g_uid) != 0)
        return -1;
    int s = socket(q->fam == 4 ? AF_INET : AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), e = errno;
    if (seteuid(0) != 0) {                      /* never goes on with another uid */
        syslog(LOG_ERR, "seteuid(0): %s", strerror(errno));
        _exit(1);
    }
    if (s < 0)
        return errno = e, -1;
    int one = 1;
    if (setsockopt(s, SOL_SOCKET, SO_BINDANY, &one, sizeof one) != 0 ||
        setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) != 0 ||
        bind(s, (const struct sockaddr *)&l, ll) != 0 || connect(s, (const struct sockaddr *)&p, pl) != 0) {
        e = errno;
        close(s);
        return errno = e, -1;
    }
    return s;
}

static bool send_record(int fd, const void *b, size_t n, int pass)
{
    struct iovec iov = { (void *)(uintptr_t)b, n };
    union {
        uint8_t b[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctl;
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1 };
    if (pass >= 0) {
        memset(&ctl, 0, sizeof ctl);
        m.msg_control = ctl.b;
        m.msg_controllen = sizeof ctl.b;
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &pass, sizeof pass);
    }
    return sendmsg(fd, &m, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)n;
}

static void conn_close(conn *c)
{
    close(c->fd);
    c->fd = -1;
}

/* one request of c; false: c closed */
static bool serve(conn *c)
{
    uint8_t b[OPENER_REQ_LEN + 1];
    struct iovec iov = { b, sizeof b };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1 };     /* no control buffer: a descriptor sent to the
                                                                 * opener is discarded, never received (no recvfd) */
    ssize_t n = recvmsg(c->fd, &m, MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return true;
    if (n <= 0) {
        conn_close(c);
        return false;
    }
    c->last_ms = mono_ms();
    opener_req q;
    opener_rep r = { 0 };
    uint8_t rb[OPENER_REP_LEN];
    if ((m.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || !opener_req_decode(b, (size_t)n, &q) ||
        (!c->hello && q.op != OPENER_HELLO)) {
        note(R_PROTO, LOG_WARNING);
        r.error = EINVAL;
        opener_rep_encode(&r, rb);
        send_record(c->fd, rb, sizeof rb, -1);
        conn_close(c);
        return false;
    }
    r.op = q.op;
    r.id = q.id;
    if (q.op == OPENER_HELLO) {
        uint8_t pb[OPENER_PORTS_LEN] = { 0 };
        for (unsigned i = 0; i < g_nports; i++) {
            pb[2 * i] = (uint8_t)(g_ports[i] >> 8);
            pb[2 * i + 1] = (uint8_t)g_ports[i];
        }
        r.version = OPENER_VERSION;
        r.nports = (uint8_t)g_nports;
        opener_rep_encode(&r, rb);
        c->hello = true;
        if (!send_record(c->fd, rb, sizeof rb, -1) || !send_record(c->fd, pb, sizeof pb, -1)) {
            conn_close(c);
            return false;
        }
        return true;
    }
    int s = -1;
    bool excluded = false;
    for (unsigned i = 0; i < g_nexcl && !excluded; i++)
        excluded = in_prefix(q.fam, q.local, &g_excl[i]);
    if (bad_source(q.fam, q.local) || excluded || on_this_machine(q.fam, q.local) ||
        (port_allowed(q.lport) && !foreign(q.fam, q.local, q.lport))) {
        note(R_ADDR, LOG_WARNING);
        r.error = EADDRNOTAVAIL;
    } else if (!port_allowed(q.lport)) {
        note(R_PORT, LOG_WARNING);
        r.error = EACCES;
    } else if (bad_peer(q.fam, q.peer, q.pport)) {
        note(R_PEER, LOG_WARNING);
        r.error = EINVAL;
    } else if (!take_token()) {
        note(R_RATE, LOG_WARNING);
        r.error = EAGAIN;
    } else if ((s = make_reply_socket(&q)) < 0) {
        note(R_MAKE, LOG_WARNING);
        r.error = errno ? errno : EIO;
    }
    opener_rep_encode(&r, rb);
    bool ok = send_record(c->fd, rb, sizeof rb, s);
    if (s >= 0)
        close(s);                               /* the opener keeps no copy */
    if (!ok) {
        conn_close(c);
        return false;
    }
    return true;
}

/* ---- the start -------------------------------------------------------------------------------------------- */

/* a path every component of which is root's and not writable by group or others (no link) */
static void check_root_path(const char *path)
{
    struct stat rs;
    if (lstat("/", &rs) != 0 || rs.st_uid != 0 || (rs.st_mode & (S_IWGRP | S_IWOTH))) {
        errno = EPERM;
        die("/");
    }
    char p[PATH_MAX];
    if (strlcpy(p, path, sizeof p) >= sizeof p)
        errno = ENAMETOOLONG, die(path);
    for (char *s = p;;) {
        char *slash = strchr(s + 1, '/');
        if (slash)
            *slash = 0;
        struct stat st;
        if (lstat(p[0] ? p : "/", &st) != 0)
            die(p);
        if (!S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH))) {
            errno = EPERM;
            die(p);
        }
        if (!slash)
            break;
        *slash = '/';
        s = slash;
    }
}

static void load_guard(void);

static int prepare(gid_t gid)
{
    check_root_path("/var/run");
    if (mkdir(OPENER_DIR, 0700) != 0 && errno != EEXIST)
        die(OPENER_DIR);
    int d = open(OPENER_DIR, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat st;
    if (d < 0 || fstat(d, &st) != 0)
        die(OPENER_DIR);
    if (st.st_uid != 0 && (errno = EPERM))
        die(OPENER_DIR);
    if (fchown(d, 0, gid) != 0 || fchmod(d, 0750) != 0)
        die(OPENER_DIR);
    close(d);
    check_root_path(OPENER_DIR);
    int lk = open(OPENER_LOCK, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lk < 0)
        die(OPENER_LOCK);
    if (flock(lk, LOCK_EX | LOCK_NB) != 0) {
        if (errno == EWOULDBLOCK)
            errno = EALREADY;
        die("another titer-opener runs (" OPENER_LOCK ")");
    }
    struct stat ss;
    if (lstat(SOCK_PATH, &ss) == 0) {           /* the socket of an opener that ended: removed only if it is one */
        if (!S_ISSOCK(ss.st_mode) || ss.st_uid != 0) {
            errno = EEXIST;
            die(SOCK_PATH);
        }
        if (unlink(SOCK_PATH) != 0)
            die(SOCK_PATH);
    }
    load_guard();                               /* before the socket: no titer reaches an opener without its guard */
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0)
        die("socket");
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    strlcpy(a.sun_path, SOCK_PATH, sizeof a.sun_path);
    mode_t um = umask(0117);                    /* 0660, the directory's group (BSD: inherited) */
    int br = bind(s, (const struct sockaddr *)&a, sizeof a);
    umask(um);
    if (br != 0 || listen(s, 16) != 0)
        die(SOCK_PATH);
    return s;                                   /* the lock stays open for the life of the process */
}

/* ---- the guard: pf rules of its own anchor, loaded before any socket is given ------------------------------ */

/* pfctl ARGS, with in (when not NULL) on its standard input and its output in out (up to outlen); its exit status,
 * -1 when it could not run. Before the sandbox only (fork, execv). */
static int pfctl(const char *const args[], const char *in, char *out, size_t outlen)
{
    int ip[2] = { -1, -1 }, op[2];
    if ((in && pipe(ip) != 0) || pipe(op) != 0)
        return -1;
    pid_t p = fork();
    if (p < 0)
        return -1;
    if (p == 0) {                               /* pfctl keeps no end of a pipe but its own: its input ends */
        if (in) {
            dup2(ip[0], 0);
            close(ip[0]);
            close(ip[1]);
        } else {
            close(0);
        }
        dup2(op[1], 1);
        dup2(op[1], 2);
        close(op[0]);
        close(op[1]);
        execv(PFCTL, (char *const *)(uintptr_t)args);
        _exit(127);
    }
    close(op[1]);
    if (in) {
        close(ip[0]);
        size_t n = strlen(in);
        for (size_t w = 0; w < n;) {
            ssize_t k = write(ip[1], in + w, n - w);
            if (k <= 0)
                break;
            w += (size_t)k;
        }
        close(ip[1]);
    }
    size_t got = 0;
    for (ssize_t k; outlen && (k = read(op[0], out + got, outlen - 1 - got)) > 0 && got + 1 < outlen;)
        got += (size_t)k;
    if (outlen)
        out[got] = 0;
    char sink[512];
    while (read(op[0], sink, sizeof sink) > 0)  /* the rest, so that pfctl never blocks on a full pipe */
        ;
    close(op[0]);
    int st;
    if (waitpid(p, &st, 0) != p || !WIFEXITED(st))
        return -1;
    return WEXITSTATUS(st);
}

/* The rules. UDP of -u's sockets from a port of -p: a socket the opener made and bound to a foreign address is not
 * matched by pf's user (pf finds no local socket for its packets: measured), so the replies of diverted flows pass;
 * one that its holder connected again, which OpenBSD binds to an address of this machine with the same port, is
 * matched and refused. UDP to a port of -p on an address of this machine, whoever owns the socket: so that no state
 * toward such an address and port is made (a peer that sends first, while no socket of -u's is there, would make
 * one, and a socket connected again later would use it both ways). And UDP made on this machine from an address
 * that is none of its own leaves only in a flow pf diverted (its replies match the flow's state before any rule):
 * the opener's sockets bound to a foreign address reach no other host, whatever titer.conf says (titer's anchor
 * holds the same rule with firewall yes). (self) is pf's dynamic list of this machine's addresses, of every
 * rdomain: an address or interface made after the opener's start is in it too. */
static void guard_rules(char *b, size_t n)
{
    char pl[OPENER_PORTS * 7 + 4] = "";
    size_t k = 0;
    for (unsigned i = 0; i < g_nports; i++)
        k += (size_t)snprintf(pl + k, sizeof pl - k, "%s%u", i ? ", " : "", (unsigned)g_ports[i]);
    int r = getrtable();
    snprintf(b, n, "block return out quick on rdomain %d proto udp from any port { %s } user %u\n"
             "block return in quick on rdomain %d proto udp from any to any port { %s } user %u\n"
             "block return in quick on rdomain %d proto udp from any to (self) port { %s }\n"
             "block return out quick on rdomain %d proto udp from ! (self) ! received-on any\n",
             r, pl, (unsigned)g_uid, r, pl, (unsigned)g_uid, r, pl, r);
}

/* pf enabled, the main ruleset calling the anchor, the rules loaded and read back: else the opener does not start */
static void load_guard(void)
{
    /* the guard names the rdomain of the opener's routing table: that table must be an rdomain's own (an interface in
     * it), as table 0 is rdomain 0's; another table of an rdomain would make "on rdomain N" another rdomain's */
    struct ifaddrs *all;
    bool is_rdomain = false;
    if (getifaddrs(&all) == 0) {
        for (struct ifaddrs *i = all; i && !is_rdomain; i = i->ifa_next)
            is_rdomain = i->ifa_addr && i->ifa_addr->sa_family == AF_LINK && i->ifa_data &&
                         (int)((const struct if_data *)i->ifa_data)->ifi_rdomain == getrtable();
        freeifaddrs(all);
    }
    if (!is_rdomain) {
        errno = EINVAL;
        die("the opener runs in a routing table that is no rdomain's own (rcctl set titeropener rtable N: N an rdomain)");
    }
    char out[16384], rules[16384];
    const char *info[] = { "pfctl", "-s", "info", NULL };
    if (pfctl(info, NULL, out, sizeof out) != 0 || !strstr(out, "Status: Enabled")) {
        errno = ENXIO;
        die("pf is not enabled (pfctl -e): the guard of the reply sockets cannot be loaded");
    }
    const char *main_rules[] = { "pfctl", "-s", "rules", NULL };
    char want[64], line[80];
    snprintf(want, sizeof want, "anchor \"%s\"", OPENER_ANCHOR);
    snprintf(line, sizeof line, "\n%s all\n", want);  /* the call itself, with no interface, direction or family */
    char *at = NULL;
    if (pfctl(main_rules, NULL, out + 1, sizeof out - 1) != 0 || (out[0] = '\n', !(at = strstr(out, line)))) {
        errno = ENOENT;
        fprintf(stderr, "titer-opener: /etc/pf.conf needs the line: %s (as it is: no on, in, out or family)\n", want);
        syslog(LOG_ERR, "/etc/pf.conf needs the line: %s", want);
        die("the main ruleset does not call the anchor " OPENER_ANCHOR);
    }
    /* a pass quick of the main ruleset before the anchor decides its packets without the guard */
    for (char *l = out; l < at; l = strchr(l, '\n') ? strchr(l, '\n') + 1 : at) {
        if (!strncmp(l, "pass ", 5)) {
            char *e = strchr(l, '\n');
            size_t ln = e ? (size_t)(e - l) : strlen(l);
            if (memmem(l, ln, " quick", 6)) {
                errno = EINVAL;
                fprintf(stderr, "titer-opener: /etc/pf.conf: the line %s belongs before every pass quick rule\n", want);
                syslog(LOG_ERR, "/etc/pf.conf: the line %s belongs before every pass quick rule", want);
                die("a pass quick rule comes before the anchor " OPENER_ANCHOR);
            }
        }
    }
    guard_rules(rules, sizeof rules);
    const char *load[] = { "pfctl", "-a", OPENER_ANCHOR, "-f", "-", NULL };
    if (pfctl(load, rules, out, sizeof out) != 0) {
        errno = EINVAL;
        syslog(LOG_ERR, "pfctl -a %s -f -: %.200s", OPENER_ANCHOR, out);
        die("the guard's rules were not loaded");
    }
    const char *show[] = { "pfctl", "-a", OPENER_ANCHOR, "-s", "rules", NULL };
    char uid[32];
    snprintf(uid, sizeof uid, "user = %u", (unsigned)g_uid);
    if (pfctl(show, NULL, out, sizeof out) != 0 || !strstr(out, uid) || !strstr(out, "(self)")) {
        errno = EINVAL;
        die("the guard's rules are not in the anchor " OPENER_ANCHOR " after the load");
    }
    syslog(LOG_INFO, "the guard is loaded into the pf anchor %s", OPENER_ANCHOR);
}

static void accept_one(int ls)
{
    int fd = accept4(ls, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0)
        return;
    uid_t u;
    gid_t g;
    if (getpeereid(fd, &u, &g) != 0 || (u != g_uid && u != 0)) {     /* -u's titer, or a titer run as root */
        note(R_USER, LOG_WARNING);
        close(fd);
        return;
    }
    unsigned free_i = g_slots, idle_i = 0;
    for (unsigned i = 0; i < g_slots; i++) {
        if (g_conn[i].fd < 0) {
            free_i = i;
            break;
        }
        if (g_conn[i].last_ms < g_conn[idle_i].last_ms)
            idle_i = i;
    }
    if (free_i == g_slots) {                    /* the connection idle longest makes room (titer connects again) */
        note(R_SLOTS, LOG_WARNING);
        conn_close(&g_conn[idle_i]);
        free_i = idle_i;
    }
    uint64_t now = mono_ms();
    g_conn[free_i] = (conn){ .fd = fd, .since_ms = now, .last_ms = now };
}

int main(int argc, char **argv)
{
    const char *user = "_titer";
    char *ports = NULL, *excl = NULL;
    int ch;
    while ((ch = getopt(argc, argv, "u:p:x:n:")) != -1) {
        switch (ch) {
        case 'u': user = optarg; break;
        case 'p':
            if (ports)                          /* one list: a second -p would replace the first unseen */
                usage();
            ports = optarg;
            break;
        case 'x': parse_prefixes(optarg); excl = optarg; break;     /* each -x adds its prefixes */
        case 'n': {
            char *e;
            long n = strtol(optarg, &e, 10);
            if (*e || n < 1 || n > MAX_SLOTS)
                usage();
            g_slots = (unsigned)n;
            break;
        }
        default: usage();
        }
    }
    if (optind != argc)
        usage();
    openlog("titer-opener", LOG_PID | LOG_NDELAY, LOG_DAEMON);
    if (getuid() != 0 || geteuid() != 0) {
        errno = EPERM;
        die("needs root");
    }
    char dflt[] = "443";
    parse_ports(ports ? ports : dflt);
    (void)excl;
    struct passwd *pw = getpwnam(user);
    if (!pw || pw->pw_uid == 0) {
        errno = EINVAL;
        die("-u: no such user, or root");
    }
    g_uid = pw->pw_uid;
    for (unsigned i = 0; i < MAX_SLOTS; i++)
        g_conn[i].fd = -1;
    signal(SIGPIPE, SIG_IGN);
    int ls = prepare(pw->pw_gid);               /* the lock first: a second opener changes no pf rule either */
    if (unveil("/", "") != 0 || unveil(NULL, NULL) != 0)
        die("unveil");
    if (pledge("stdio inet unix sendfd id", NULL) != 0)
        die("pledge");
    g_tok_ms = mono_ms();
    syslog(LOG_INFO, "serving uid %u on %s, %u port(s), %u excluded prefix(es), %u slot(s)", (unsigned)g_uid,
           SOCK_PATH, g_nports, g_nexcl, g_slots);
    for (;;) {
        struct pollfd p[MAX_SLOTS + 1];
        unsigned idx[MAX_SLOTS + 1], n = 0;
        p[n] = (struct pollfd){ ls, POLLIN, 0 };
        idx[n++] = MAX_SLOTS;
        for (unsigned i = 0; i < g_slots; i++)
            if (g_conn[i].fd >= 0) {
                p[n] = (struct pollfd){ g_conn[i].fd, POLLIN, 0 };
                idx[n++] = i;
            }
        int r = poll(p, n, 250);
        if (r < 0 && errno != EINTR)
            die("poll");
        for (unsigned k = 0; r > 0 && k < n; k++) {
            if (!p[k].revents)
                continue;
            if (idx[k] == MAX_SLOTS)
                accept_one(ls);
            else if (g_conn[idx[k]].fd == p[k].fd)
                serve(&g_conn[idx[k]]);
        }
        uint64_t now = mono_ms();
        for (unsigned i = 0; i < g_slots; i++)
            if (g_conn[i].fd >= 0 && !g_conn[i].hello && now - g_conn[i].since_ms >= HELLO_MS) {
                note(R_PROTO, LOG_WARNING);
                conn_close(&g_conn[i]);
            }
    }
}
