/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/random.h>
#endif

#include "util.h"

bool random_bytes(void *p, size_t n)
{
#ifdef __linux__
    uint8_t *b = p;
    while (n) {
        ssize_t k = getrandom(b, n, 0);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            return false;
        b += k;
        n -= (size_t)k;
    }
    return true;
#else
    arc4random_buf(p, n);
    return true;
#endif
}

bool parse_uint(const char *s, uint64_t max, uint64_t *out)
{
    uint64_t v = 0;
    unsigned base = 10;
    if (!*s)
        return false;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        s += 2;
        if (!*s)
            return false;
    }
    for (; *s; s++) {
        unsigned d;
        if (*s >= '0' && *s <= '9') d = (unsigned)(*s - '0');
        else if (base == 16 && *s >= 'a' && *s <= 'f') d = (unsigned)(*s - 'a' + 10);
        else if (base == 16 && *s >= 'A' && *s <= 'F') d = (unsigned)(*s - 'A' + 10);
        else return false;
        /* v * base + d <= max, written so that nothing can wrap around */
        if (d > max || v > (max - d) / base)
            return false;
        v = v * base + d;
    }
    *out = v;
    return true;
}

/* Split "123unit" into number and unit; the number part must be decimal digits. */
static bool num_unit(const char *s, uint64_t *n, const char **unit)
{
    size_t i = 0;
    char buf[24];
    while (s[i] >= '0' && s[i] <= '9')
        i++;
    if (i == 0 || i >= sizeof buf)
        return false;
    memcpy(buf, s, i);
    buf[i] = '\0';
    *unit = s + i;
    return parse_uint(buf, UINT64_MAX, n);
}

static bool mul_checked(uint64_t a, uint64_t b, uint64_t max, uint64_t *out)
{
    if (b && a > max / b)
        return false;
    *out = a * b;
    return *out <= max;
}

bool parse_duration_ms(const char *s, uint64_t *ms)
{
    uint64_t n, mul;
    const char *u;
    if (!num_unit(s, &n, &u))
        return false;
    if (!strcmp(u, "ms")) mul = 1;
    else if (!strcmp(u, "s") || !*u) mul = 1000;
    else if (!strcmp(u, "m")) mul = 60000;
    else if (!strcmp(u, "h")) mul = 3600000;
    else if (!strcmp(u, "d")) mul = 86400000;
    else return false;
    return mul_checked(n, mul, 30ULL * 86400000, ms);
}

bool parse_size(const char *s, uint64_t *bytes)
{
    uint64_t n, mul;
    const char *u;
    if (!num_unit(s, &n, &u))
        return false;
    if (!*u) mul = 1;
    else if (!strcmp(u, "k") || !strcmp(u, "K")) mul = 1ULL << 10;
    else if (!strcmp(u, "m") || !strcmp(u, "M")) mul = 1ULL << 20;
    else if (!strcmp(u, "g") || !strcmp(u, "G")) mul = 1ULL << 30;
    else return false;
    return mul_checked(n, mul, 1ULL << 40, bytes);
}

bool parse_rate(const char *s, uint64_t *bps)
{
    uint64_t n, v;
    const char *u;
    if (!num_unit(s, &n, &u))
        return false;
    if (!*u || !strcmp(u, "B")) v = n;
    else if (!strcmp(u, "KB")) { if (!mul_checked(n, 1ULL << 10, 1ULL << 40, &v)) return false; }
    else if (!strcmp(u, "MB")) { if (!mul_checked(n, 1ULL << 20, 1ULL << 40, &v)) return false; }
    else if (!strcmp(u, "GB")) { if (!mul_checked(n, 1ULL << 30, 1ULL << 40, &v)) return false; }
    else if (!strcmp(u, "bit")) v = n / 8;
    else if (!strcmp(u, "kbit")) { if (!mul_checked(n, 1000, 8ULL << 40, &v)) return false; v /= 8; }
    else if (!strcmp(u, "mbit")) { if (!mul_checked(n, 1000000, 8ULL << 40, &v)) return false; v /= 8; }
    else if (!strcmp(u, "gbit")) { if (!mul_checked(n, 1000000000, 8ULL << 40, &v)) return false; v /= 8; }
    else return false;
    if (v == 0 || v > (1ULL << 40))
        return false;
    *bps = v;
    return true;
}

/* inet_pton(3) with the dotted IPv4 form of glibc and musl on every system: a part with a leading zero ("010") is
 * refused, also inside an IPv6 address ("::ffff:010.0.0.1"). OpenBSD's inet_pton takes such a part as decimal (010 is
 * 10), where other programs read it as octal (8): the same text would name another address. */
int ip_pton(int af, const char *s, void *dst)
{
    const char *v4 = af == AF_INET ? s : strrchr(s, ':');
    if (v4 && af == AF_INET6)
        v4++;
    if (v4 && strchr(v4, '.'))
        for (const char *p = v4; *p; p++)
            if (*p == '0' && (p == v4 || p[-1] == '.') && p[1] >= '0' && p[1] <= '9')
                return 0;
    return inet_pton(af, s, dst);
}

bool parse_ip(const char *s, struct sockaddr_storage *ss, socklen_t *len)
{
    memset(ss, 0, sizeof *ss);
    struct sockaddr_in *a4 = (struct sockaddr_in *)ss;
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)ss;
    if (ip_pton(AF_INET, s, &a4->sin_addr) == 1) {
        a4->sin_family = AF_INET;
        *len = sizeof *a4;
        return true;
    }
    if (ip_pton(AF_INET6, s, &a6->sin6_addr) == 1) {
        a6->sin6_family = AF_INET6;
        *len = sizeof *a6;
        return true;
    }
    return false;
}

bool parse_sockaddr(const char *s, struct sockaddr_storage *ss, socklen_t *len)
{
    char host[64];
    const char *port;
    if (s[0] == '[') {
        const char *rb = strchr(s, ']');
        if (!rb || rb[1] != ':' || (size_t)(rb - s - 1) >= sizeof host)
            return false;
        memcpy(host, s + 1, (size_t)(rb - s - 1));
        host[rb - s - 1] = '\0';
        port = rb + 2;
        if (!strchr(host, ':'))
            return false;                      /* brackets only around IPv6 */
    } else {
        const char *c = strrchr(s, ':');
        if (!c || (size_t)(c - s) >= sizeof host || memchr(s, ':', (size_t)(c - s)))
            return false;
        memcpy(host, s, (size_t)(c - s));
        host[c - s] = '\0';
        port = c + 1;
    }
    uint64_t p = 0;
    if (!parse_uint(port, 65535, &p) || p == 0 || port[0] == '0')
        return false;
    if (!strcmp(host, "*")) {
        struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)ss;
        memset(ss, 0, sizeof *ss);
        a6->sin6_family = AF_INET6;
        a6->sin6_addr = in6addr_any;
        *len = sizeof *a6;
    } else if (!parse_ip(host, ss, len)) {
        return false;
    }
    if (ss->ss_family == AF_INET)
        ((struct sockaddr_in *)ss)->sin_port = htons((uint16_t)p);
    else
        ((struct sockaddr_in6 *)ss)->sin6_port = htons((uint16_t)p);
    return true;
}

bool parse_cidr(const char *s, cidr_t *c)
{
    char ip[64];
    const char *slash = strchr(s, '/');
    size_t n = slash ? (size_t)(slash - s) : strlen(s);
    if (n == 0 || n >= sizeof ip)
        return false;
    memcpy(ip, s, n);
    ip[n] = '\0';
    memset(c, 0, sizeof *c);
    unsigned maxp;
    if (ip_pton(AF_INET, ip, c->addr) == 1) {
        c->family = AF_INET;
        maxp = 32;
    } else if (ip_pton(AF_INET6, ip, c->addr) == 1) {
        c->family = AF_INET6;
        maxp = 128;
    } else {
        return false;
    }
    uint64_t p = maxp;
    if (slash) {
        const char *d = slash + 1;
        /* plain decimal, no sign, no leading zero (except "0"), no hex */
        if (!*d || (d[0] == '0' && d[1]) || strspn(d, "0123456789") != strlen(d) || !parse_uint(d, maxp, &p))
            return false;
    }
    c->prefix = (uint8_t)p;
    /* host bits must be zero, so that "10.1.2.3/8" is not silently read as 10.0.0.0/8 */
    for (unsigned bit = (unsigned)p; bit < maxp; bit++)
        if (c->addr[bit / 8] & (0x80 >> (bit % 8)))
            return false;
    return true;
}

bool cidr_contains(const cidr_t *c, int family, const uint8_t *addr)
{
    static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (family == AF_INET6 && c->family == AF_INET && memcmp(addr, mapped, 12) == 0) {
        family = AF_INET;
        addr += 12;
    }
    if (family != c->family)
        return false;
    unsigned full = c->prefix / 8, rest = c->prefix % 8;
    if (memcmp(addr, c->addr, full) != 0)
        return false;
    if (rest) {
        uint8_t m = (uint8_t)(0xff << (8 - rest));
        if ((addr[full] & m) != (c->addr[full] & m))
            return false;
    }
    return true;
}

void sockaddr_to16(const struct sockaddr_storage *ss, uint8_t out[16])
{
    if (ss->ss_family == AF_INET) {
        memset(out, 0, 10);
        out[10] = out[11] = 0xff;
        memcpy(out + 12, &((const struct sockaddr_in *)ss)->sin_addr, 4);
    } else {
        memcpy(out, &((const struct sockaddr_in6 *)ss)->sin6_addr, 16);
    }
}

static uint16_t port_of(const struct sockaddr_storage *ss)
{
    return ss->ss_family == AF_INET ? ((const struct sockaddr_in *)ss)->sin_port
                                    : ((const struct sockaddr_in6 *)ss)->sin6_port;
}

bool sockaddr_same(const struct sockaddr_storage *a, const struct sockaddr_storage *b)
{
    uint8_t x[16], y[16];
    sockaddr_to16(a, x);
    sockaddr_to16(b, y);
    return !memcmp(x, y, 16) && port_of(a) == port_of(b);
}

void sockaddr_format(const struct sockaddr_storage *ss, char *out, size_t n)
{
    char ip[INET6_ADDRSTRLEN];
    if (ss->ss_family == AF_INET) {
        inet_ntop(AF_INET, &((const struct sockaddr_in *)ss)->sin_addr, ip, sizeof ip);
        snprintf(out, n, "%s:%u", ip, ntohs(port_of(ss)));
    } else if (ss->ss_family == AF_INET6) {
        inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)ss)->sin6_addr, ip, sizeof ip);
        snprintf(out, n, "[%s]:%u", ip, ntohs(port_of(ss)));
    } else {
        snprintf(out, n, "-");
    }
}

void sockaddr_ip(const struct sockaddr_storage *ss, char *out, size_t n)
{
    if (ss->ss_family == AF_INET)
        inet_ntop(AF_INET, &((const struct sockaddr_in *)ss)->sin_addr, out, (socklen_t)n);
    else if (ss->ss_family == AF_INET6)
        inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)ss)->sin6_addr, out, (socklen_t)n);
    else
        snprintf(out, n, "-");
}

void thread_signals(void)
{
    sigset_t all;
    sigfillset(&all);
    sigdelset(&all, SIGSYS);
    pthread_sigmask(SIG_BLOCK, &all, NULL);
}

char *xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *d = malloc(n);
    if (d)
        memcpy(d, s, n);
    return d;
}

bool valid_ifname(const char *s)
{
    size_t n = strlen(s);
    if (n == 0 || n > 15)
        return false;
    for (size_t i = 0; i < n; i++) {
        char ch = s[i];
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
              ch == '_' || ch == '.' || ch == ':' || ch == '-'))
            return false;
    }
    return true;
}

static bool binds(const struct sockaddr_storage *a)
{
    socklen_t l = a->ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    int fd = socket(a->ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    bool ok = bind(fd, (const struct sockaddr *)a, l) == 0;
    close(fd);
    return ok;
}

bool addr_is_private(const struct sockaddr_storage *addr)
{
    if (addr->ss_family == AF_INET) {
        uint32_t a = ntohl(((const struct sockaddr_in *)addr)->sin_addr.s_addr);
        return (a >> 24) == 127 || (a >> 24) == 10 || (a >> 20) == 0xac1 || (a >> 16) == 0xc0a8 || (a >> 16) == 0xa9fe;
    }
    const uint8_t *b = ((const struct sockaddr_in6 *)addr)->sin6_addr.s6_addr;
    static const uint8_t lo[16] = { [15] = 1 };
    return !memcmp(b, lo, 16) || (b[0] & 0xfe) == 0xfc || (b[0] == 0xfe && (b[1] & 0xc0) == 0x80);
}

bool addr_is_local(const struct sockaddr_storage *addr)
{
    struct sockaddr_storage a = *addr, probe = { .ss_family = addr->ss_family };
    socklen_t l = a.ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    if (a.ss_family == AF_INET) {
        ((struct sockaddr_in *)&a)->sin_port = 0;
        ((struct sockaddr_in *)&probe)->sin_addr.s_addr = htonl(0xc0000201);     /* 192.0.2.1, documentation */
    } else {
        ((struct sockaddr_in6 *)&a)->sin6_port = 0;
        ((struct sockaddr_in6 *)&probe)->sin6_addr = (struct in6_addr){ { { 0x20, 0x01, 0x0d, 0xb8, [15] = 1 } } };
    }
    if (!binds(&a))
        return false;
    if (!binds(&probe))
        return true;                    /* only local addresses bind: this is one */
    /* ip_nonlocal_bind (or the like) is on and every address binds: a destination on this machine
     * is reached from itself (routes to local addresses take them as the source); 127/8 and ::1
     * use the loopback's own source */
    if (a.ss_family == AF_INET ? (ntohl(((struct sockaddr_in *)&a)->sin_addr.s_addr) >> 24) == 127
                               : IN6_IS_ADDR_LOOPBACK(&((struct sockaddr_in6 *)&a)->sin6_addr))
        return true;
    struct sockaddr_storage to = a, src;
    socklen_t sl = sizeof src;
    if (a.ss_family == AF_INET)
        ((struct sockaddr_in *)&to)->sin_port = htons(9);
    else
        ((struct sockaddr_in6 *)&to)->sin6_port = htons(9);
    int fd = socket(a.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    bool local = connect(fd, (struct sockaddr *)&to, l) == 0 && getsockname(fd, (struct sockaddr *)&src, &sl) == 0 &&
                 (a.ss_family == AF_INET
                      ? ((struct sockaddr_in *)&src)->sin_addr.s_addr == ((struct sockaddr_in *)&a)->sin_addr.s_addr
                      : IN6_ARE_ADDR_EQUAL(&((struct sockaddr_in6 *)&src)->sin6_addr, &((struct sockaddr_in6 *)&a)->sin6_addr));
    close(fd);
    return local;
}

bool accept_exhausted(int err)
{
    return err == EMFILE || err == ENFILE || err == ENOBUFS || err == ENOMEM;
}

const char *owner_hint(uid_t file_uid, uid_t trusted)
{
    static _Thread_local char buf[400];
    if (geteuid() != 0 || (trusted != 0 && trusted != (uid_t)-1) || file_uid == 0)
        return "";
    /* root without 'user': only root's own files are trusted, a file of the service's user is not (a
     * titer run as root must not read what an unprivileged user may change); its check is run as it */
    const struct passwd *pw = getpwuid(file_uid);
#if defined(__OpenBSD__)
#define RUN_AS "su -s /bin/sh %s -c 'titer -t'"         /* as the rc.d script checks it; no runuser(1) here */
#elif defined(__FreeBSD__)
#define RUN_AS "su -m %s -c 'titer -t'"                 /* as the rc(8) script's configtest */
#else
#define RUN_AS "runuser -u %s -- titer -t"
#endif
    if (pw && pw->pw_name[0] && strlen(pw->pw_name) < 64)
        snprintf(buf, sizeof buf, " (titer runs as root without 'user' here; a configuration for a service that runs "
                 "as %s is checked as it: " RUN_AS ", or with 'user %s')", pw->pw_name, pw->pw_name, pw->pw_name);
#undef RUN_AS
    else
        snprintf(buf, sizeof buf, " (titer runs as root without 'user' here: only root's files are trusted)");
    return buf;
}

char *secret_file_read(const char *path, const char *what, uid_t owner, size_t max, char *err, size_t errlen)
{
    /* one descriptor: checked (not a link, not a FIFO, the mode, the owner) and read */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    struct stat st;
    if (fd < 0 || fstat(fd, &st) != 0) {
        snprintf(err, errlen, "%s %s: %s", what, path, strerror(errno));
        if (fd >= 0)
            close(fd);
        return NULL;
    }
    if (!S_ISREG(st.st_mode) || (st.st_mode & 077) || (st.st_uid != 0 && st.st_uid != owner && st.st_uid != geteuid()) ||
        (uint64_t)st.st_size > max) {
        snprintf(err, errlen, "%s %s: %s", what, path, !S_ISREG(st.st_mode) ? "not a regular file" :
                 (st.st_mode & 077) ? "readable or writable by others than its owner (chmod 600: it holds "
                 "secrets)" : (uint64_t)st.st_size > max ? "larger than the limit" : "owned by another user than root or titer's");
        size_t l = strlen(err);
        if (S_ISREG(st.st_mode) && !(st.st_mode & 077) && (uint64_t)st.st_size > max)
            snprintf(err + l, errlen > l ? errlen - l : 0, " (%zu bytes)", max);
        else if (S_ISREG(st.st_mode) && !(st.st_mode & 077))
            snprintf(err + l, errlen > l ? errlen - l : 0, "%s", owner_hint(st.st_uid, owner));
        close(fd);
        return NULL;
    }
    size_t cap = (size_t)st.st_size + 1, len = 0;
    char *text = malloc(cap + 1);
    while (text && len < cap) {
        ssize_t k = read(fd, text + len, cap - len);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            break;
        len += (size_t)k;
    }
    close(fd);
    if (!text || len >= cap) {                  /* grew while read: tried again at the next reload */
        snprintf(err, errlen, "%s %s: %s", what, path, text ? "changed while read" : "out of memory");
        if (text)
            explicit_bzero(text, len);
        free(text);
        return NULL;
    }
    text[len] = '\0';
    if (strlen(text) != len) {
        snprintf(err, errlen, "%s %s: a NUL byte", what, path);
        explicit_bzero(text, len);
        free(text);
        return NULL;
    }
    return text;
}
