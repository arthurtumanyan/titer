/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Configuration value parsers, each at its documented boundaries.
 */
#include <arpa/inet.h>
#include <fcntl.h>
#ifdef __linux__
#include <sched.h>
#endif
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include "t.h"
#include "util.h"

static void uints(void)
{
    /* proves: F-CFG-VALUES */
    uint64_t v;
    CHECK(parse_uint("0", 10, &v) && v == 0);
    CHECK(parse_uint("10", 10, &v) && v == 10);
    CHECK(!parse_uint("11", 10, &v));
    CHECK(parse_uint("0x10", 16, &v) && v == 16);
    CHECK(parse_uint("0XfF", 255, &v) && v == 255);
    CHECK(!parse_uint("0x", 255, &v));
    CHECK(!parse_uint("", 255, &v));
    CHECK(!parse_uint("-1", 255, &v));
    CHECK(!parse_uint("+1", 255, &v));
    CHECK(!parse_uint("1 ", 255, &v));
    CHECK(!parse_uint(" 1", 255, &v));
    CHECK(!parse_uint("1a", 255, &v));
    CHECK(parse_uint("18446744073709551615", UINT64_MAX, &v) && v == UINT64_MAX);
    CHECK(!parse_uint("18446744073709551616", UINT64_MAX, &v));
    CHECK(parse_uint("4294967295", UINT32_MAX, &v) && v == UINT32_MAX);
    CHECK(!parse_uint("4294967296", UINT32_MAX, &v));
    CHECK(!parse_uint("0x100000000", UINT32_MAX, &v));
    /* every hex digit and its neighbours */
    CHECK(parse_uint("0xa", 255, &v) && v == 10);
    CHECK(parse_uint("0xA", 255, &v) && v == 10);
    CHECK(parse_uint("0xf", 255, &v) && v == 15);
    CHECK(parse_uint("0xF", 255, &v) && v == 15);
    CHECK(parse_uint("0x09", 255, &v) && v == 9);
    CHECK(!parse_uint("0xg", 255, &v));
    CHECK(!parse_uint("0xG", 255, &v));
    CHECK(!parse_uint("0x`", 255, &v));
    CHECK(!parse_uint("0x@", 255, &v));
    CHECK(!parse_uint("a", 255, &v));         /* hex letters only after 0x */
    CHECK(!parse_uint("A", 255, &v));
    CHECK(!parse_uint("0x/", 255, &v));
    CHECK(!parse_uint("0x:", 255, &v));
    CHECK(!parse_uint("/", 255, &v));
    CHECK(!parse_uint(":", 255, &v));
    CHECK(parse_uint("0", 0, &v) && v == 0);
    CHECK(!parse_uint("1", 0, &v));
    /* a digit larger than max must not wrap the overflow check (found by this test) */
    CHECK(!parse_uint("5", 3, &v));
    CHECK(parse_uint("3", 3, &v) && v == 3);
    CHECK(!parse_uint("0xf", 14, &v));
    CHECK(parse_uint("0xe", 14, &v) && v == 14);
    for (uint64_t mx = 0; mx < 40; mx++)
        for (uint64_t x = 0; x < 120; x++) {
            char b[8];
            snprintf(b, sizeof b, "%llu", (unsigned long long)x);
            bool ok = parse_uint(b, mx, &v);
            if (ok != (x <= mx) || (ok && v != x)) {
                fprintf(stderr, "  parse_uint(\"%s\", %llu) = %d\n", b, (unsigned long long)mx, ok);
                CHECK_EQ(ok, x <= mx);
            }
        }
}

static void durations(void)
{
    /* proves: F-CFG-VALUES */
    uint64_t v;
    CHECK(parse_duration_ms("250ms", &v) && v == 250);
    CHECK(parse_duration_ms("5s", &v) && v == 5000);
    CHECK(parse_duration_ms("5", &v) && v == 5000);
    CHECK(parse_duration_ms("2m", &v) && v == 120000);
    CHECK(parse_duration_ms("1h", &v) && v == 3600000);
    CHECK(parse_duration_ms("30d", &v) && v == 30ULL * 86400000);
    CHECK(!parse_duration_ms("31d", &v));
    CHECK(parse_duration_ms("2592000s", &v));
    CHECK(!parse_duration_ms("2592001s", &v));
    CHECK(!parse_duration_ms("5S", &v));
    CHECK(!parse_duration_ms("5 s", &v));
    CHECK(!parse_duration_ms("s", &v));
    CHECK(!parse_duration_ms("1.5s", &v));
    CHECK(!parse_duration_ms("-1s", &v));
    CHECK(!parse_duration_ms("99999999999999999999s", &v));
    /* number part: up to 23 digits are read (then range-checked); 24 are refused outright */
    CHECK(parse_duration_ms("00000000000000000000005s", &v) && v == 5000);   /* 23 digits */
    CHECK(!parse_duration_ms("000000000000000000000005s", &v));             /* 24 digits */
    CHECK(!parse_duration_ms("", &v));
}

static void sizes_rates(void)
{
    /* proves: F-CFG-VALUES */
    uint64_t v;
    CHECK(parse_size("512", &v) && v == 512);
    CHECK(parse_size("16k", &v) && v == 16384);
    CHECK(parse_size("16K", &v) && v == 16384);
    CHECK(parse_size("4m", &v) && v == 4u << 20);
    CHECK(parse_size("1024g", &v) && v == 1ULL << 40);
    CHECK(!parse_size("1025g", &v));
    CHECK(!parse_size("1kb", &v));
    CHECK(!parse_size("k", &v));
    CHECK(parse_rate("8bit", &v) && v == 1);
    CHECK(!parse_rate("7bit", &v));                       /* below 1 byte/s */
    CHECK(parse_rate("800kbit", &v) && v == 100000);
    CHECK(parse_rate("10mbit", &v) && v == 1250000);
    CHECK(parse_rate("1gbit", &v) && v == 125000000);
    CHECK(parse_rate("64KB", &v) && v == 65536);
    CHECK(parse_rate("2MB", &v) && v == 2u << 20);
    CHECK(parse_rate("1GB", &v) && v == 1u << 30);
    CHECK(parse_rate("100", &v) && v == 100);
    CHECK(parse_rate("100B", &v) && v == 100);
    CHECK(!parse_rate("0", &v));
    CHECK(!parse_rate("10Mbit", &v));
    CHECK(!parse_rate("10mb", &v));
    CHECK(parse_rate("1024GB", &v) && v == 1ULL << 40);
    CHECK(!parse_rate("1025GB", &v));
    CHECK(!parse_rate("99999999999gbit", &v));
}

static void cidrs(void)
{
    /* proves: F-CFG-VALUES F-RULE-CLIENT */
    cidr_t c;
    uint8_t a4[4], a6[16];
    CHECK(parse_cidr("10.0.0.0/8", &c) && c.family == AF_INET && c.prefix == 8);
    /* a dotted part with a leading zero is refused on every system (OpenBSD's inet_pton took 010 as decimal 10,
     * other programs read it as octal 8) */
    CHECK(!parse_cidr("010.0.0.0/8", &c));
    CHECK(!parse_cidr("10.0.0.01", &c));
    CHECK(parse_cidr("10.0.0.0/8", &c) && parse_cidr("0.0.0.0/0", &c) && parse_cidr("100.64.0.0/10", &c));
    {
        struct sockaddr_storage ss;
        socklen_t sl;
        CHECK(!parse_ip("010.0.0.1", &ss, &sl));
        CHECK(!parse_ip("1.2.3.04", &ss, &sl));
        CHECK(!parse_ip("::ffff:010.0.0.1", &ss, &sl));
        CHECK(parse_ip("10.0.0.1", &ss, &sl) && ss.ss_family == AF_INET);
        CHECK(parse_ip("::ffff:10.0.0.1", &ss, &sl) && ss.ss_family == AF_INET6);
        CHECK(ip_pton(AF_INET6, "fe80::10", a6) == 1 && ip_pton(AF_INET, "0.0.0.0", a6) == 1);
    }
    CHECK(!parse_cidr("10.1.0.0/8", &c));                 /* host bits set */
    CHECK(parse_cidr("10.1.2.3", &c) && c.prefix == 32);
    CHECK(parse_cidr("0.0.0.0/0", &c) && c.prefix == 0);
    CHECK(!parse_cidr("10.0.0.0/33", &c));
    CHECK(!parse_cidr("10.0.0.0/", &c));
    CHECK(!parse_cidr("10.0.0.0/08", &c));
    CHECK(!parse_cidr("10.0.0.0/0x8", &c));
    CHECK(!parse_cidr("10.0.0.0/-8", &c));
    CHECK(!parse_cidr("/8", &c));
    CHECK(!parse_cidr("10.0.0/8", &c));
    CHECK(!parse_cidr("example.com/8", &c));
    CHECK(parse_cidr("2001:db8::/32", &c) && c.family == AF_INET6 && c.prefix == 32);
    CHECK(parse_cidr("::/0", &c));
    CHECK(parse_cidr("2001:db8::1/128", &c));
    CHECK(!parse_cidr("2001:db8::/129", &c));
    CHECK(!parse_cidr("2001:db8::1/127", &c));

    CHECK(parse_cidr("192.168.4.0/22", &c));
    inet_pton(AF_INET, "192.168.7.255", a4); CHECK(cidr_contains(&c, AF_INET, a4));
    inet_pton(AF_INET, "192.168.4.0", a4);   CHECK(cidr_contains(&c, AF_INET, a4));
    inet_pton(AF_INET, "192.168.8.0", a4);   CHECK(!cidr_contains(&c, AF_INET, a4));
    inet_pton(AF_INET, "192.168.3.255", a4); CHECK(!cidr_contains(&c, AF_INET, a4));
    inet_pton(AF_INET6, "::ffff:192.168.5.1", a6); CHECK(cidr_contains(&c, AF_INET6, a6));
    inet_pton(AF_INET6, "::ffff:192.168.8.1", a6); CHECK(!cidr_contains(&c, AF_INET6, a6));
    inet_pton(AF_INET6, "::192.168.5.1", a6);      CHECK(!cidr_contains(&c, AF_INET6, a6));
    CHECK(parse_cidr("2001:db8:8000::/33", &c));
    inet_pton(AF_INET6, "2001:db8:ffff::1", a6);   CHECK(cidr_contains(&c, AF_INET6, a6));
    inet_pton(AF_INET6, "2001:db8:7fff::1", a6);   CHECK(!cidr_contains(&c, AF_INET6, a6));
    inet_pton(AF_INET, "32.1.13.184", a4);         CHECK(!cidr_contains(&c, AF_INET, a4));
    CHECK(parse_cidr("0.0.0.0/0", &c));
    inet_pton(AF_INET, "255.255.255.255", a4);     CHECK(cidr_contains(&c, AF_INET, a4));
    /* every prefix length: the first address outside must not match */
    for (unsigned p = 1; p <= 32; p++) {
        char s[32];
        snprintf(s, sizeof s, "128.0.0.0/%u", p);
        CHECK(parse_cidr(s, &c));
        uint32_t inside = 0x80000000u | ((p < 32) ? ((1u << (32 - p)) - 1) : 0);
        uint32_t outside = p == 1 ? 0x7fffffffu : 0x80000000u | (1u << (32 - p));
        uint32_t be;
        be = htonl(inside);  CHECK(cidr_contains(&c, AF_INET, (uint8_t *)&be));
        be = htonl(outside); CHECK(!cidr_contains(&c, AF_INET, (uint8_t *)&be));
    }
}

static void addrs(void)
{
    /* proves: F-CFG-VALUES */
    struct sockaddr_storage ss;
    socklen_t l;
    CHECK(parse_sockaddr("127.0.0.1:8443", &ss, &l) && ss.ss_family == AF_INET &&
          ntohs(((struct sockaddr_in *)&ss)->sin_port) == 8443);
    CHECK(parse_sockaddr("[::1]:443", &ss, &l) && ss.ss_family == AF_INET6 &&
          ntohs(((struct sockaddr_in6 *)&ss)->sin6_port) == 443);
    CHECK(parse_sockaddr("*:80", &ss, &l) && ss.ss_family == AF_INET6);
    CHECK(parse_sockaddr("0.0.0.0:65535", &ss, &l));
    CHECK(!parse_sockaddr("0.0.0.0:65536", &ss, &l));
    CHECK(!parse_sockaddr("0.0.0.0:0", &ss, &l));
    CHECK(!parse_sockaddr("0.0.0.0:080", &ss, &l));
    CHECK(!parse_sockaddr("0.0.0.0:", &ss, &l));
    CHECK(!parse_sockaddr("0.0.0.0", &ss, &l));
    CHECK(!parse_sockaddr("::1:443", &ss, &l));            /* IPv6 needs brackets */
    CHECK(!parse_sockaddr("[1.2.3.4]:443", &ss, &l));      /* brackets only for IPv6 */
    CHECK(!parse_sockaddr("[::1]443", &ss, &l));
    CHECK(!parse_sockaddr("example.com:443", &ss, &l));    /* no name resolution in config */
    CHECK(!parse_sockaddr("1.2.3.4:44a", &ss, &l));
    CHECK(parse_ip("1.2.3.4", &ss, &l) && ss.ss_family == AF_INET);
    CHECK(parse_ip("fe80::1", &ss, &l) && ss.ss_family == AF_INET6);
    CHECK(!parse_ip("1.2.3.4:1", &ss, &l));
    CHECK(!parse_ip("1.2.3", &ss, &l));
    /* host part length: 63 characters fit the buffer, 64 do not */
    char a[200];
    snprintf(a, sizeof a, "[%s]:1", "0000:0000:0000:0000:0000:0000:0000:0001");      /* valid, 39 chars */
    CHECK(parse_sockaddr(a, &ss, &l));
    snprintf(a, sizeof a, "[%063d]:1", 0);
    CHECK(!parse_sockaddr(a, &ss, &l));
    snprintf(a, sizeof a, "[%064d]:1", 0);
    CHECK(!parse_sockaddr(a, &ss, &l));
    snprintf(a, sizeof a, "%063d:1", 0);
    CHECK(!parse_sockaddr(a, &ss, &l));
    snprintf(a, sizeof a, "%064d:1", 0);
    CHECK(!parse_sockaddr(a, &ss, &l));
    snprintf(a, sizeof a, "%0100d:1", 0);
    CHECK(!parse_sockaddr(a, &ss, &l));
    CHECK(!parse_sockaddr("[::1", &ss, &l));
    CHECK(!parse_sockaddr("[::1]:", &ss, &l));
    CHECK(!parse_sockaddr(":443", &ss, &l));
    CHECK(!parse_sockaddr("1.2.3.4:4x3", &ss, &l));
    CHECK(!parse_sockaddr("1.2.3.4:x", &ss, &l));
    CHECK(parse_sockaddr("[::ffff:1.2.3.4]:5", &ss, &l) && ss.ss_family == AF_INET6 &&
          ntohs(((struct sockaddr_in6 *)&ss)->sin6_port) == 5 && l == sizeof(struct sockaddr_in6));
    CHECK(parse_sockaddr("1.2.3.4:5", &ss, &l) && l == sizeof(struct sockaddr_in) &&
          ((struct sockaddr_in *)&ss)->sin_addr.s_addr == htonl(0x01020304));
    {
        cidr_t c;
        char cs[200];
        snprintf(cs, sizeof cs, "%063d/8", 0);  CHECK(!parse_cidr(cs, &c));
        snprintf(cs, sizeof cs, "%064d/8", 0);  CHECK(!parse_cidr(cs, &c));
        snprintf(cs, sizeof cs, "%0100d", 0);   CHECK(!parse_cidr(cs, &c));
    }

    CHECK(valid_ifname("wg0"));
    CHECK(valid_ifname("eth0.100"));
    CHECK(valid_ifname("abcdefghijklmno"));                /* 15 */
    CHECK(!valid_ifname("abcdefghijklmnop"));              /* 16 */
    CHECK(!valid_ifname(""));
    CHECK(!valid_ifname("wg 0"));
    CHECK(!valid_ifname("wg/0"));
    /* every byte value against the documented set [A-Za-z0-9_.:-] */
    for (int ch = 1; ch < 256; ch++) {
        char nm[4] = { 'a', (char)ch, 'b', 0 };
        bool want = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
                    ch == '_' || ch == '.' || ch == ':' || ch == '-';
        if (valid_ifname(nm) != want) {
            fprintf(stderr, "  ifname byte 0x%02x\n", ch);
            CHECK_EQ(valid_ifname(nm), want);
        }
    }
    char *d = xstrdup("copy");
    CHECK(d && !strcmp(d, "copy"));
    free(d);
}

static void sockaddrs(void)
{
    /* proves: F-PROXY-LOOP */
    struct sockaddr_storage a, b;
    socklen_t l;
    char out[80];
    CHECK(parse_sockaddr("10.1.2.3:443", &a, &l));
    uint8_t x[16];
    sockaddr_to16(&a, x);
    static const uint8_t want4[16] = { 0,0,0,0,0,0,0,0,0,0,0xff,0xff,10,1,2,3 };
    CHECK(memcmp(x, want4, 16) == 0);
    CHECK(parse_sockaddr("[::ffff:10.1.2.3]:443", &b, &l));
    CHECK(sockaddr_same(&a, &b));                         /* IPv4 and its mapped form */
    CHECK(parse_sockaddr("[::ffff:10.1.2.3]:444", &b, &l));
    CHECK(!sockaddr_same(&a, &b));                        /* port differs */
    CHECK(parse_sockaddr("10.1.2.4:443", &b, &l));
    CHECK(!sockaddr_same(&a, &b));
    CHECK(parse_sockaddr("[2001:db8::1]:443", &b, &l));
    CHECK(!sockaddr_same(&a, &b));
    CHECK(parse_sockaddr("[2001:db8::1]:443", &a, &l));
    CHECK(sockaddr_same(&a, &b));
    CHECK(parse_sockaddr("[2001:db8::1]:80", &a, &l));
    CHECK(!sockaddr_same(&a, &b));
    sockaddr_format(&b, out, sizeof out); CHECK_STR(out, "[2001:db8::1]:443");
    CHECK(parse_sockaddr("192.0.2.9:65535", &a, &l));
    sockaddr_format(&a, out, sizeof out); CHECK_STR(out, "192.0.2.9:65535");
    memset(&a, 0, sizeof a);
    sockaddr_format(&a, out, sizeof out); CHECK_STR(out, "-");
    /* the address alone, for the accounting of clients */
    sockaddr_ip(&a, out, sizeof out); CHECK_STR(out, "-");
    CHECK(parse_sockaddr("192.0.2.9:65535", &a, &l));
    sockaddr_ip(&a, out, sizeof out); CHECK_STR(out, "192.0.2.9");
    CHECK(parse_sockaddr("[2001:db8::1]:443", &a, &l));
    sockaddr_ip(&a, out, sizeof out); CHECK_STR(out, "2001:db8::1");
}

static struct sockaddr_storage sa(const char *ip)
{
    struct sockaddr_storage a = { 0 };
    if (inet_pton(AF_INET, ip, &((struct sockaddr_in *)&a)->sin_addr) == 1)
        a.ss_family = AF_INET;
    else if (inet_pton(AF_INET6, ip, &((struct sockaddr_in6 *)&a)->sin6_addr) == 1)
        a.ss_family = AF_INET6;
    ((struct sockaddr_in *)&a)->sin_port = htons(443);  /* same offset in both */
    return a;
}

#ifdef __linux__
static bool put(const char *path, const char *text)
{
    int fd = open(path, O_WRONLY);
    bool ok = fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text);
    if (fd >= 0)
        close(fd);
    return ok;
}
#endif

#ifdef __linux__
/* addr_is_local in a network namespace of its own (10.77.0.1 and fd77::1 on lo, routes to
 * 10.88/16 and fd88::/16 that use them as the source), with ip_nonlocal_bind off and on. The
 * child reports its counts through a pipe; without user namespaces it is skipped. */
static void local_addrs(void)
{
    int p[2], f0 = t_fail, n0 = t_total;
    if (pipe(p) != 0)
        return;
    pid_t pid = fork();
    if (pid == 0) {
        close(p[0]);
        char map[64];
        uid_t uid = getuid();
        gid_t gid = getgid();
        if (unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0)
            _exit(77);
        snprintf(map, sizeof map, "0 %u 1", (unsigned)uid);
        put("/proc/self/setgroups", "deny");
        bool ok = put("/proc/self/uid_map", map);
        snprintf(map, sizeof map, "0 %u 1", (unsigned)gid);
        ok = ok && put("/proc/self/gid_map", map) &&
             system("ip link set lo up && ip addr add 10.77.0.1/32 dev lo && "
                    "ip route add 10.88.0.0/16 dev lo src 10.77.0.1 && ip -6 addr add fd77::1/128 dev lo nodad && "
                    "ip -6 route add fd88::/16 dev lo && ip route add local 10.66.0.0/24 dev lo") == 0;
        if (!ok)
            _exit(77);
        /* an address of a local route (AnyIP) binds: titer's own, as long as only local ones bind */
        struct sockaddr_storage any = sa("10.66.0.5");
        CHECK(addr_is_local(&any));
        /* no socket to be had: not taken for local */
        struct rlimit rl, few = { 3, 3 };
        getrlimit(RLIMIT_NOFILE, &rl);
        few.rlim_max = rl.rlim_max;
        struct sockaddr_storage lo = sa("127.0.0.1");
        if (setrlimit(RLIMIT_NOFILE, &few) == 0) {      /* 0-2 are open: no new descriptor */
            CHECK(!addr_is_local(&lo));
            setrlimit(RLIMIT_NOFILE, &rl);
        }
        CHECK(addr_is_local(&lo));
        for (int on = 0; on < 2; on++) {
            if (on && !(put("/proc/sys/net/ipv4/ip_nonlocal_bind", "1") && put("/proc/sys/net/ipv6/ip_nonlocal_bind", "1")))
                _exit(77);
            static const char *const local[] = { "10.77.0.1", "127.0.0.1", "127.0.0.9", "fd77::1", "::1" };
            static const char *const other[] = { "10.88.0.5", "10.99.0.1", "fd88::5", "fd99::1", "192.0.2.1" };
            for (size_t i = 0; i < sizeof local / sizeof *local; i++) {
                struct sockaddr_storage a = sa(local[i]);
                if (!addr_is_local(&a))
                    fprintf(stderr, "nonlocal_bind %d: %s not local\n", on, local[i]);
                CHECK(addr_is_local(&a));
            }
            for (size_t i = 0; i < sizeof other / sizeof *other; i++) {
                struct sockaddr_storage a = sa(other[i]);
                if (addr_is_local(&a))
                    fprintf(stderr, "nonlocal_bind %d: %s local\n", on, other[i]);
                CHECK(!addr_is_local(&a));
            }
        }
        int r[2] = { t_fail - f0, t_total - n0 };
        _exit(write(p[1], r, sizeof r) == sizeof r ? 0 : 1);
    }
    close(p[1]);
    int r[2] = { 0, 0 }, st = 0;
    ssize_t n = read(p[0], r, sizeof r);
    close(p[0]);
    waitpid(pid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 77) {
        fprintf(stderr, "skip addr_is_local in a namespace: no user namespaces here\n");
        return;
    }
    CHECK(n == sizeof r && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    t_fail += r[0];
    t_total += r[1];
}
#else
/* addr_is_local without namespaces (the BSDs): the loopback addresses are this host's, a documentation address and
 * addresses no interface has are not, and with no descriptor to be had nothing is taken for local */
static void local_addrs(void)
{
    static const char *const local[] = { "127.0.0.1", "::1" };
    static const char *const other[] = { "192.0.2.1", "10.99.0.1", "fd99::1", "2001:db8::5" };
    for (size_t i = 0; i < sizeof local / sizeof *local; i++) {
        struct sockaddr_storage a = sa(local[i]);
        if (!addr_is_local(&a))
            fprintf(stderr, "%s not local\n", local[i]);
        CHECK(addr_is_local(&a));
    }
    for (size_t i = 0; i < sizeof other / sizeof *other; i++) {
        struct sockaddr_storage a = sa(other[i]);
        if (addr_is_local(&a))
            fprintf(stderr, "%s local\n", other[i]);
        CHECK(!addr_is_local(&a));
    }
    struct rlimit rl, few = { 3, 3 };
    struct sockaddr_storage lo = sa("127.0.0.1");
    getrlimit(RLIMIT_NOFILE, &rl);
    few.rlim_max = rl.rlim_max;
    if (setrlimit(RLIMIT_NOFILE, &few) == 0) {          /* 0-2 are open: no new descriptor */
        CHECK(!addr_is_local(&lo));
        setrlimit(RLIMIT_NOFILE, &rl);
    }
    CHECK(addr_is_local(&lo));
}
#endif

int main(void)
{
    sockaddrs();
    uints();
    durations();
    sizes_rates();
    cidrs();
    addrs();
    local_addrs();
    return T_DONE();
}
