/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* System changes and their journal (syschange.h). Only a fixed vocabulary is ever written or undone: the nftables
 * table inet titer (by name, through nft -f), policy rules fwmark M lookup T and local default routes of table T
 * (rtnetlink) and two sysctl keys of forwarding. The journal is checked on every read (root's, a regular file, not
 * writable by others, every entry of that vocabulary), so a journal someone else wrote makes no command run. */
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <net/if.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <linux/fib_rules.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#include "config.h"
#include "feature.h"
#include "json.h"
#include "log.h"
#include "sbuf.h"
#include "syschange.h"

#define DEFAULT_CONFIG "/etc/titer/titer.conf"
#define NFT_WAIT_MS 30000           /* a tool run as root (nft -f): at most this long each */

enum { K_NFT = 1, K_RULE, K_ROUTE, K_SYSCTL, K_LAST = K_SYSCTL };
static const char *const KIND[] = { "", "nft-table", "ip-rule", "ip-route", "sysctl" };
enum { O_TITER = 0, O_N };
static const char *const OWNER[O_N] = { "titer" };
/* the sysctl keys titer changes (forwarding); nothing else is read or written under /proc/sys */
static const char *const SYSCTL[] = { "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding" };

typedef struct {
    uint8_t  kind, owner, family;   /* family: 4 or 6 (ip-rule, ip-route) */
    uint32_t mark, table;
    char     name[40];              /* nft-table: the table; sysctl: the key */
    char     boot[64];              /* the boot id and the network namespace the entry was made in */
    char     before[24], value[24]; /* sysctl */
    char     src[CFG_PATH_MAX];     /* titer's entries: the configuration that asked for it (titer@NAME: one each) */
    int64_t  time;                  /* when it was recorded */
} change;

typedef struct {
    change   c[SYS_MAX_CHANGES];
    unsigned n;
} journal;

static bool fail(char *err, size_t errlen, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static bool fail(char *err, size_t errlen, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
    return false;
}

static const char *journal_path(void)
{
    /* TITER_JOURNAL: another file (the tests; a root shell sets its own environment) */
    const char *p = getenv("TITER_JOURNAL");
    return p && p[0] == '/' && strlen(p) < 200 ? p : TITER_CHANGES_FILE;
}

/* "BOOTID/NETNS": the boot and the network namespace runtime state belongs to; "" when unknown */
static void here(char *out, size_t cap)
{
    char boot[40] = "";
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t k = read(fd, boot, sizeof boot - 1);
        close(fd);
        boot[k > 0 ? k : 0] = '\0';
        boot[strspn(boot, "0123456789abcdef-")] = '\0';
    }
    struct stat st;
    if (!boot[0] || stat("/proc/self/ns/net", &st) != 0) {
        out[0] = '\0';
        return;
    }
    snprintf(out, cap, "%s/%llu", boot, (unsigned long long)st.st_ino);
}

/* ---- the journal: parsed and checked, written atomically ------------------------------------------------------ */

static int owner_of(const char *s)
{
    for (int i = 0; i < O_N; i++)
        if (!strcmp(s, OWNER[i]))
            return i;
    return -1;
}

static bool sysctl_known(const char *k)
{
    for (size_t i = 0; i < sizeof SYSCTL / sizeof SYSCTL[0]; i++)
        if (!strcmp(k, SYSCTL[i]))
            return true;
    return false;
}

/* every field of the vocabulary, each value of its own form; false with the reason */
static bool change_valid(const change *c, char *err, size_t errlen)
{
    if (c->owner >= O_N)
        return fail(err, errlen, "unknown owner");
    switch (c->kind) {
    case K_NFT:
        if (strcmp(c->name, "titer"))
            return fail(err, errlen, "nft-table '%s': titer writes only inet titer", c->name);
        break;
    case K_RULE:
    case K_ROUTE:
        if (c->owner != O_TITER || (c->family != 4 && c->family != 6) || c->table == 0 ||
            (c->table >= 253 && c->table <= 255) || (c->kind == K_RULE && c->mark == 0))
            return fail(err, errlen, "%s: family, mark or table out of range", KIND[c->kind]);
        break;
    case K_SYSCTL:
        if (!sysctl_known(c->name) || !c->before[0] || !c->value[0] ||
            strspn(c->before, "0123456789") != strlen(c->before) || strspn(c->value, "0123456789") != strlen(c->value))
            return fail(err, errlen, "sysctl '%s': not a key titer changes, or values that are not numbers", c->name);
        break;
    default:
        return fail(err, errlen, "unknown kind");
    }
    if (!c->boot[0])
        return fail(err, errlen, "%s: no boot", KIND[c->kind]);
    if (c->src[0] != '/' || strchr(c->src, '\n'))
        return fail(err, errlen, "%s: no configuration (an absolute path)", KIND[c->kind]);
    if (strspn(c->boot, "0123456789abcdef-/") != strlen(c->boot))
        return fail(err, errlen, "%s: boot of another form", KIND[c->kind]);
    return true;
}

static bool same(const change *a, const change *b)
{
    return a->kind == b->kind && a->owner == b->owner && a->family == b->family && a->mark == b->mark &&
           a->table == b->table && !strcmp(a->name, b->name);
}

static int find(const journal *j, const change *c)
{
    for (unsigned i = 0; i < j->n; i++)
        if (same(&j->c[i], c))
            return (int)i;
    return -1;
}

static bool str_member(const json_doc *d, int obj, const char *key, char *out, size_t cap, bool need)
{
    int t = json_member(d, obj, key);
    if (t < 0) {
        out[0] = '\0';
        return !need;
    }
    long l = json_str(d, t, out, cap);
    return l >= 0 && (size_t)l < cap && strlen(out) == (size_t)l;
}

static bool parse_journal(const char *text, size_t len, journal *j, char *err, size_t errlen)
{
    static json_tok tok[4096];
    json_doc d;
    memset(j, 0, sizeof *j);
    int rc = json_parse(&d, (const uint8_t *)text, len, tok, sizeof tok / sizeof tok[0]);
    if (rc != JSON_OK || !json_is(&d, 0, JSON_OBJ))
        return fail(err, errlen, "not a JSON object (%s)", rc ? json_strerror(rc) : "another value");
    int64_t ver;
    int v = json_member(&d, 0, "version"), arr = json_member(&d, 0, "changes");
    if (v < 0 || !json_int(&d, v, &ver) || ver != 1)
        return fail(err, errlen, "version is not 1");
    if (arr < 0 || !json_is(&d, arr, JSON_ARR))
        return fail(err, errlen, "no changes array");
    if (tok[arr].size > SYS_MAX_CHANGES)
        return fail(err, errlen, "more than %d changes", SYS_MAX_CHANGES);
    for (unsigned i = 0; i < tok[arr].size; i++) {
        int e = json_elem(&d, arr, i);
        change *c = &j->c[j->n];
        char kind[16], owner[24];
        int64_t n;
        if (e < 0 || !json_is(&d, e, JSON_OBJ) || !str_member(&d, e, "kind", kind, sizeof kind, true) ||
            !str_member(&d, e, "owner", owner, sizeof owner, true))
            return fail(err, errlen, "change %u: no kind or owner", i + 1);
        for (int k = K_NFT; k <= K_LAST; k++)
            if (!strcmp(kind, KIND[k]))
                c->kind = (uint8_t)k;
        int o = owner_of(owner);
        c->owner = (uint8_t)(o < 0 ? O_N : o);
        int t;
        if ((t = json_member(&d, e, "family")) >= 0 && (!json_int(&d, t, &n) || (n != 4 && n != 6)))
            return fail(err, errlen, "change %u: family", i + 1);
        c->family = t >= 0 ? (uint8_t)n : 0;
        if ((t = json_member(&d, e, "mark")) >= 0 && (!json_int(&d, t, &n) || n < 0 || n > 0xffffffffll))
            return fail(err, errlen, "change %u: mark", i + 1);
        c->mark = t >= 0 ? (uint32_t)n : 0;
        if ((t = json_member(&d, e, "table")) >= 0 && (!json_int(&d, t, &n) || n < 0 || n > 0xffffffffll))
            return fail(err, errlen, "change %u: table", i + 1);
        c->table = t >= 0 ? (uint32_t)n : 0;
        if ((t = json_member(&d, e, "time")) >= 0 && !json_int(&d, t, &c->time))
            return fail(err, errlen, "change %u: time", i + 1);
        const char *nk = c->kind == K_SYSCTL ? "key" : "name";
        if (!str_member(&d, e, nk, c->name, sizeof c->name, c->kind == K_NFT || c->kind == K_SYSCTL) ||
            !str_member(&d, e, "before", c->before, sizeof c->before, false) ||
            !str_member(&d, e, "value", c->value, sizeof c->value, false) ||
            !str_member(&d, e, "boot", c->boot, sizeof c->boot, false) ||
            !str_member(&d, e, "config", c->src, sizeof c->src, false))
            return fail(err, errlen, "change %u: a string member missing or too long", i + 1);
        char why[160];
        if (!change_valid(c, why, sizeof why))
            return fail(err, errlen, "change %u: %s", i + 1, why);
        j->n++;
    }
    return true;
}

/* the journal file: missing = empty; anything but a regular file of root's (this process's uid) not writable by
 * others, at most SYS_JOURNAL_MAX bytes, is refused */
static bool load(journal *j, bool check_owner, char *err, size_t errlen)
{
    const char *p = journal_path();
    memset(j, 0, sizeof *j);
    int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ENOENT)
            return true;
        return fail(err, errlen, "%s: %s", p, strerror(errno));
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > (off_t)SYS_JOURNAL_MAX ||
        (check_owner && (st.st_uid != 0 || (st.st_mode & 022) || st.st_nlink != 1))) {
        close(fd);
        return fail(err, errlen, "%s: not a regular file of uid %u, not writable by others, of at most %u bytes: "
                    "refused (it is not titer's journal)", p, 0u, SYS_JOURNAL_MAX);
    }
    static char text[SYS_JOURNAL_MAX + 1];
    size_t len = 0;
    for (;;) {
        ssize_t k = read(fd, text + len, sizeof text - 1 - len);
        if (k < 0 && errno == EINTR)
            continue;
        if (k < 0) {
            close(fd);
            return fail(err, errlen, "%s: %s", p, strerror(errno));
        }
        if (k == 0)
            break;
        len += (size_t)k;
        if (len >= sizeof text - 1)
            break;
    }
    close(fd);
    text[len] = '\0';
    char why[256];
    if (!parse_journal(text, len, j, why, sizeof why))
        return fail(err, errlen, "%s: %s; nothing is changed (the file is not titer's journal: once its changes "
                    "are checked by hand, it may be removed)", p, why);
    return true;
}

static void put_str(sbuf *b, const char *k, const char *v)
{
    sbuf_printf(b, ", \"%s\": \"", k);
    sbuf_json_str(b, v);
    sbuf_add(b, "\"", 1);
}

static bool save(const journal *j, char *err, size_t errlen)
{
    const char *p = journal_path();
    if (j->n == 0) {
        if (unlink(p) != 0 && errno != ENOENT)
            return fail(err, errlen, "%s: %s", p, strerror(errno));
        return true;
    }
    sbuf b;
    sbuf_init(&b, SYS_JOURNAL_MAX);
    sbuf_printf(&b, "{\"version\": 1, \"changes\": [");
    for (unsigned i = 0; i < j->n; i++) {
        const change *c = &j->c[i];
        sbuf_printf(&b, "%s\n  {\"kind\": \"%s\", \"owner\": \"%s\"", i ? "," : "", KIND[c->kind], OWNER[c->owner]);
        if (c->kind == K_RULE || c->kind == K_ROUTE)
            sbuf_printf(&b, ", \"family\": %u", c->family);
        if (c->kind == K_RULE)
            sbuf_printf(&b, ", \"mark\": %u", c->mark);
        if (c->kind == K_RULE || c->kind == K_ROUTE)
            sbuf_printf(&b, ", \"table\": %u", c->table);
        if (c->kind == K_NFT)
            put_str(&b, "name", c->name);
        if (c->kind == K_SYSCTL) {
            put_str(&b, "key", c->name);
            put_str(&b, "before", c->before);
            put_str(&b, "value", c->value);
        }
        if (c->boot[0])
            put_str(&b, "boot", c->boot);
        if (c->src[0])
            put_str(&b, "config", c->src);
        sbuf_printf(&b, ", \"time\": %lld}", (long long)c->time);
    }
    sbuf_printf(&b, "\n]}\n");
    if (b.failed) {
        sbuf_free(&b);
        return fail(err, errlen, "%s: the journal would be longer than %u bytes", p, SYS_JOURNAL_MAX);
    }
    /* the directory: made for root when missing (OpenWrt: /var/lib is in memory) */
    char dir[256];
    snprintf(dir, sizeof dir, "%s", p);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
            sbuf_free(&b);
            return fail(err, errlen, "%s: %s", dir, strerror(errno));
        }
    }
    char tmp[256];
    snprintf(tmp, sizeof tmp, "%s.new", p);
    unlink(tmp);                            /* of a write that did not end (a link someone put there goes too) */
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    bool ok = fd >= 0;
    if (ok && fchmod(fd, 0644) != 0)
        ok = false;
    size_t off = 0;
    while (ok && off < b.len) {
        ssize_t k = write(fd, b.p + off, b.len - off);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            ok = false;
        else
            off += (size_t)k;
    }
    if (ok && fsync(fd) != 0)
        ok = false;
    int e = errno;
    if (fd >= 0)
        close(fd);
    if (ok && rename(tmp, p) != 0) {
        e = errno;
        ok = false;
    }
    sbuf_free(&b);
    if (!ok) {
        unlink(tmp);
        return fail(err, errlen, "%s: %s", p, strerror(e));
    }
    if (sl && sl != dir) {
        int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd >= 0) {
            fsync(dfd);
            close(dfd);
        }
    }
    return true;
}

/* one process at a time changes the journal and the state it describes (bounded: 30 s) */
static int lock_journal(char *err, size_t errlen)
{
    char lp[256];
    snprintf(lp, sizeof lp, "%s.lock", journal_path());
    char dir[256];
    snprintf(dir, sizeof dir, "%s", lp);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
            fail(err, errlen, "%s: %s", dir, strerror(errno));
            return -1;
        }
    }
    int fd = open(lp, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (fd < 0) {
        fail(err, errlen, "%s: %s", lp, strerror(errno));
        return -1;
    }
    for (int i = 0; i < 300; i++) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0)
            return fd;
        if (errno != EWOULDBLOCK && errno != EINTR)
            break;
        struct timespec ts = { 0, 100000000 };
        nanosleep(&ts, NULL);
    }
    close(fd);
    fail(err, errlen, "%s: another titer system command holds it (30 s)", lp);
    return -1;
}

/* ---- the primitives -------------------------------------------------------------------------------------------- */

/* runs PROG (looked up in the system's directories only) with args and input on stdin; its output (stderr and
 * stdout, at most outcap-1 bytes) into out; the exit status, -1 when it could not run or took too long */
static int run(const char *prog, const char *const *args, const char *input, char *out, size_t outcap)
{
    static const char *const dirs[] = { "/usr/sbin", "/sbin", "/usr/bin", "/bin" };
    char path[64] = "";
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0] && !path[0]; i++) {
        snprintf(path, sizeof path, "%s/%s", dirs[i], prog);
        if (access(path, X_OK) != 0)
            path[0] = '\0';
    }
    out[0] = '\0';
    if (!path[0]) {
        snprintf(out, outcap, "%s: not found in /usr/sbin, /sbin, /usr/bin or /bin", prog);
        return -1;
    }
    size_t inlen = input ? strlen(input) : 0;
    if (inlen > 60000) {
        snprintf(out, outcap, "%s: input too long", prog);
        return -1;
    }
    int in[2], o[2];
    if (pipe2(in, O_CLOEXEC) != 0)
        return -1;
    if (pipe2(o, O_CLOEXEC) != 0) {
        close(in[0]);
        close(in[1]);
        return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(in[0]); close(in[1]); close(o[0]); close(o[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(in[0], 0);
        dup2(o[1], 1);
        dup2(o[1], 2);
        const char *argv[16];
        size_t n = 0;
        argv[n++] = prog;
        for (size_t i = 0; args[i] && n < 15; i++)
            argv[n++] = args[i];
        argv[n] = NULL;
        static const char *const envp[] = { "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", NULL };
        execve(path, (char *const *)(uintptr_t)argv, (char *const *)(uintptr_t)envp);
        _exit(127);
    }
    close(in[0]);
    close(o[1]);
    if (inlen && write(in[1], input, inlen) != (ssize_t)inlen) {
        /* the program ended early: its output says why */
    }
    close(in[1]);
    size_t got = 0;
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    bool late = false;
    for (;;) {
        struct timespec t1;
        clock_gettime(CLOCK_MONOTONIC, &t1);
        long left = NFT_WAIT_MS - (long)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000);
        if (left <= 0) {
            late = true;
            break;
        }
        struct pollfd pf = { .fd = o[0], .events = POLLIN };
        int r = poll(&pf, 1, (int)left);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            late = r == 0;
            break;
        }
        char buf[1024];
        ssize_t k = read(o[0], buf, sizeof buf);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            break;
        for (ssize_t i = 0; i < k && got + 1 < outcap; i++)
            out[got++] = buf[i];
        out[got] = '\0';
    }
    close(o[0]);
    if (late)
        kill(pid, SIGKILL);
    int st;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
        ;
    while (got && (out[got - 1] == '\n' || out[got - 1] == ' '))
        out[--got] = '\0';
    for (size_t i = 0; i < got; i++)                /* one line for the messages */
        if (out[i] == '\n' || (unsigned char)out[i] < 0x20)
            out[i] = ' ';
    if (late) {
        snprintf(out, outcap, "%s did not end within %d s", prog, NFT_WAIT_MS / 1000);
        return -1;
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static bool nft(const char *ruleset, char *err, size_t errlen)
{
    static const char *const args[] = { "-f", "-", NULL };
    char out[2048];
    int rc = run("nft", args, ruleset, out, sizeof out);
    if (rc != 0)
        return fail(err, errlen, "nft -f: %s", out[0] ? out : "failed");
    return true;
}

/* table inet NAME removed: added and deleted in one transaction, so a missing table is no error */
static bool nft_drop(const char *name, char *err, size_t errlen)
{
    char r[128];
    snprintf(r, sizeof r, "table inet %s\ndelete table inet %s\n", name, name);
    return nft(r, err, errlen);
}

/* rtnetlink: one request and its acknowledgement; 0 or the negative errno the kernel answered */
static int nl_request(void *msg, size_t len)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return -errno;
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (sendto(fd, msg, len, 0, (struct sockaddr *)&sa, sizeof sa) != (ssize_t)len) {
        int e = errno;
        close(fd);
        return -e;
    }
    char buf[4096];
    for (;;) {
        ssize_t k = recv(fd, buf, sizeof buf, 0);
        if (k < 0 && errno == EINTR)
            continue;
        if (k < 0) {
            int e = errno;
            close(fd);
            return -e;
        }
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)k); h = NLMSG_NEXT(h, k))
            if (h->nlmsg_type == NLMSG_ERROR) {
                int e = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
                close(fd);
                return e;
            }
    }
}

static void nl_attr32(struct nlmsghdr *h, unsigned short type, uint32_t v)
{
    struct rtattr *a = (struct rtattr *)((char *)h + NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(4);
    memcpy(RTA_DATA(a), &v, 4);
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len);
}

/* ip rule add|del fwmark MARK lookup TABLE (family 4 or 6) */
static int nl_rule(bool add, int family, uint32_t mark, uint32_t table)
{
    struct { struct nlmsghdr h; struct fib_rule_hdr r; char a[64]; } m;
    memset(&m, 0, sizeof m);
    m.h.nlmsg_len = NLMSG_LENGTH(sizeof m.r);
    m.h.nlmsg_type = add ? RTM_NEWRULE : RTM_DELRULE;
    m.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_EXCL : 0);
    m.r.family = family == 6 ? AF_INET6 : AF_INET;
    m.r.action = FR_ACT_TO_TBL;
    m.r.table = table < 256 ? (uint8_t)table : RT_TABLE_UNSPEC;
    nl_attr32(&m.h, FRA_FWMARK, mark);
    nl_attr32(&m.h, FRA_TABLE, table);
    return nl_request(&m, m.h.nlmsg_len);
}

/* ip route add|del local 0.0.0.0/0 (::/0) dev lo table TABLE */
static int nl_route(bool add, int family, uint32_t table)
{
    struct { struct nlmsghdr h; struct rtmsg r; char a[64]; } m;
    memset(&m, 0, sizeof m);
    m.h.nlmsg_len = NLMSG_LENGTH(sizeof m.r);
    m.h.nlmsg_type = add ? RTM_NEWROUTE : RTM_DELROUTE;
    m.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | (add ? NLM_F_CREATE | NLM_F_EXCL : 0);
    m.r.rtm_family = family == 6 ? AF_INET6 : AF_INET;
    m.r.rtm_table = table < 256 ? (unsigned char)table : RT_TABLE_UNSPEC;
    m.r.rtm_protocol = add ? RTPROT_BOOT : RTPROT_UNSPEC;
    m.r.rtm_scope = add ? RT_SCOPE_HOST : RT_SCOPE_NOWHERE;
    m.r.rtm_type = RTN_LOCAL;
    nl_attr32(&m.h, RTA_TABLE, table);
    unsigned lo = if_nametoindex("lo");
    if (!lo)
        return -ENODEV;
    nl_attr32(&m.h, RTA_OIF, lo);
    return nl_request(&m, m.h.nlmsg_len);
}

/* the routes of table TABLE (family 4 or 6; mark 0), or the policy rules fwmark MARK lookup TABLE: their number, or
 * a negative errno */
static int nl_count(int family, uint32_t table, uint32_t mark)
{
    struct { struct nlmsghdr h; struct rtmsg r; } m;
    memset(&m, 0, sizeof m);
    m.h.nlmsg_len = NLMSG_LENGTH(sizeof m.r);
    m.h.nlmsg_type = mark ? RTM_GETRULE : RTM_GETROUTE;
    m.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    m.r.rtm_family = family == 6 ? AF_INET6 : AF_INET;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return -errno;
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (sendto(fd, &m, m.h.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof sa) != (ssize_t)m.h.nlmsg_len) {
        int e = errno;
        close(fd);
        return -e;
    }
    static char buf[32768];
    int count = 0;
    for (;;) {
        ssize_t k = recv(fd, buf, sizeof buf, 0);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0) {
            int e = k < 0 ? errno : EIO;
            close(fd);
            return -e;
        }
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)k); h = NLMSG_NEXT(h, k)) {
            if (h->nlmsg_type == NLMSG_DONE) {
                close(fd);
                return count;
            }
            if (h->nlmsg_type == NLMSG_ERROR) {
                int e = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
                close(fd);
                return e ? e : count;
            }
            if (h->nlmsg_type != (mark ? RTM_NEWRULE : RTM_NEWROUTE))
                continue;
            /* struct fib_rule_hdr and struct rtmsg: the table at the same offset, attributes after the same size */
            struct rtmsg *r = NLMSG_DATA(h);
            uint32_t t = r->rtm_table, fw = 0;
            int al = (int)RTM_PAYLOAD(h);
            for (struct rtattr *a = RTM_RTA(r); RTA_OK(a, al); a = RTA_NEXT(a, al)) {
                if (a->rta_type == (mark ? FRA_TABLE : RTA_TABLE) && RTA_PAYLOAD(a) >= 4)
                    memcpy(&t, RTA_DATA(a), 4);
                if (mark && a->rta_type == FRA_FWMARK && RTA_PAYLOAD(a) >= 4)
                    memcpy(&fw, RTA_DATA(a), 4);
            }
            if (t == table && fw == mark)
                count++;
        }
    }
}

static bool sysctl_path(const char *key, char *path, size_t cap)
{
    if (!sysctl_known(key))
        return false;
    snprintf(path, cap, "/proc/sys/%s", key);
    for (char *p = path + 10; *p; p++)
        if (*p == '.')
            *p = '/';
    return true;
}

static bool sysctl_read(const char *key, char *val, size_t cap, char *err, size_t errlen)
{
    char path[96];
    if (!sysctl_path(key, path, sizeof path))
        return fail(err, errlen, "sysctl %s: not a key titer changes", key);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return fail(err, errlen, "sysctl %s: %s", key, strerror(errno));
    ssize_t k = read(fd, val, cap - 1);
    close(fd);
    if (k <= 0)
        return fail(err, errlen, "sysctl %s: nothing read", key);
    val[k] = '\0';
    val[strspn(val, "0123456789")] = '\0';
    if (!val[0])
        return fail(err, errlen, "sysctl %s: not a number", key);
    return true;
}

static bool sysctl_write(const char *key, const char *val, char *err, size_t errlen)
{
    char path[96], line[32];
    if (!sysctl_path(key, path, sizeof path))
        return fail(err, errlen, "sysctl %s: not a key titer changes", key);
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return fail(err, errlen, "sysctl %s: %s", key, strerror(errno));
    /* the number alone, in one write: a handler may take the number and leave a newline after it unread (the
     * IPv6 forwarding handler of Linux 6.12 returned 1 for "1\n"), and a second write at a non-zero position is
     * ignored by the kernel; what the key holds afterwards is read back */
    int n = snprintf(line, sizeof line, "%s", val);
    errno = 0;
    ssize_t k = write(fd, line, (size_t)n);
    int e = errno;
    close(fd);
    if (k < 0)
        return fail(err, errlen, "sysctl %s=%s: %s", key, val, strerror(e));
    char now[32];
    if (!sysctl_read(key, now, sizeof now, err, errlen))
        return false;
    if (strcmp(now, val) != 0)
        return fail(err, errlen, "sysctl %s=%s: the key holds %s after the write (%zd of %d bytes taken)", key, val, now,
                    k, n);
    return true;
}

/* ---- one change: made, and taken back -------------------------------------------------------------------------- */

static const char *fam_any(int family) { return family == 6 ? "::/0" : "0.0.0.0/0"; }

static void describe(const change *c, char *out, size_t cap)
{
    switch (c->kind) {
    case K_NFT: snprintf(out, cap, "nftables table inet %s", c->name); break;
    case K_RULE: snprintf(out, cap, "policy rule IPv%u fwmark 0x%x lookup %u", c->family, c->mark, c->table); break;
    case K_ROUTE: snprintf(out, cap, "route IPv%u local %s dev lo table %u", c->family, fam_any(c->family), c->table); break;
    case K_SYSCTL: snprintf(out, cap, "sysctl %s %s -> %s", c->name, c->before, c->value); break;
    default: snprintf(out, cap, "?"); break;
    }
}

/* takes back c; true when it is gone (also when it was never made, or the state went away with a reboot) */
static bool undo_one(const change *c, char *err, size_t errlen)
{
    int rc;
    char why[256];
    switch (c->kind) {
    case K_NFT:
        return nft_drop(c->name, err, errlen);
    case K_RULE:
        for (int i = 0; i < 16; i++) {          /* a rule added twice (by hand) goes as often */
            rc = nl_rule(false, c->family, c->mark, c->table);
            if (rc == -ENOENT || rc == -ESRCH || rc == -EAFNOSUPPORT)
                return true;
            if (rc)
                return fail(err, errlen, "ip rule del fwmark 0x%x lookup %u: %s", c->mark, c->table, strerror(-rc));
        }
        return true;
    case K_ROUTE:
        rc = nl_route(false, c->family, c->table);
        if (rc && rc != -ESRCH && rc != -ENOENT && rc != -EAFNOSUPPORT)
            return fail(err, errlen, "ip route del local %s table %u: %s", fam_any(c->family), c->table, strerror(-rc));
        return true;
    case K_SYSCTL: {
        char now[24], path[96];
        if (sysctl_path(c->name, path, sizeof path) && access(path, F_OK) != 0 && errno == ENOENT)
            return true;                        /* no IPv6 in this kernel (any more): nothing to take back */
        if (!sysctl_read(c->name, now, sizeof now, why, sizeof why))
            return fail(err, errlen, "%s", why);
        /* changed since by someone else: theirs now, left as it is */
        if (strcmp(now, c->value))
            return true;
        return sysctl_write(c->name, c->before, err, errlen);
    }
    default:
        return fail(err, errlen, "unknown change");
    }
}

/* drops runtime entries of another boot or network namespace: their state is gone */
static unsigned drop_stale(journal *j)
{
    char now[64];
    here(now, sizeof now);
    unsigned k = 0, dropped = 0;
    for (unsigned i = 0; i < j->n; i++) {
        if (j->c[i].boot[0] && now[0] && strcmp(j->c[i].boot, now)) {
            dropped++;
            continue;
        }
        j->c[k++] = j->c[i];
    }
    j->n = k;
    return dropped;
}

/* ---- what a configuration asks for ----------------------------------------------------------------------------- */

static bool is_loopback(const struct sockaddr_storage *a)
{
    if (a->ss_family == AF_INET)
        return (ntohl(((const struct sockaddr_in *)a)->sin_addr.s_addr) >> 24) == 127;
    const struct in6_addr *x = &((const struct sockaddr_in6 *)a)->sin6_addr;
    return IN6_IS_ADDR_LOOPBACK(x) || (IN6_IS_ADDR_V4MAPPED(x) && x->s6_addr[12] == 127);
}

static bool is_any(const struct sockaddr_storage *a)
{
    if (a->ss_family == AF_INET)
        return ((const struct sockaddr_in *)a)->sin_addr.s_addr == htonl(INADDR_ANY);
    return IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *)a)->sin6_addr);
}

static unsigned port_of(const struct sockaddr_storage *a)
{
    return a->ss_family == AF_INET ? ntohs(((const struct sockaddr_in *)a)->sin_port) :
                                     ntohs(((const struct sockaddr_in6 *)a)->sin6_port);
}

/* the listener each part of the firewall sends to: [kind][family 0 = IPv4, 1 = IPv6] */
enum { P_NAT, P_LOCAL, P_TPROXY, P_QUIC, P_N };
typedef struct { const listener_cfg *l[P_N][2]; } plan;

static bool make_plan(const config *c, plan *p, char *err, size_t errlen)
{
    static const char *const what[P_N] = { "transparent", "transparent (loopback)", "tproxy", "quic" };
    memset(p, 0, sizeof *p);
    for (uint32_t i = 0; i < c->n_listeners; i++) {
        const listener_cfg *l = &c->listeners[i];
        int k;
        if (l->mode == LM_TRANSPARENT) k = is_loopback(&l->addr) ? P_LOCAL : P_NAT;
        else if (l->mode == LM_TPROXY) k = P_TPROXY;
        else if (l->mode == LM_QUIC) k = P_QUIC;
        else continue;
        if ((k == P_TPROXY || k == P_QUIC) && is_loopback(&l->addr))
            return fail(err, errlen, "firewall: the %s listener %s is on a loopback address: TPROXY hands it nothing "
                        "(it takes the LAN's connections in prerouting)", what[k], l->name[0] ? l->name : "");
        bool v6only = l->addr.ss_family == AF_INET6 && !l->dual_stack;
        for (int f = 0; f < 2; f++) {
            if ((f == 0 && v6only) || (f == 1 && l->addr.ss_family == AF_INET))
                continue;
            if (p->l[k][f])
                return fail(err, errlen, "firewall: two %s listeners for IPv%d (ports %u and %u): the firewall sends "
                            "the connections to one", what[k], f ? 6 : 4, port_of(&p->l[k][f]->addr), port_of(&l->addr));
            p->l[k][f] = l;
        }
    }
    for (int f = 0; f < 2; f++)
        if (p->l[P_NAT][f] && p->l[P_TPROXY][f])
            return fail(err, errlen, "firewall: a transparent and a tproxy listener for IPv%d: the LAN's TCP "
                        "connections go to one of them (two configurations, or one listener)", f ? 6 : 4);
    return true;
}

bool sys_config_check(const config *c, const char *origin, char *err, size_t errlen)
{
    if (!c->firewall)
        return true;
    plan p;
    char why[256];
    if (!make_plan(c, &p, why, sizeof why))
        return fail(err, errlen, "%s: %s", origin, why);
    bool any = false, lan = false;
    for (int k = 0; k < P_N; k++)
        for (int f = 0; f < 2; f++) {
            any |= p.l[k][f] != NULL;
            lan |= p.l[k][f] && k != P_LOCAL;
        }
    if (!any)
        return fail(err, errlen, "%s: firewall yes, but no transparent, tproxy or quic listener to send connections "
                    "to", origin);
    if (lan && !c->n_fw_ifaces && !c->fw_any_iface)
        return fail(err, errlen, "%s: firewall yes with a listener for the LAN: firewall_interfaces names the "
                    "interfaces whose connections it takes (or any)", origin);
    return true;
}

static void addr_text(const listener_cfg *l, int f, char *out, size_t cap)
{
    char a[INET6_ADDRSTRLEN] = "";
    if (l->addr.ss_family == AF_INET)
        inet_ntop(AF_INET, &((const struct sockaddr_in *)&l->addr)->sin_addr, a, sizeof a);
    else
        inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)&l->addr)->sin6_addr, a, sizeof a);
    snprintf(out, cap, f ? "[%s]:%u" : "%s:%u", a, port_of(&l->addr));
}

static void ports(sbuf *b, const uint16_t *p, uint32_t n)
{
    sbuf_printf(b, "{ ");
    for (uint32_t i = 0; i < n; i++)
        sbuf_printf(b, "%s%u", i ? ", " : "", p[i]);
    sbuf_printf(b, " }");
}

/* one rule per interface of firewall_interfaces (none: every interface) */
static void per_iface(sbuf *b, const config *c, const char *rest)
{
    if (c->fw_any_iface || !c->n_fw_ifaces) {
        sbuf_printf(b, "\t\t%s\n", rest);
        return;
    }
    for (uint32_t i = 0; i < c->n_fw_ifaces; i++)
        sbuf_printf(b, "\t\tiifname \"%s\" %s\n", c->fw_ifaces[i], rest);
}

/* the ruleset of table inet titer (empty when the configuration has no firewall); the families TPROXY's policy
 * routing is needed for in *route (bit 0 IPv4, bit 1 IPv6) */
static void ruleset(const config *c, const plan *p, uid_t uid, sbuf *b, unsigned *route)
{
    *route = 0;
    if (!c->firewall)
        return;
    static const char *const fam[2] = { "ipv4", "ipv6" }, *const ip[2] = { "ip", "ip6" };
    char r[512], a[64];
    sbuf_printf(b, "table inet titer\ndelete table inet titer\ntable inet titer {\n");
    if (p->l[P_NAT][0] || p->l[P_NAT][1]) {
        sbuf_printf(b, "\tchain nat_prerouting {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n");
        for (int f = 0; f < 2; f++) {
            const listener_cfg *l = p->l[P_NAT][f];
            if (!l)
                continue;
            sbuf t;
            sbuf_init(&t, 1024);
            sbuf_printf(&t, "fib daddr type != local meta nfproto %s tcp dport ", fam[f]);
            ports(&t, c->fw_ports, c->n_fw_ports);
            addr_text(l, f, a, sizeof a);
            if (is_any(&l->addr)) sbuf_printf(&t, " redirect to :%u", port_of(&l->addr));
            else sbuf_printf(&t, " dnat %s to %s", ip[f], a);
            snprintf(r, sizeof r, "%s", t.p ? t.p : "");
            sbuf_free(&t);
            per_iface(b, c, r);
        }
        sbuf_printf(b, "\t}\n");
    }
    if (p->l[P_LOCAL][0] || p->l[P_LOCAL][1]) {
        /* this machine's own connections, except titer's (its user) and those to itself */
        sbuf_printf(b, "\tchain nat_output {\n\t\ttype nat hook output priority -100; policy accept;\n");
        for (int f = 0; f < 2; f++) {
            const listener_cfg *l = p->l[P_LOCAL][f];
            if (!l)
                continue;
            sbuf_printf(b, "\t\tmeta skuid != %u oifname != \"lo\" meta nfproto %s tcp dport ", (unsigned)uid, fam[f]);
            ports(b, c->fw_ports, c->n_fw_ports);
            addr_text(l, f, a, sizeof a);
            sbuf_printf(b, " dnat %s to %s\n", ip[f], a);
        }
        sbuf_printf(b, "\t}\n");
    }
    if (p->l[P_TPROXY][0] || p->l[P_TPROXY][1] || p->l[P_QUIC][0] || p->l[P_QUIC][1]) {
        sbuf_printf(b, "\tchain tproxy_prerouting {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n"
                       "\t\tsocket transparent 1 meta mark set 0x%x accept\n", c->fw_mark);
        for (int k = P_TPROXY; k <= P_QUIC; k++)
            for (int f = 0; f < 2; f++) {
                const listener_cfg *l = p->l[k][f];
                if (!l)
                    continue;
                *route |= 1u << f;
                sbuf t;
                sbuf_init(&t, 1024);
                sbuf_printf(&t, "fib daddr type != local meta nfproto %s %s dport ", fam[f], k == P_QUIC ? "udp" : "tcp");
                if (k == P_QUIC) ports(&t, c->fw_quic_ports, c->n_fw_quic_ports);
                else ports(&t, c->fw_ports, c->n_fw_ports);
                addr_text(l, f, a, sizeof a);
                if (is_any(&l->addr)) sbuf_printf(&t, " tproxy %s to :%u", ip[f], port_of(&l->addr));
                else sbuf_printf(&t, " tproxy %s to %s", ip[f], a);
                sbuf_printf(&t, " meta mark set 0x%x accept", c->fw_mark);
                snprintf(r, sizeof r, "%s", t.p ? t.p : "");
                sbuf_free(&t);
                per_iface(b, c, r);
            }
        sbuf_printf(b, "\t}\n");
    }
    sbuf_printf(b, "}\n");
}

/* the changes c asks for, in the order they are made (taken back in the reverse order) */
static unsigned wanted(const config *c, const plan *p, unsigned route, const char *src, change *w)
{
    unsigned n = 0;
    char now[64];
    here(now, sizeof now);
    for (int f = 0; f < 2; f++)
        if (c->forwarding & (1u << f)) {
            memset(&w[n], 0, sizeof w[n]);
            w[n].kind = K_SYSCTL;
            snprintf(w[n].name, sizeof w[n].name, "%s", SYSCTL[f]);
            snprintf(w[n].value, sizeof w[n].value, "1");
            n++;
        }
    for (int f = 0; f < 2; f++)
        if (route & (1u << f)) {
            memset(&w[n], 0, sizeof w[n]);
            w[n].kind = K_ROUTE;
            w[n].family = (uint8_t)(f ? 6 : 4);
            w[n].table = c->fw_table;
            n++;
            memset(&w[n], 0, sizeof w[n]);
            w[n].kind = K_RULE;
            w[n].family = (uint8_t)(f ? 6 : 4);
            w[n].mark = c->fw_mark;
            w[n].table = c->fw_table;
            n++;
        }
    (void)p;
    if (c->firewall) {
        memset(&w[n], 0, sizeof w[n]);
        w[n].kind = K_NFT;
        snprintf(w[n].name, sizeof w[n].name, "titer");
        n++;
    }
    for (unsigned i = 0; i < n; i++) {
        w[i].owner = O_TITER;
        snprintf(w[i].boot, sizeof w[i].boot, "%s", now);
        snprintf(w[i].src, sizeof w[i].src, "%s", src);
        w[i].time = (int64_t)time(NULL);
    }
    return n;
}

/* ---- the commands ---------------------------------------------------------------------------------------------- */

static bool need_root(const char *cmd)
{
    if (geteuid() == 0)
        return true;
    fprintf(stderr, "titer system %s: needs root (it changes the system's network settings)\n", cmd);
    return false;
}

static const char *user_name(uid_t uid, char *buf, size_t len)
{
    struct passwd *pw = getpwuid(uid);
    if (pw)
        snprintf(buf, len, "%s", pw->pw_name);
    else
        snprintf(buf, len, "uid %u", (unsigned)uid);
    return buf;
}

/* a directory root may trust: root's, not writable by group or others */
static bool root_dir(const struct stat *st)
{
    return st->st_uid == 0 && !(st->st_mode & 022);
}

/* the configuration titer system apply reads as root. The path (a relative one after
 * the working directory) is walked from / one name at a time with openat(O_PATH | O_NOFOLLOW), so that the directory
 * a name is looked up in is the one held open and examined. A symbolic link anywhere on the way is followed (at most
 * 8 in all) only when the directory holding it is root's and not writable by group or others: such an entry is
 * root's choice; in any other directory a link is refused unread. The file is opened only after it is found to be a
 * regular file (a FIFO or a device is refused before any open), without following a link, and read from that
 * descriptor, so the file whose owner and mode decide is the file read. trusted: the file is root's, not writable by
 * group or others, and so is every directory a name was looked up in on the way (".." and the directories of
 * followed links included); else why names the file, or the first such directory, its owner and mode. A file root
 * may not trust is refused unread when its own directory is one root may not trust and the file belongs to root or
 * to another user than that directory's owner (a hard link to a file of root's or of someone else, whatever its link
 * count when the descriptor is examined), or when it has more than one link. The text, or NULL with the reason in
 * err; the resolved path in real (CFG_PATH_MAX). */
static char *read_config(const char *conf, char *real, bool *trusted, char *why, size_t whylen, char *err,
                         size_t errlen)
{
    char rest[PATH_MAX], rpath[PATH_MAX] = "", bad[PATH_MAX] = "", here[PATH_MAX], who[64], who2[64];
    struct stat ds, bs = { 0 };                 /* the directory a name is looked up in; the first one not trusted */
    int w;
    if (conf[0] == '/') {
        w = snprintf(rest, sizeof rest, "%s", conf);
    } else {
        char cwd[PATH_MAX];
        if (!getcwd(cwd, sizeof cwd) || cwd[0] != '/') {
            fail(err, errlen, "%s: the working directory: %s", conf, strerror(errno));
            return NULL;
        }
        w = snprintf(rest, sizeof rest, "%s/%s", cwd, conf);
    }
    if (w < 0 || w >= (int)sizeof rest) {
        fail(err, errlen, "%s: path too long", conf);
        return NULL;
    }
    int dfd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0 || fstat(dfd, &ds) != 0) {
        fail(err, errlen, "%s: the directory /: %s", conf, strerror(errno));
        if (dfd >= 0)
            close(dfd);
        return NULL;
    }
    bool path_ok = true;
    int links = 0;
    char *p = rest;
    for (;;) {
        if (path_ok && !root_dir(&ds)) {
            path_ok = false;
            bs = ds;
            snprintf(bad, sizeof bad, "%s", rpath[0] ? rpath : "/");
        }
        while (*p == '/')
            p++;
        char *sl = strchr(p, '/');
        size_t len = sl ? (size_t)(sl - p) : strlen(p);
        bool last = !sl || !sl[strspn(sl, "/")];
        char name[NAME_MAX + 1];
        if (!len || len > NAME_MAX || (last && (sl || (len == 1 && p[0] == '.') ||
                                                (len == 2 && p[0] == '.' && p[1] == '.')))) {
            fail(err, errlen, "%s: not the name of a file", conf);
            close(dfd);
            return NULL;
        }
        memcpy(name, p, len);
        name[len] = '\0';
        p += len;                               /* the rest: "" or from a '/' */
        if (!strcmp(name, "."))
            continue;
        if (!strcmp(name, "..")) {
            int up = openat(dfd, "..", O_PATH | O_DIRECTORY | O_CLOEXEC);
            close(dfd);
            if (up < 0 || fstat(up, &ds) != 0) {
                fail(err, errlen, "%s: the directory above %s: %s", conf, rpath[0] ? rpath : "/", strerror(errno));
                if (up >= 0)
                    close(up);
                return NULL;
            }
            dfd = up;
            char *s = strrchr(rpath, '/');
            if (s)
                *s = '\0';
            continue;
        }
        if (snprintf(here, sizeof here, "%s/%s", rpath, name) >= (int)sizeof here) {
            fail(err, errlen, "%s: path too long", conf);
            close(dfd);
            return NULL;
        }
        struct stat fs;
        int fd = openat(dfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0 || fstat(fd, &fs) != 0) {
            if (last)
                fail(err, errlen, "%s: %s", here, strerror(errno));
            else
                fail(err, errlen, "%s: its directory %s: %s", conf, here, strerror(errno));
            if (fd >= 0)
                close(fd);
            close(dfd);
            return NULL;
        }
        if (S_ISLNK(fs.st_mode)) {
            char to[PATH_MAX], next[PATH_MAX];
            ssize_t n = -1;
            if (!root_dir(&ds))
                fail(err, errlen, "%s is a symbolic link in the directory %s (owner %s, mode %04o), which is not "
                     "root's or is writable by others: not followed", here, rpath[0] ? rpath : "/",
                     user_name(ds.st_uid, who, sizeof who), (unsigned)(ds.st_mode & 07777));
            else if (links == 8)
                fail(err, errlen, "%s: more than 8 symbolic links", conf);
            else if ((n = readlinkat(fd, "", to, sizeof to - 1)) <= 0)
                fail(err, errlen, "%s: %s", here, n < 0 ? strerror(errno) : "an empty link");
            close(fd);
            if (n > 0) {
                to[n] = '\0';
                if (snprintf(next, sizeof next, "%s%s", to, p) >= (int)sizeof next) {
                    fail(err, errlen, "%s: the link's target is too long", conf);
                    n = -1;
                }
            }
            if (n <= 0) {
                close(dfd);
                return NULL;
            }
            links++;
            memcpy(rest, next, strlen(next) + 1);
            p = rest;
            if (to[0] == '/') {                 /* from / again; the directories walked so far still count */
                close(dfd);
                dfd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
                if (dfd < 0 || fstat(dfd, &ds) != 0) {
                    fail(err, errlen, "%s: the directory /: %s", conf, strerror(errno));
                    if (dfd >= 0)
                        close(dfd);
                    return NULL;
                }
                rpath[0] = '\0';
            }
            continue;
        }
        if (!last) {
            if (!S_ISDIR(fs.st_mode)) {
                fail(err, errlen, "%s: its directory %s: %s", conf, here, strerror(ENOTDIR));
                close(fd);
                close(dfd);
                return NULL;
            }
            close(dfd);
            dfd = fd;
            ds = fs;
            memcpy(rpath, here, strlen(here) + 1);
            continue;
        }
        close(fd);
        if (!S_ISREG(fs.st_mode)) {
            fail(err, errlen, "%s is not a regular file: not opened", here);
            close(dfd);
            return NULL;
        }
        fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        int oe = errno;
        close(dfd);
        if (fd < 0) {
            fail(err, errlen, "%s: %s", here, strerror(oe));
            return NULL;
        }
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_dev != fs.st_dev || st.st_ino != fs.st_ino) {
            fail(err, errlen, "%s changed while it was opened", here);
            close(fd);
            return NULL;
        }
        if (snprintf(real, CFG_PATH_MAX, "%s", here) >= CFG_PATH_MAX - 1) {
            fail(err, errlen, "%s: path too long", here);
            close(fd);
            return NULL;
        }
        *trusted = false;
        if (st.st_uid != 0 || (st.st_mode & 022))
            fail(why, whylen, "%s (owner %s, mode %04o) is not root's or is writable by others", real,
                 user_name(st.st_uid, who, sizeof who), (unsigned)(st.st_mode & 07777));
        else if (!path_ok)
            fail(why, whylen, "the directory %s of %s (owner %s, mode %04o) is not root's or is writable by others",
                 bad, real, user_name(bs.st_uid, who, sizeof who), (unsigned)(bs.st_mode & 07777));
        else
            *trusted = true;
        /* checked on the descriptor, so that no rename between the open and fstat lets a file of root's through:
         * in a directory root may not trust, a file of root's or of another user than the directory's owner is one
         * someone else made there (a hard link) or placed there; the link count is the second check */
        if (!*trusted && !root_dir(&ds) && (st.st_uid == 0 || st.st_uid != ds.st_uid)) {
            fail(err, errlen, "%s; the file belongs to %s, its directory %s to %s: not read (in a directory root may "
                 "not trust only a file of the directory's owner is read)", why, user_name(st.st_uid, who, sizeof who),
                 rpath[0] ? rpath : "/", user_name(ds.st_uid, who2, sizeof who2));
            close(fd);
            return NULL;
        }
        if (!*trusted && st.st_nlink != 1) {
            fail(err, errlen, "%s; it has %lu links (a hard link to a file elsewhere): not read", why,
                 (unsigned long)st.st_nlink);
            close(fd);
            return NULL;
        }
        if (st.st_size > (off_t)(1u << 20)) {
            fail(err, errlen, "%s: larger than %u bytes", real, 1u << 20);
            close(fd);
            return NULL;
        }
        return read_text_fd(fd, real, 1u << 20, err, errlen);
    }
}

/* the plan of a configuration's text: parsed and its firewall directives checked (sys_config_check), nothing more.
 * The files it names (rules, lists, users, keys, pages) are neither opened nor checked here: titer reads them
 * as the user it runs as (systemd's User=titer while this runs as root, mostly without a 'user' line), so their
 * owner checks are titer's and titer -t's, and root opens nothing the plan does not need */
static bool load_config(const char *text, const char *path, config *c, plan *p, uid_t *uid, char *err, size_t errlen)
{
    if (!config_parse(text, path, c, err, errlen) || !sys_config_check(c, path, err, errlen))
        return false;
    if (!make_plan(c, p, err, errlen))
        return false;
    *uid = 0;
    if (c->firewall && (p->l[P_LOCAL][0] || p->l[P_LOCAL][1])) {
        /* titer's own connections are not sent back to it: its user, as the service runs it */
        const char *u = c->user[0] ? c->user : "titer";
        struct passwd *pw = getpwnam(u);
        if (!pw)
            return fail(err, errlen, "firewall: the user '%s' titer runs as does not exist (its connections are kept out "
                        "of the redirect of this machine's own)", u);
        *uid = pw->pw_uid;
    }
    return true;
}

static int cmd_show(const char *conf)
{
    static config c;
    plan p;
    uid_t uid;
    char err[1536];
    char *text = read_text_file(conf, 1u << 20, err, sizeof err);
    bool ok = text && load_config(text, conf, &c, &p, &uid, err, sizeof err);
    free(text);
    if (!ok) {
        fprintf(stderr, "titer system show: %s\n", err);
        return 1;
    }
    sbuf b;
    sbuf_init(&b, 1 << 16);
    unsigned route;
    ruleset(&c, &p, uid, &b, &route);
    change w[8];
    unsigned n = wanted(&c, &p, route, conf, w);
    if (!n) {
        printf("# %s asks for no system change\n", conf);
        sbuf_free(&b);
        return 0;
    }
    printf("# the system changes of %s (titer system apply)\n", conf);
    for (unsigned i = 0; i < n; i++) {
        if (w[i].kind == K_ROUTE)
            printf("ip -%u route add local %s dev lo table %u\n", w[i].family, fam_any(w[i].family), w[i].table);
        else if (w[i].kind == K_RULE)
            printf("ip -%u rule add fwmark 0x%x lookup %u\n", w[i].family, w[i].mark, w[i].table);
        else if (w[i].kind == K_SYSCTL)
            printf("sysctl -w %s=%s\n", w[i].name, w[i].value);
        else if (w[i].kind == K_NFT)
            printf("nft -f - <<'EOF'\n%sEOF\n", b.p ? b.p : "");
    }
    sbuf_free(&b);
    return 0;
}

/* makes change w (recorded in j and saved before it is made); false with the reason */
static bool make(journal *j, const change *w, const char *rules, char *err, size_t errlen)
{
    int at = find(j, w);
    change c = *w;
    if (at >= 0 && strcmp(j->c[at].src, c.src))
        return fail(err, errlen, "made already for %s (titer system apply -c of another configuration): the firewall "
                    "and forwarding belong to one configuration", j->c[at].src);
    if (c.kind == K_SYSCTL) {
        char now[24];
        if (!sysctl_read(c.name, now, sizeof now, err, errlen))
            return false;
        if (at >= 0) {
            snprintf(c.before, sizeof c.before, "%s", j->c[at].before);    /* the value from before titer */
        } else if (!strcmp(now, c.value)) {
            return true;                        /* already so: nothing titer would take back */
        } else {
            snprintf(c.before, sizeof c.before, "%s", now);
        }
    }
    if (c.kind == K_RULE && at < 0) {
        int r = nl_count(c.family, c.table, c.mark);
        if (r < 0 && r != -EAFNOSUPPORT)
            return fail(err, errlen, "policy rules: %s", strerror(-r));
        if (r > 0)
            return fail(err, errlen, "ip rule fwmark 0x%x lookup %u (IPv%u) exists already, made by another program "
                        "(another firewall_mark or firewall_table)", c.mark, c.table, c.family);
    }
    if (c.kind == K_ROUTE && at < 0) {
        int r = nl_count(c.family, c.table, 0);
        if (r < 0 && r != -EAFNOSUPPORT)
            return fail(err, errlen, "routing table %u: %s", c.table, strerror(-r));
        if (r > 0)
            return fail(err, errlen, "routing table %u (IPv%u) has routes titer did not make: another firewall_table",
                        c.table, c.family);
    }
    if (at < 0) {
        if (j->n == SYS_MAX_CHANGES)
            return fail(err, errlen, "the journal is full (%d changes)", SYS_MAX_CHANGES);
        j->c[j->n++] = c;
        if (!save(j, err, errlen)) {
            j->n--;
            return false;
        }
    }
    int rc;
    switch (c.kind) {
    case K_SYSCTL:
        return sysctl_write(c.name, c.value, err, errlen);
    case K_ROUTE:
        rc = nl_route(true, c.family, c.table);
        if (rc == -EEXIST && at >= 0)
            return true;
        if (rc)
            return fail(err, errlen, "ip route add local %s dev lo table %u: %s", fam_any(c.family), c.table,
                        rc == -EEXIST ? "it exists already, made by another program" : strerror(-rc));
        return true;
    case K_RULE:
        rc = nl_rule(true, c.family, c.mark, c.table);
        if (rc == -EEXIST && at >= 0)
            return true;
        if (rc)
            return fail(err, errlen, "ip rule add fwmark 0x%x lookup %u: %s", c.mark, c.table,
                        rc == -EEXIST ? "it exists already, made by another program (another firewall_mark)" :
                        strerror(-rc));
        return true;
    case K_NFT:
        return nft(rules, err, errlen);
    default:
        return fail(err, errlen, "unknown change");
    }
}

/* takes back the entries of j that keep(entry) rejects, newest first; the journal saved after each; false when one
 * stays (its reason in err; the others are still taken back) */
static bool undo_where(journal *j, bool (*drop)(const change *, const void *), const void *arg, bool quiet,
                       char *err, size_t errlen)
{
    bool ok = true;
    err[0] = '\0';
    for (unsigned i = j->n; i-- > 0;) {
        if (!drop(&j->c[i], arg))
            continue;
        char why[512], what[320];
        describe(&j->c[i], what, sizeof what);
        if (!undo_one(&j->c[i], why, sizeof why)) {
            if (ok)
                snprintf(err, errlen, "%s: %s", what, why);
            fprintf(stderr, "titer system: %s stays: %s\n", what, why);
            ok = false;
            continue;
        }
        if (!quiet)
            printf("titer system: undone: %s\n", what);
        memmove(&j->c[i], &j->c[i + 1], (j->n - i - 1) * sizeof j->c[0]);
        j->n--;
        char e2[300];
        if (!save(j, e2, sizeof e2)) {
            snprintf(err, errlen, "%s", e2);
            return false;
        }
    }
    return ok;
}

typedef struct { const change *w; unsigned n; const char *src; } want_set;
static bool not_wanted(const change *c, const void *arg)
{
    const want_set *ws = arg;
    if (c->owner != O_TITER || strcmp(c->src, ws->src))
        return false;
    for (unsigned i = 0; i < ws->n; i++)
        if (same(c, &ws->w[i]))
            return false;
    return true;
}
static bool titer_runtime(const change *c, const void *arg)
{
    return c->owner == O_TITER && c->boot[0] && !strcmp(c->src, (const char *)arg);
}

static int cmd_apply(const char *conf)
{
    if (!need_root("apply"))
        return 1;
    static config c;
    plan p;
    uid_t uid;
    char err[1536];
    char real[CFG_PATH_MAX], untrusted[768];
    bool trusted;
    char *text = read_config(conf, real, &trusted, untrusted, sizeof untrusted, err, sizeof err);
    if (!text) {
        fprintf(stderr, "titer system apply: %s\n", err);
        return 1;
    }
    if (!trusted) {
        /* a file the service's user (or anyone but root) may change is never acted on as root; it is
         * read for one answer only, without parsing it further: whether it sets a directive of titer system. None:
         * nothing to do, the journal untouched (the service starts); one: refused, the service does not start */
        bool asks = config_has_system_directive(text);
        free(text);
        if (!asks)
            return 0;
        fprintf(stderr, "titer system apply: %s; it sets firewall or forwarding directives, which root applies only "
                "from a regular file of root's in a directory of root's, neither writable by others: nothing applied. "
                "The fix: chown root: and chmod go-w on the file and its directory (the service reads it through its "
                "group), or the firewall and forwarding directives taken out of it\n", untrusted);
        return 1;
    }
    bool loaded = load_config(text, real, &c, &p, &uid, err, sizeof err);
    free(text);
    if (!loaded) {
        fprintf(stderr, "titer system apply: %s\n", err);
        return 1;
    }
    sbuf b;
    sbuf_init(&b, 1 << 16);
    unsigned route;
    ruleset(&c, &p, uid, &b, &route);
    change w[8];
    unsigned n = wanted(&c, &p, route, real, w);
    int lk = lock_journal(err, sizeof err);
    static journal j;
    if (lk < 0 || !load(&j, true, err, sizeof err)) {
        fprintf(stderr, "titer system apply: %s\n", err);
        sbuf_free(&b);
        if (lk >= 0)
            close(lk);
        return 1;
    }
    if (drop_stale(&j) && !save(&j, err, sizeof err))
        fprintf(stderr, "titer system apply: %s\n", err);
    /* what the configuration no longer asks for (a crash's leftovers, a firewall turned off) is taken back first */
    want_set ws = { w, n, real };
    bool ok = undo_where(&j, not_wanted, &ws, false, err, sizeof err);
    for (unsigned i = 0; ok && i < n; i++) {
        char why[1024];
        if (!make(&j, &w[i], b.p, why, sizeof why)) {
            snprintf(err, sizeof err, "%s", why);
            ok = false;
        }
    }
    if (!ok) {
        /* nothing half made: the clients go directly, as with titer stopped */
        fprintf(stderr, "titer system apply: %s; titer's changes are taken back\n", err);
        char e2[512];
        undo_where(&j, titer_runtime, real, true, e2, sizeof e2);
    } else if (n) {
        printf("titer system: applied %u change(s) of %s\n", n, real);
    }
    sbuf_free(&b);
    close(lk);
    return ok ? 0 : 1;
}

typedef struct { bool stop; const char *src; } undo_filter;
static bool filtered(const change *c, const void *arg)
{
    const undo_filter *f = arg;
    /* the service's stop: the redirects and policy routing go (the clients go directly), forwarding stays so that
     * they keep their route */
    if (f->stop && c->kind == K_SYSCTL)
        return false;
    if (f->src && strcmp(c->src, f->src))
        return false;
    return true;
}

static int cmd_undo(bool stop, const char *conf)
{
    if (!need_root("undo"))
        return 1;
    char err[1024];
    int lk = lock_journal(err, sizeof err);
    static journal j;
    if (lk < 0 || !load(&j, true, err, sizeof err)) {
        fprintf(stderr, "titer system undo: %s\n", err);
        if (lk >= 0)
            close(lk);
        return 1;
    }
    if (drop_stale(&j) && !save(&j, err, sizeof err))
        fprintf(stderr, "titer system undo: %s\n", err);
    char real[PATH_MAX];
    if (conf && !realpath(conf, real))
        snprintf(real, sizeof real, "%s", conf);  /* a removed configuration: as the journal names it */
    undo_filter f = { stop, conf ? real : NULL };
    bool ok = undo_where(&j, filtered, &f, false, err, sizeof err);
    close(lk);
    if (!ok) {
        fprintf(stderr, "titer system undo: %s (kept in %s)\n", err, journal_path());
        return 1;
    }
    return 0;
}

static int cmd_status(bool json)
{
    char err[1024];
    static journal j;
    /* any user may look; only root's journal is believed */
    if (!load(&j, true, err, sizeof err)) {
        fprintf(stderr, "titer system status: %s\n", err);
        return 1;
    }
    char now[64];
    here(now, sizeof now);
    if (json) {
        printf("{\"journal\": ");
        sbuf b;
        sbuf_init(&b, 512);
        sbuf_json_str(&b, journal_path());
        printf("\"%s\", \"changes\": [", b.p ? b.p : "");
        sbuf_free(&b);
        for (unsigned i = 0; i < j.n; i++) {
            char what[320];
            describe(&j.c[i], what, sizeof what);
            sbuf e;
            sbuf_init(&e, 1024);
            sbuf_printf(&e, "%s{\"kind\": \"%s\", \"owner\": \"%s\", \"what\": \"", i ? ", " : "", KIND[j.c[i].kind],
                        OWNER[j.c[i].owner]);
            sbuf_json_str(&e, what);
            sbuf_printf(&e, "\", \"runtime\": %s, \"stale\": %s, \"time\": %lld}", j.c[i].boot[0] ? "true" : "false",
                        j.c[i].boot[0] && now[0] && strcmp(j.c[i].boot, now) ? "true" : "false",
                        (long long)j.c[i].time);
            fwrite(e.p ? e.p : "", 1, e.len, stdout);
            sbuf_free(&e);
        }
        printf("]}\n");
        return 0;
    }
    if (!j.n) {
        printf("no system changes recorded (%s)\n", journal_path());
        return 0;
    }
    printf("system changes recorded in %s (undone by titerctl undo):\n", journal_path());
    for (unsigned i = 0; i < j.n; i++) {
        char what[320];
        describe(&j.c[i], what, sizeof what);
        const char *when = now[0] && strcmp(j.c[i].boot, now) ? "of an earlier boot: gone already" : "this boot";
        printf("  %2u. %s (%s%s%s, %s)\n", i + 1, what, OWNER[j.c[i].owner], j.c[i].src[0] ? " " : "", j.c[i].src, when);
    }
    return 0;
}

static void sys_usage(FILE *f)
{
    fprintf(f, "usage: titer system show|apply [-c CONFIG]\n"
               "       titer system undo [--stop] [-c CONFIG]\n"
               "       titer system status [--json]\n"
               "journal: %s\n", journal_path());
}

int sys_main(int argc, char **argv)
{
    if (argc < 2) {
        sys_usage(stderr);
        return 2;
    }
    const char *cmd = argv[1];
    if (!strcmp(cmd, "--help") || !strcmp(cmd, "-h")) {     /* as titer -h names it: no subcommand needed */
        sys_usage(stdout);
        return 0;
    }
    static const struct option longopts[] = {
        { "config", required_argument, NULL, 'c' }, { "stop", no_argument, NULL, 'r' },
        { "json", no_argument, NULL, 'j' }, { "help", no_argument, NULL, 'h' }, { NULL, 0, NULL, 0 } };
    const char *conf = DEFAULT_CONFIG;
    bool conf_given = false;
    bool stop = false, json = false;
    int o;
    optind = 2;
    while ((o = getopt_long(argc, argv, "+c:h", longopts, NULL)) != -1) {
        switch (o) {
        case 'c': conf = optarg; conf_given = true; break;
        case 'r': stop = true; break;
        case 'j': json = true; break;
        case 'h': sys_usage(stdout); return 0;
        default: sys_usage(stderr); return 2;
        }
    }
    int rest = argc - optind;
    if (!strcmp(cmd, "show") && !rest) return cmd_show(conf);
    if (!strcmp(cmd, "apply") && !rest) return cmd_apply(conf);
    if (!strcmp(cmd, "undo") && !rest) return cmd_undo(stop, conf_given ? conf : NULL);
    if (!strcmp(cmd, "status") && !rest) return cmd_status(json);
    sys_usage(stderr);
    return 2;
}

int sys_ctl(int argc, char **argv)
{
    if (argc < 1)
        return -1;
    if (!strcmp(argv[0], "undo") && argc == 1) {
        char *a[] = { (char *)(uintptr_t)"system", (char *)(uintptr_t)"undo", NULL };
        return sys_main(2, a);
    }
    if (!strcmp(argv[0], "changes") && (argc == 1 || (argc == 2 && !strcmp(argv[1], "--json"))))
        return cmd_status(argc == 2);
    return -1;
}

void sys_start_check(const config *c)
{
    if (!c->firewall && !c->forwarding)
        return;
    static journal j;
    char err[512];
    if (!load(&j, false, err, sizeof err)) {
        log_warn("system changes: %s", err);
        return;
    }
    char now[64];
    here(now, sizeof now);
    bool fw = !c->firewall;
    for (unsigned i = 0; i < j.n; i++)
        if (j.c[i].kind == K_NFT && j.c[i].owner == O_TITER && (!now[0] || !strcmp(j.c[i].boot, now)))
            fw = true;
    if (!fw)
        log_warn("firewall yes, but titer system apply has not loaded the table inet titer in this boot (the packaged "
                 "services run it before titer; a titer started otherwise needs it first, as root): no connection is "
                 "sent to titer yet");
}
