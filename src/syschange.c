/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* System changes and their journal (syschange.h). Only a fixed vocabulary is ever written or undone: the nftables
 * table inet titer (by name, through nft -f), policy rules fwmark M lookup T and local default routes of table T
 * (rtnetlink) and two sysctl keys of forwarding. The journal is checked on every read (root's, a regular file, not
 * writable by others, every entry of that vocabulary), so a journal someone else wrote makes no command run. */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <grp.h>
#include <limits.h>
#include <net/if.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#ifdef __linux__
#include <sys/random.h>
#endif
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#ifdef __linux__
#include <linux/fib_rules.h>
#include <linux/inet_diag.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#else                                       /* FreeBSD and OpenBSD: the pf anchor titer, sysctl(3) */
#if !defined(__FreeBSD__) && !defined(__OpenBSD__)
#error "build feature firewall: the system layer is Linux's, FreeBSD's or OpenBSD's, not yet this system's"
#endif
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#ifdef __FreeBSD__
#include <netlink/netlink.h>
#include <netlink/netlink_generic.h>
#include <netlink/netlink_snl.h>
#include <netlink/netlink_snl_generic.h>
#include <netpfil/pf/pf_nl.h>
#include <sys/endian.h>
#include <sys/procctl.h>
#include <sys/file.h>
#include <sys/socketvar.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <netinet/in_pcb.h>
#include <netinet/tcp.h>
#include <netinet/tcp_fsm.h>
#include <netinet/tcp_var.h>
#else
#include <sys/ioctl.h>
#include <endian.h>
#include <stddef.h>
#include <net/if_dl.h>
#include <net/route.h>
#endif
#include <sys/sysctl.h>
#endif
#ifdef __OpenBSD__
#include <netinet/tcp_fsm.h>
#endif

#include "titer.h"
#include "config.h"
#include "util.h"
#include "feature.h"
#include "json.h"
#include "log.h"
#include "sbuf.h"
#include "syschange.h"
#include "capsicum.h"
#ifdef __linux__
#include "handover.h"
#include "quic.h"
#include "nfct.h"
#endif

#define DEFAULT_CONFIG TITER_CONF_DEFAULT
#define IPFW_SET "30"                  /* FreeBSD, keep_client_ip: titer's ipfw rules (ipfw_text) */
#define IPFW_NAME "50-59 of set " IPFW_SET
#define IPFW_PORT "1023"               /* the loopback port the answers are sent to: titer's sockets alone take them */
#define NFT_WAIT_MS 30000           /* a tool run as root (nft -f): at most this long each */

enum { K_NFT = 1, K_RULE, K_ROUTE, K_SYSCTL, K_MODULE, K_PF, K_IPFW, K_LAST = K_IPFW };
static const char *const KIND[] = { "", "nft-table", "ip-rule", "ip-route", "sysctl", "kernel-module", "pf-anchor",
                                    "ipfw-rules" };
enum { O_TITER = 0, O_N };
static const char *const OWNER[O_N] = { "titer" };
/* the kernel module titer loads (firewall_forward deny: its drops reach titer through NFLOG), the file that loads it at
 * boot on systems with systemd-modules-load (TITER_MODULES_DIR in tests) and that file's text: removed by an undo only
 * while it is exactly this text */
#define FW_MODULE "nfnetlink_log"
#define FW_MODULE_FILE "titer.conf"
#define FW_MODULE_TEXT "# titer: firewall_forward deny hands its drops to titer through NFLOG (titer system apply)\n" \
                       FW_MODULE "\n"
#ifdef __linux__
#define CT_ACCT "net.netfilter.nf_conntrack_acct"
/* the sysctl keys titer changes (forwarding; with a handover listener the byte counts of connection tracking); nothing
 * else is read or written under /proc/sys */
static const char *const SYSCTL[] = { "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding", CT_ACCT };
#else
/* the sysctl(3) keys titer changes (forwarding, as gateway_enable and ipv6_gateway_enable of rc.conf set them at
 * boot); nothing else is written */
static const char *const SYSCTL[] = { "net.inet.ip.forwarding", "net.inet6.ip6.forwarding" };
/* the pf anchor titer loads its rules into (PF_ANCHOR, syschange.h): the one titer writes; pf.conf calls it (anchor
 * "titer"), titer never edits pf.conf; pflog0 carries the drops of firewall_forward deny to titer (src/fwlog.c) */
#endif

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
#ifdef __OpenBSD__
/* OpenBSD: the boot, as a random id titer system keeps in /var/run, which /etc/rc empties at every boot (OpenBSD has
 * no boot id; kern.boottime moves with a step of the clock, ntpd's at the start among them, and a journal that took
 * the same boot for another would drop live changes without their undo). Made by root when missing (the first command
 * of a boot), never by another user (/var/run is root's alone): "" for a command that cannot read or make it, whose
 * journal then keeps every entry. pf and the forwarding sysctls are the machine's (one pf for every rdomain) */
#define BOOT_ID_FILE "/var/run/titer-system.boot"
static void here(char *out, size_t cap)
{
    out[0] = '\0';
    char id[40] = "";
    for (int tries = 0; tries < 2 && !id[0]; tries++) {
        int fd = open(BOOT_ID_FILE, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) {
            struct stat st;
            ssize_t k = -1;
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 022))
                k = read(fd, id, 32);
            close(fd);
            id[k == 32 ? 32 : 0] = '\0';
            if (strspn(id, "0123456789abcdef") != 32)
                id[0] = '\0';
            break;                              /* a file that is not root's id is not replaced: unknown */
        }
        if (errno != ENOENT || geteuid() != 0)
            break;
        unsigned char r[16];
        if (getentropy(r, sizeof r) != 0)
            break;
        char hex[33];
        for (size_t i = 0; i < sizeof r; i++)
            snprintf(hex + 2 * i, sizeof hex - 2 * i, "%02x", r[i]);
        fd = open(BOOT_ID_FILE, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        if (fd < 0 && errno != EEXIST)
            break;
        if (fd >= 0) {
            bool ok = write(fd, hex, 32) == 32;
            close(fd);
            if (!ok) {
                unlink(BOOT_ID_FILE);
                break;
            }
        }                                       /* made, or made by a command running at the same time: read */
    }
    if (id[0] && cap > 32)
        snprintf(out, cap, "%s", id);
}
#elif !defined(__linux__)
/* FreeBSD: the boot, as kern.boot_id (16 random bytes drawn at each boot; kern.boottime moves with a step of the
 * clock, and a journal that took the same boot for another would drop live changes without their undo); pf and the
 * forwarding sysctls are those of the vnet the command runs in, one journal per file system (a vnet jail has its
 * own, or TITER_JOURNAL) */
static void here(char *out, size_t cap)
{
    unsigned char id[16];
    size_t len = sizeof id;
    out[0] = '\0';
    if (sysctlbyname("kern.boot_id", id, &len, NULL, 0) != 0 || len != sizeof id || cap < 2 * sizeof id + 1)
        return;
    for (size_t i = 0; i < sizeof id; i++)
        snprintf(out + 2 * i, cap - 2 * i, "%02x", id[i]);
}
#else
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
#endif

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
#ifndef __linux__
    if (c->kind == K_NFT || c->kind == K_RULE || c->kind == K_ROUTE || c->kind == K_MODULE)
        return fail(err, errlen, "%s: a change of Linux, not of this system", KIND[c->kind]);
#endif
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
    case K_PF:
#ifndef __linux__
        if (c->owner != O_TITER || strcmp(c->name, PF_ANCHOR))
            return fail(err, errlen, "pf-anchor '%s': titer writes only the anchor " PF_ANCHOR, c->name);
        break;
#else
        return fail(err, errlen, "pf-anchor: not a change of this system");
#endif
    case K_IPFW:
#ifdef __FreeBSD__
        if (c->owner != O_TITER || strcmp(c->name, IPFW_NAME))
            return fail(err, errlen, "ipfw-rules '%s': titer writes only its rules " IPFW_NAME, c->name);
        break;
#else
        return fail(err, errlen, "ipfw-rules: not a change of this system");
#endif
    case K_MODULE:
        if (c->owner != O_TITER || strcmp(c->name, FW_MODULE) || c->boot[0])
            return fail(err, errlen, "kernel-module '%s': titer loads only " FW_MODULE ", recorded without a boot",
                        c->name);
        break;
    default:
        return fail(err, errlen, "unknown kind");
    }
    if (c->kind != K_MODULE && !c->boot[0])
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
        if (!str_member(&d, e, nk, c->name, sizeof c->name, c->kind == K_NFT || c->kind == K_SYSCTL ||
                        c->kind == K_MODULE || c->kind == K_PF || c->kind == K_IPFW) ||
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

/* the journal's directory made with mode 0711 whatever the umask: the units' UMask=0027 would leave 0710, which the
 * service's user (not in root's group) cannot enter to read the journal at the start or the accepted copy. Only a
 * directory made here is changed (EEXIST: left as it is, and checked by journal_dir_ok). */
static int make_root_dir(const char *dir)
{
    if (mkdir(dir, 0711) != 0)
        return -1;
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int r = fd >= 0 ? fchmod(fd, 0711) : -1;
    int e = errno;
    if (fd >= 0)
        close(fd);
    errno = e;
    return r;
}

/* the journal's directory: root's and written by no one else, else nothing is read or written there (a user that may
 * write it could take root's journal away, or swap it, between two commands) */
static bool journal_dir_ok(char *err, size_t errlen)
{
    char dir[256];
    snprintf(dir, sizeof dir, "%s", journal_path());
    char *sl = strrchr(dir, '/');
    if (!sl || sl == dir)
        return true;
    *sl = '\0';
    struct stat st;
    if (lstat(dir, &st) != 0) {
        if (errno == ENOENT)
            return true;                        /* made by save or the lock, for root, 0755 */
        return fail(err, errlen, "%s: %s", dir, strerror(errno));
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & 022))
        return fail(err, errlen, "%s: not a directory of root's that only root writes; the journal of titer system is "
                    "kept there", dir);
    return true;
}

#ifdef TITER_CHANGES_LEGACY
/* The journal of revision 56 and earlier, in the service's state directory, moved to the directory of root's once:
 * read from the descriptor it was checked on (a regular file of root's, written by no one else, one link) and written
 * there whole, then taken away; never renamed by name (the service's user may write the old directory). Only for the
 * default journal (not TITER_JOURNAL) and only by root. Once: the first root command writes the marker
 * TITER_CHANGES_MOVED in the directory of root's, moved or not, and the old path is never read after it, so a copy
 * the service's user kept of an old journal (another name of the file) cannot come back as root's journal later,
 * when an undo has taken the new one away. */
static void journal_migrate(void)
{
    if (geteuid() != 0 || strcmp(journal_path(), TITER_CHANGES_FILE))
        return;
    struct stat st;
    if (lstat(TITER_CHANGES_MOVED, &st) == 0 || errno != ENOENT)
        return;                                 /* done before, or a path not a marker: left alone */
    char dir[256], tmp[300], e[160];
    snprintf(dir, sizeof dir, "%s", TITER_CHANGES_FILE);
    *strrchr(dir, '/') = '\0';
    if ((make_root_dir(dir) != 0 && errno != EEXIST) || !journal_dir_ok(e, sizeof e))
        return;                                 /* the command itself refuses the directory and says why */
    char *buf = NULL;
    ssize_t n = -1;
    bool move = lstat(TITER_CHANGES_FILE, &st) != 0 && errno == ENOENT;
    int fd = move ? open(TITER_CHANGES_LEGACY, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK) : -1;
    if (fd >= 0) {
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 && !(st.st_mode & 022) && st.st_nlink == 1 &&
            st.st_size <= (off_t)SYS_JOURNAL_MAX && (buf = malloc((size_t)st.st_size + 1)))
            n = read(fd, buf, (size_t)st.st_size + 1);
        close(fd);
        if (n < 0 || n != st.st_size) {
            fprintf(stderr, "titer system: %s not moved to %s: not a regular file of root's that no one else may "
                    "write, with one link, of at most %u bytes (not trusted as titer's journal; the changes it names "
                    "are not taken back)\n", TITER_CHANGES_LEGACY, TITER_CHANGES_FILE, SYS_JOURNAL_MAX);
            free(buf);
            buf = NULL;
        }
    } else if (move && errno != ENOENT) {
        fprintf(stderr, "titer system: %s not moved to %s: %s\n", TITER_CHANGES_LEGACY, TITER_CHANGES_FILE,
                strerror(errno));
    }
    if (buf) {
        snprintf(tmp, sizeof tmp, "%s.new", TITER_CHANGES_FILE);
        unlink(tmp);
        int o = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
        /* 0644 as every write of the journal: open() applies the umask of the unit (UMask=0027 made it 0640, which
         * the service's own user cannot read), fchmod does not */
        bool ok = o >= 0 && fchmod(o, 0644) == 0 && write(o, buf, (size_t)n) == n && fsync(o) == 0;
        if (o >= 0)
            ok = close(o) == 0 && ok;
        free(buf);
        if (!ok || rename(tmp, TITER_CHANGES_FILE) != 0) {
            unlink(tmp);
            return;                             /* no marker: the next command tries again */
        }
        unlink(TITER_CHANGES_LEGACY);
        fprintf(stderr, "titer system: the journal moved from %s to %s (a directory of root's alone)\n",
                TITER_CHANGES_LEGACY, TITER_CHANGES_FILE);
    }
    int m = open(TITER_CHANGES_MOVED, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (m >= 0) {
        (void)fchmod(m, 0644);
        close(m);
    }
}
#else
static void journal_migrate(void) {}
#endif

/* the journal file: missing = empty; anything but a regular file of root's (this process's uid) not writable by
 * others, at most SYS_JOURNAL_MAX bytes, is refused */
static bool load(journal *j, bool check_owner, char *err, size_t errlen)
{
    const char *p = journal_path();
    memset(j, 0, sizeof *j);
    if (check_owner) {
        journal_migrate();
        if (!journal_dir_ok(err, errlen))
            return false;
    }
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
        if (c->kind == K_NFT || c->kind == K_MODULE || c->kind == K_PF || c->kind == K_IPFW)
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
    /* the directory: made for root when missing (OpenWrt: /var/lib is in memory), 0711 as for the accepted plans */
    char dir[256];
    snprintf(dir, sizeof dir, "%s", p);
    char *sl = strrchr(dir, '/');
    if (sl && sl != dir) {
        *sl = '\0';
        if (make_root_dir(dir) != 0 && errno != EEXIST) {
            sbuf_free(&b);
            return fail(err, errlen, "%s: %s", dir, strerror(errno));
        }
    }
    if (!journal_dir_ok(err, errlen)) {
        sbuf_free(&b);
        return false;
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
        if (make_root_dir(dir) != 0 && errno != EEXIST) {
            fail(err, errlen, "%s: %s", dir, strerror(errno));
            return -1;
        }
    }
    journal_migrate();
    if (!journal_dir_ok(err, errlen))
        return -1;
    int fd = open(lp, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (fd < 0) {
        fail(err, errlen, "%s: %s", lp, strerror(errno));
        return -1;
    }
    struct stat lst;
    if (fstat(fd, &lst) != 0 || !S_ISREG(lst.st_mode) || lst.st_uid != 0 || lst.st_nlink != 1) {
        close(fd);
        fail(err, errlen, "%s: not a regular file of root's with one link: refused (it is not titer's lock)", lp);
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
 * stdout, at most outcap-1 bytes) into out; the exit status, -1 when it could not run or took too long. Output beyond
 * outcap-1 bytes is read and dropped: *cut (when given) tells whether any was, so that a caller deciding from the
 * output never takes a missing line for an absent one */
static int run_x(const char *prog, const char *const *args, const char *input, char *out, size_t outcap, bool lines,
                 bool *cut)
{
    if (cut)
        *cut = false;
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
    size_t inlen = input ? strlen(input) : 0;     /* any length: written as the program reads it (below) */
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
    /* the input is written as the program takes it, its output read meanwhile, in one deadline: a text larger than
     * a pipe's buffer (a pf table of every address of a machine with thousands) neither blocks nor is refused. A
     * program that ends before reading all of it says why in its output (EPIPE, SIGPIPE ignored meanwhile) */
    struct sigaction ign = { .sa_handler = SIG_IGN }, old_pipe;
    sigemptyset(&ign.sa_mask);
    sigaction(SIGPIPE, &ign, &old_pipe);
    size_t sent = 0;
    if (!inlen || fcntl(in[1], F_SETFL, fcntl(in[1], F_GETFL) | O_NONBLOCK) != 0) {
        close(in[1]);
        in[1] = -1;
    }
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
        struct pollfd pf[2] = { { .fd = o[0], .events = POLLIN }, { .fd = in[1], .events = POLLOUT } };
        int r = poll(pf, in[1] >= 0 ? 2 : 1, (int)left);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            late = r == 0;
            break;
        }
        if (in[1] >= 0 && pf[1].revents) {
            bool can = (pf[1].revents & POLLOUT) != 0;
            ssize_t w = can ? write(in[1], input + sent, inlen - sent) : -1;
            if (w > 0)
                sent += (size_t)w;
            if (sent == inlen || !can || (w < 0 && errno != EAGAIN && errno != EINTR)) {
                close(in[1]);                   /* all of it, or the program stopped reading */
                in[1] = -1;
            }
        }
        if (!pf[0].revents)
            continue;
        char buf[1024];
        ssize_t k = read(o[0], buf, sizeof buf);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            break;
        ssize_t i = 0;
        for (; i < k && got + 1 < outcap; i++)
            out[got++] = buf[i];
        out[got] = '\0';
        if (i < k && cut)
            *cut = true;
    }
    close(o[0]);
    if (in[1] >= 0)
        close(in[1]);
    sigaction(SIGPIPE, &old_pipe, NULL);
    if (late)
        kill(pid, SIGKILL);
    int st;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
        ;
    while (got && (out[got - 1] == '\n' || out[got - 1] == ' '))
        out[--got] = '\0';
    for (size_t i = 0; i < got && !lines; i++)     /* one line for the messages */
        if (out[i] == '\n' || (unsigned char)out[i] < 0x20)
            out[i] = ' ';
    if (late) {
        snprintf(out, outcap, "%s did not end within %d s", prog, NFT_WAIT_MS / 1000);
        return -1;
    }
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

/* the program's output as one line, for the messages: a caller that decides from the output uses run_x with cut */
static int run(const char *prog, const char *const *args, const char *input, char *out, size_t outcap)
{
    return run_x(prog, args, input, out, outcap, false, NULL);
}

#if !defined(__linux__) || defined(TITER_PF_TEXT)
/* whether pf's main ruleset calls the anchor: out is pfctl -s rules made one line by run (each rule after a space),
 * holding anchor "ANCHOR" as a word of its own (the loaded line anchor "titer", with or without its options) */
static bool pf_calls_anchor(const char *out)
{
    static const char call[] = "anchor \"" PF_ANCHOR "\"";
    for (const char *q = out; (q = strstr(q, call)) != NULL; q += sizeof call - 1)
        if ((q == out || q[-1] == ' ') && (q[sizeof call - 1] == ' ' || q[sizeof call - 1] == '\0'))
            return true;
    return false;
}
#endif

#ifndef __linux__
/* the anchor's rules from stdin: checked first (pfctl -n), then loaded, which replaces the anchor's rules and tables
 * at once */
static bool pf_load(const char *rules, char *err, size_t errlen)
{
    static const char *const check[] = { "-n", "-a", PF_ANCHOR, "-f", "-", NULL };
    static const char *const load[] = { "-a", PF_ANCHOR, "-f", "-", NULL };
    char out[2048];
    if (run("pfctl", check, rules, out, sizeof out) != 0)
        return fail(err, errlen, "pfctl -n -a " PF_ANCHOR " -f -: %s", out[0] ? out : "failed");
    if (run("pfctl", load, rules, out, sizeof out) != 0)
        return fail(err, errlen, "pfctl -a " PF_ANCHOR " -f -: %s", out[0] ? out : "failed");
    return true;
}

/* the anchor emptied: its rules and its tables. Never its states: a connection redirected to titer keeps its state
 * until it ends, and pfctl -F all or -F states would end every connection of this machine (SSH among them) */
static bool pf_flush(char *err, size_t errlen)
{
    static const char *const rules[] = { "-a", PF_ANCHOR, "-F", "rules", NULL };
    static const char *const tables[] = { "-a", PF_ANCHOR, "-F", "Tables", NULL };
    char out[1024];
    if (run("pfctl", rules, NULL, out, sizeof out) != 0)
        return fail(err, errlen, "pfctl -a " PF_ANCHOR " -F rules: %s", out[0] ? out : "failed");
    if (run("pfctl", tables, NULL, out, sizeof out) != 0)
        return fail(err, errlen, "pfctl -a " PF_ANCHOR " -F Tables: %s", out[0] ? out : "failed");
    return true;
}

#ifdef __OpenBSD__
#define PF_ENABLE_HINT "pfctl -e; pf=YES in rc.conf.local, the default"
#define PF_RELOAD_HINT "pfctl -f /etc/pf.conf"
#define PFLOG_HINT "ifconfig pflog0 create; rcctl enable pflogd"
#else
#define PF_ENABLE_HINT "sysrc pf_enable=YES; service pf start"
#define PF_RELOAD_HINT "service pf reload"
#define PFLOG_HINT "sysrc pflog_enable=YES; service pflog start"
#endif

/* pf enabled, and its main ruleset calls the anchor (the line anchor "titer" of pf.conf, loaded): titer loads only its
 * own anchor and never edits pf.conf; without the call the anchor's rules would be loaded and never evaluated */
static bool pf_ready(char *err, size_t errlen)
{
    static const char *const info[] = { "-s", "info", NULL };
    static const char *const rules[] = { "-s", "rules", NULL };
    static char out[1 << 18];
    if (run("pfctl", info, NULL, out, sizeof out) != 0)
        return fail(err, errlen, "pfctl -s info: %s", out[0] ? out : "failed");
    if (strncmp(out, "Status: Enabled", 15) != 0)
        return fail(err, errlen, "pf is not enabled: firewall yes loads its rules into pf (" PF_ENABLE_HINT "; "
                    "/etc/pf.conf with the line anchor \"" PF_ANCHOR "\")");
    bool cut;
    if (run_x("pfctl", rules, NULL, out, sizeof out, false, &cut) != 0)
        return fail(err, errlen, "pfctl -s rules: %s", out[0] ? out : "failed");
    if (pf_calls_anchor(out))
        return true;
    if (cut)
        return fail(err, errlen, "pfctl -s rules printed more than %zu KiB and the call of the anchor " PF_ANCHOR " is "
                    "not in that part: whether pf's rules call it is not known, nothing loaded", sizeof out >> 10);
    return fail(err, errlen, "pf's rules do not call the anchor " PF_ANCHOR ": add the line\n    anchor \"" PF_ANCHOR "\"\n"
                "to /etc/pf.conf, before the rules that pass or block the traffic of firewall_interfaces, and load it "
                "(" PF_RELOAD_HINT "); titer never edits pf.conf");
}
#ifdef __FreeBSD__
/* keep_client_ip: titer's connections leave from a client's address (IP_BINDANY), and pf has no divert-reply, so
 * the servers' answers to that address would be forwarded to the client. ipfw beside pf takes them to titer: an
 * outgoing packet of this machine whose source is not one of its addresses (only root's IP_BINDANY sockets send such;
 * a forwarded packet came in on an interface and is left out) records a state; an incoming packet of such a state is
 * sent to the local stack (fwd to the loopback address), which delivers it to the socket bound to the client's
 * address. ipfw's fwd through a state applies only in the state's own direction, so the state's action is a skipto
 * to a rule of its own for the incoming packets. Rules 50-59 of set 30, titer's alone; every other packet leaves
 * them at rule 52 or after rule 59 and meets the system's own rules as before.
 * Only titer's sockets record a state: they carry SO_USER_COOKIE (sockarg), so the answers of a connection pf
 * redirected (whose source pf rewrites on the way out, before or after ipfw) record none. The fwd names a port
 * (IPFW_PORT): the kernel delivers to the socket of the packet's own addresses and ports first and else looks for a
 * listener on the fwd's address and port, never on the packet's port, so a packet that rides a state (a client
 * sending to the server from titer's source port, a server's late answer after titer's socket closed) reaches no
 * other local service. */
enum { IPFW_TCP4 = 1, IPFW_TCP6 = 2, IPFW_UDP4 = 4, IPFW_UDP6 = 8 };

static void ipfw_text(sbuf *b, unsigned keep)
{
    static const struct { unsigned bit; const char *proto, *me, *ipv; int to; } st[] = {
        { IPFW_TCP4, "tcp", "me", "ip4", 58 }, { IPFW_TCP6, "tcp", "me6", "ip6", 59 },
        { IPFW_UDP4, "udp", "me", "ip4", 58 }, { IPFW_UDP6, "udp", "me6", "ip6", 59 },
    };
    sbuf_printf(b, "add 50 set " IPFW_SET " skipto 53 ip from any to any out\n"
                   "add 51 set " IPFW_SET " check-state :titer\n"
                   "add 52 set " IPFW_SET " skipto 60 ip from any to any\n");
    for (unsigned i = 0; i < sizeof st / sizeof st[0]; i++)
        if (keep & st[i].bit)
            sbuf_printf(b, "add %u set " IPFW_SET " skipto %d %s from not %s to any %s out not recv * sockarg "
                        "record-state :titer defer-action\n", 53 + i, st[i].to, st[i].proto, st[i].me, st[i].ipv);
    if (keep & (IPFW_TCP4 | IPFW_UDP4))
        sbuf_printf(b, "add 58 set " IPFW_SET " fwd 127.0.0.1," IPFW_PORT " ip4 from any to any in\n");
    if (keep & (IPFW_TCP6 | IPFW_UDP6))
        sbuf_printf(b, "add 59 set " IPFW_SET " fwd ::1," IPFW_PORT " ip6 from any to any in\n");
}

static bool ipfw_loaded(void)
{
    int v = 0;
    size_t len = sizeof v;
    return sysctlbyname("net.inet.ip.fw.enable", &v, &len, NULL, 0) == 0;
}

/* the rules of 50-59 that are not titer's (another set): their numbers, at most one line; 0 when none, -1 when
 * ipfw could not be read (nums: the reason) */
static int ipfw_foreign(char *nums, size_t cap)
{
    static const char *const args[] = { "-S", "list", "50-59", NULL };
    static char out[1 << 14];
    int n = 0;
    nums[0] = '\0';
    bool cut;
    if (run_x("ipfw", args, NULL, out, sizeof out, false, &cut) != 0) {
        if (strstr(out, "no rules in range 50-59"))
            return 0;
        snprintf(nums, cap, "%s", out[0] ? out : "failed");
        return -1;
    }
    if (cut) {                                  /* rules past the part read would go unseen */
        snprintf(nums, cap, "printed more than %zu KiB: not read whole", sizeof out >> 10);
        return -1;
    }
    for (char *q = out; (q = strstr(q, " set ")) != NULL; q += 5) {
        /* each rule: NNNNN set S ... (run() made the lines one) */
        if (q - out < 5 || strspn(q - 5, "0123456789") != 5 || (q - out > 5 && q[-6] != ' '))
            continue;
        if (!strncmp(q + 5, IPFW_SET " ", sizeof IPFW_SET))
            continue;
        size_t l = strlen(nums);
        snprintf(nums + l, cap - l, "%s%.5s", n ? ", " : "", q - 5);
        n++;
    }
    return n;
}

static bool ipfw_ready(char *err, size_t errlen)
{
    if (!ipfw_loaded())
        return fail(err, errlen, "ipfw is not loaded: keep_client_ip takes the servers' answers to titer with ipfw "
                    "beside pf (kenv net.inet.ip.fw.default_to_accept=1; kldload ipfw; at boot ipfw_load=\"YES\" and "
                    "net.inet.ip.fw.default_to_accept=1 in /boot/loader.conf)");
    char nums[128];
    int nf = ipfw_foreign(nums, sizeof nums);
    if (nf < 0)
        return fail(err, errlen, "ipfw -S list 50-59: %s", nums);
    if (nf)
        return fail(err, errlen, "ipfw rules %s are not titer's (another set than " IPFW_SET "): titer's rules for "
                    "keep_client_ip are " IPFW_NAME, nums);
    return true;
}

/* titer's rules replaced: 50-59 of set 30 deleted (never another rule of set 30), the new ones added, in one run of
 * ipfw */
static bool ipfw_load(unsigned keep, char *err, size_t errlen)
{
    static const char *const args[] = { "-q", "/dev/stdin", NULL };
    sbuf b;
    sbuf_init(&b, 4096);
    sbuf_printf(&b, "set " IPFW_SET " delete 50-59\n");
    ipfw_text(&b, keep);
    char out[1024];
    bool ok = !b.failed && run("ipfw", args, b.p, out, sizeof out) == 0;
    sbuf_free(&b);
    return ok || fail(err, errlen, "ipfw -q /dev/stdin: %s", out[0] ? out : "failed");
}

/* titer's rules gone, 50-59 of set 30 (also when ipfw is no longer loaded: nothing is left of them then) */
static bool ipfw_flush(char *err, size_t errlen)
{
    static const char *const args[] = { "-q", "set", IPFW_SET, "delete", "50-59", NULL };
    char out[1024];
    if (!ipfw_loaded())
        return true;
    if (run("ipfw", args, NULL, out, sizeof out) != 0)
        return fail(err, errlen, "ipfw -q set " IPFW_SET " delete 50-59: %s", out[0] ? out : "failed");
    return true;
}
#endif
#else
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
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NL_OK(h, k); h = NLMSG_NEXT(h, k))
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
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NL_OK(h, k); h = NLMSG_NEXT(h, k)) {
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

#endif

#ifndef __linux__
#ifdef __OpenBSD__
/* OpenBSD has no sysctlbyname: the MIB of each key of SYSCTL */
static int sysctlbyname(const char *key, void *old, size_t *oldlen, void *nv, size_t newlen)
{
    int mib4[] = { CTL_NET, PF_INET, IPPROTO_IP, IPCTL_FORWARDING };
    int mib6[] = { CTL_NET, PF_INET6, IPPROTO_IPV6, IPV6CTL_FORWARDING };
    bool six = !strcmp(key, SYSCTL[1]);
    if (!six && strcmp(key, SYSCTL[0])) {
        errno = ENOENT;
        return -1;
    }
    return sysctl(six ? mib6 : mib4, 4, old, oldlen, nv, newlen);
}
#endif
/* sysctl(3) by name: the integer forwarding keys of SYSCTL alone */
static bool sysctl_read(const char *key, char *val, size_t cap, char *err, size_t errlen)
{
    if (!sysctl_known(key))
        return fail(err, errlen, "sysctl %s: not a key titer changes", key);
    int v;
    size_t len = sizeof v;
    if (sysctlbyname(key, &v, &len, NULL, 0) != 0)
        return fail(err, errlen, "sysctl %s: %s", key, strerror(errno));
    if (len != sizeof v || v < 0)
        return fail(err, errlen, "sysctl %s: not a number", key);
    snprintf(val, cap, "%d", v);
    return true;
}

static bool sysctl_write(const char *key, const char *val, char *err, size_t errlen)
{
    if (!sysctl_known(key))
        return fail(err, errlen, "sysctl %s: not a key titer changes", key);
    char *end;
    long l = strtol(val, &end, 10);
    if (*end || l < 0 || l > 1)
        return fail(err, errlen, "sysctl %s=%s: not 0 or 1", key, val);
    int v = (int)l;
    if (sysctlbyname(key, NULL, NULL, &v, sizeof v) != 0)
        return fail(err, errlen, "sysctl %s=%s: %s", key, val, strerror(errno));
    char now[24];
    if (!sysctl_read(key, now, sizeof now, err, errlen))
        return false;
    if (strcmp(now, val) != 0)
        return fail(err, errlen, "sysctl %s=%s: the key holds %s after the write", key, val, now);
    return true;
}

/* a key this kernel does not have (no INET6): nothing to take back */
static bool sysctl_absent(const char *key)
{
    size_t len = 0;
    return sysctlbyname(key, NULL, &len, NULL, 0) != 0 && errno == ENOENT;
}
#else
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

static bool sysctl_absent(const char *key)
{
    char path[96];
    return sysctl_path(key, path, sizeof path) && access(path, F_OK) != 0 && errno == ENOENT;
}
#endif

/* ---- one change: made, and taken back -------------------------------------------------------------------------- */

#ifdef __linux__
static const char *fam_any(int family) { return family == 6 ? "::/0" : "0.0.0.0/0"; }

/* the directory of systemd-modules-load's files */
static const char *modules_dir(void)
{
    const char *d = getenv("TITER_MODULES_DIR");
    return d && d[0] == '/' ? d : "/etc/modules-load.d";
}

/* the text of the module file (at most cap - 1 bytes, not following a link): its length, -1 when it cannot be read */
static ssize_t module_file_read(const char *path, char *out, size_t cap)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return -1;
    struct stat st;
    ssize_t n = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? read(fd, out, cap - 1) : -1;
    close(fd);
    if (n >= 0)
        out[n] = '\0';
    return n;
}

/* FW_MODULE loaded (or built in) now, or loaded with modprobe; and FW_MODULE_FILE written where
 * systemd-modules-load reads it at boot (when that directory exists and the file is not there). Neither failure
 * stops the apply: the drops are made all the same, only not counted; each is told. */
static void module_load(void)
{
    if (access("/sys/module/" FW_MODULE, F_OK) != 0) {
        const char *args[] = { FW_MODULE, NULL };
        char out[512];
        if (run("modprobe", args, NULL, out, sizeof out) != 0 || access("/sys/module/" FW_MODULE, F_OK) != 0)
            fprintf(stderr, "titer system apply: warning: the kernel module " FW_MODULE " could not be loaded (%s): "
                    "the drops of firewall_forward deny are made but not counted nor logged\n",
                    out[0] ? out : "modprobe failed");
    }
    char path[CFG_PATH_MAX + 32], cur[256];
    struct stat st;
    snprintf(path, sizeof path, "%s/" FW_MODULE_FILE, modules_dir());
    if (stat(modules_dir(), &st) != 0 || !S_ISDIR(st.st_mode))
        return;                                 /* no systemd-modules-load: each start's apply loads it */
    if (module_file_read(path, cur, sizeof cur) >= 0 || errno != ENOENT)
        return;                                 /* there already (titer's, or another program's: left as it is) */
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    /* 0644 as the other files there: open() applies the umask of the unit (UMask=0027 made it 0640) */
    bool ok = fd >= 0 && fchmod(fd, 0644) == 0 && write(fd, FW_MODULE_TEXT, sizeof FW_MODULE_TEXT - 1) == (ssize_t)(sizeof FW_MODULE_TEXT - 1);
    if (fd >= 0 && close(fd) != 0)
        ok = false;
    if (!ok)
        fprintf(stderr, "titer system apply: warning: %s: %s (" FW_MODULE " is loaded at each start of titer all "
                "the same)\n", path, strerror(errno));
}
#endif

static void describe(const change *c, char *out, size_t cap)
{
    switch (c->kind) {
#ifdef __linux__
    case K_NFT: snprintf(out, cap, "nftables table inet %s", c->name); break;
    case K_RULE: snprintf(out, cap, "policy rule IPv%u fwmark 0x%x lookup %u", c->family, c->mark, c->table); break;
    case K_ROUTE: snprintf(out, cap, "route IPv%u local %s dev lo table %u", c->family, fam_any(c->family), c->table); break;
    case K_SYSCTL: snprintf(out, cap, "sysctl %s %s -> %s", c->name, c->before, c->value); break;
    case K_MODULE: snprintf(out, cap, "kernel module %s, loaded at boot by %s/" FW_MODULE_FILE, c->name,
                            modules_dir()); break;
#else
    case K_PF: snprintf(out, cap, "pf anchor %s", c->name); break;
    case K_IPFW: snprintf(out, cap, "ipfw rules %s (keep_client_ip: the servers' answers to titer)", c->name); break;
    case K_SYSCTL: snprintf(out, cap, "sysctl %s %s -> %s", c->name, c->before, c->value); break;
#endif
    default: snprintf(out, cap, "?"); break;
    }
}

/* takes back c; true when it is gone (also when it was never made, or the state went away with a reboot) */
static bool undo_one(const change *c, char *err, size_t errlen)
{
    int rc;
    char why[256];
    switch (c->kind) {
#ifndef __linux__
    case K_PF:
        (void)rc;
        (void)why;
        return pf_flush(err, errlen);
#ifdef __FreeBSD__
    case K_IPFW:
        (void)rc;
        (void)why;
        return ipfw_flush(err, errlen);
#endif
#else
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
#endif
    case K_SYSCTL: {
        char now[24];
        if (sysctl_absent(c->name))
            return true;                        /* no IPv6 in this kernel (any more): nothing to take back */
        if (!sysctl_read(c->name, now, sizeof now, why, sizeof why))
            return fail(err, errlen, "%s", why);
        /* changed since by someone else: theirs now, left as it is */
        if (strcmp(now, c->value))
            return true;
        return sysctl_write(c->name, c->before, err, errlen);
    }
#ifdef __linux__
    case K_MODULE: {
        /* the file, while it is titer's text; the module stays loaded (another program may read NFLOG) */
        char path[CFG_PATH_MAX + 32], cur[256];
        snprintf(path, sizeof path, "%s/" FW_MODULE_FILE, modules_dir());
        ssize_t n = module_file_read(path, cur, sizeof cur);
        if (n < 0 || strcmp(cur, FW_MODULE_TEXT))
            return true;                        /* gone, or changed since: someone else's now */
        if (unlink(path) != 0 && errno != ENOENT)
            return fail(err, errlen, "%s: %s", path, strerror(errno));
        return true;
    }
#endif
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
#ifndef __linux__
        if (k == P_LOCAL)
            return fail(err, errlen, "firewall: the transparent listener %s is on a loopback address, for this "
                        "machine's own connections: pf redirects what arrives on an interface, not what this machine "
                        "sends (a listener on a LAN address or on any takes the LAN's)", l->name[0] ? l->name : "");
#endif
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

/* the first listener the firewall sends connections to on a port of 1024 or above, -1 when none: refused under
 * firewall yes by sys_config_check */
static int lowport_listener(const config *c)
{
    if (!c->firewall)
        return -1;
    for (uint32_t i = 0; i < c->n_listeners; i++) {
        const listener_cfg *l = &c->listeners[i];
        if ((l->mode == LM_TRANSPARENT || l->mode == LM_TPROXY || l->mode == LM_QUIC) && port_of(&l->addr) >= 1024)
            return (int)i;
    }
    return -1;
}

/* whether firewall_interfaces names the interface, by itself or by a prefix */
static bool if_name_match(const config *c, const char *name)
{
    for (uint32_t i = 0; i < c->n_fw_ifaces; i++) {
        const char *p = c->fw_ifaces[i];
        size_t n = strlen(p);
        if (n && p[n - 1] == '*' ? !strncmp(p, name, n - 1) : !strcmp(p, name))
            return true;
    }
    return false;
}

bool sys_config_check(const config *c, const char *origin, char *err, size_t errlen)
{
    for (uint32_t i = 0; i < c->n_listeners; i++) {
        const listener_cfg *l = &c->listeners[i];
        const char *no = !l->handover ? NULL
                         : !c->firewall ? "firewall yes (titer system apply sends titer the packets it decides by)"
                         : l->proxy_protocol ? "a listener without proxy_protocol (the kernel forwards the client's bytes as they are)"
                         : is_loopback(&l->addr) ? "a listener for the LAN, not one on a loopback address (this machine's own "
                                                   "connections are not forwarded)" : NULL;
        char a[64];
        sockaddr_format(&l->addr, a, sizeof a);
        if (no)
            return fail(err, errlen, "%s: listener %s: handover needs %s", origin, l->name[0] ? l->name : a, no);
    }
    bool handover = false;
    for (uint32_t i = 0; i < c->n_listeners; i++)
        handover |= c->listeners[i].handover;
    if (c->n_fw_flow && !handover)
        return fail(err, errlen, "%s: firewall_flowtable needs a listener with the option handover: it carries the "
                    "connections handed over, and no others", origin);
    if (c->n_fw_trust && !handover)
        return fail(err, errlen, "%s: firewall_flowtable_trust needs a listener with the option handover", origin);
    for (uint32_t i = 0; i < c->n_fw_flow; i++)
        if (c->fw_any_iface || if_name_match(c, c->fw_flow[i]))
            return fail(err, errlen, "%s: firewall_flowtable '%s' is one of firewall_interfaces: it takes the uplink's "
                        "interfaces alone (what clients send has to pass titer's chains, or a new connection on the "
                        "addresses of an open one would not be seen)", origin, c->fw_flow[i]);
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
#ifndef __linux__
    /* pf names an interface, or the group of a driver (em: every em interface): a prefix is a driver's name */
    for (uint32_t i = 0; i < c->n_fw_ifaces; i++) {
        const char *n = c->fw_ifaces[i];
        size_t l = strlen(n);
        if (strpbrk(n, ":@") || (n[l - 1] == '*' && strspn(n, "abcdefghijklmnopqrstuvwxyz") != l - 1))
            return fail(err, errlen, "%s: firewall_interfaces '%s': pf names an interface (em1, vlan10) or the "
                        "interfaces of one driver as a prefix of letters (em*: the group em)", origin, n);
    }
#endif
#ifdef __OpenBSD__
    /* pf's divert-to reaches only a socket bound to the address the rule names (src/config.c
     * config_divert_warning): a listener on any address would get no connection */
    for (int k = 0; k < P_N; k++)
        for (int f = 0; f < 2; f++)
            if (p.l[k][f] && k != P_LOCAL && is_any(&p.l[k][f]->addr))
                return fail(err, errlen, "%s: firewall yes with the listener %s on any address: pf's divert-to "
                            "reaches only a socket bound to the address the rule names; the listener is given an "
                            "address of this machine (one of the LAN's)", origin,
                            p.l[k][f]->name[0] ? p.l[k][f]->name : f ? "[::]" : "0.0.0.0");
#endif
#ifdef __FreeBSD__
    /* an IPv6 packet pf redirects to ::1 is dropped by the kernel (a loopback destination on another interface: a
     * scope violation): an IPv6 listener on any address is sent to the address of the interface the packet came in
     * on, (IF) in pf, so the interfaces are named */
    for (int k = 0; k < P_N; k++)
        if (p.l[k][1] && k != P_LOCAL && is_any(&p.l[k][1]->addr) && c->fw_any_iface)
            return fail(err, errlen, "%s: firewall_interfaces any with an IPv6 listener on any address (%s): pf "
                        "redirects IPv6 to an address of the interface it arrives on, not to ::1, which the kernel "
                        "drops there; firewall_interfaces names the interfaces", origin,
                        p.l[k][1]->name[0] ? p.l[k][1]->name : "[::]");
#endif
    if (c->fw_forward_deny && (!lan || c->fw_any_iface || !c->n_fw_ifaces))
        return fail(err, errlen, "%s: firewall_forward deny needs a listener for the LAN and firewall_interfaces "
                    "naming the LAN's interfaces (not any: the uplink's replies would be dropped too)", origin);
    for (uint32_t i = 0; i < c->n_fw_bypass; i++) {
        const fw_bypass_t *e = &c->fw_bypass[i];
        bool u = e->proto == IPPROTO_UDP;
        bool used = u ? p.l[P_QUIC][0] || p.l[P_QUIC][1]
                      : p.l[P_NAT][0] || p.l[P_NAT][1] || p.l[P_LOCAL][0] || p.l[P_LOCAL][1] || p.l[P_TPROXY][0] ||
                        p.l[P_TPROXY][1];
        if ((e->proto != IPPROTO_TCP && !u) || !used || (u ? c->fw_quic_all : c->fw_ports_all))
            continue;
        const uint16_t *pl = u ? c->fw_quic_ports : c->fw_ports;
        uint32_t n = u ? c->n_fw_quic_ports : c->n_fw_ports;
        for (uint32_t j = 0; j < n; j++)
            if (pl[j] >= e->lo && pl[j] <= e->hi)
                return fail(err, errlen, "%s: firewall_bypass %s/%u: the port is one of %s, which titer takes", origin,
                            u ? "udp" : "tcp", pl[j], u ? "firewall_quic_ports" : "firewall_ports");
    }
    /* the ports the rules send connections to (nftables redirect or TPROXY, pf rdr-to or divert-to) stay theirs while
     * titer is down; one of 1024 or above may then be bound by any local user, who receives every redirected
     * connection: refused, a warning in 1.0.0-63 */
    int i = lowport_listener(c);
    if (i >= 0) {
        const listener_cfg *l = &c->listeners[i];
        char a[64];
        sockaddr_format(&l->addr, a, sizeof a);
        return fail(err, errlen, "%s: listener %s (%s %s): the firewall sends connections to port %u, which any local "
                    "user may bind while titer is not running and so receive them: a port below 1024 is needed (such as "
                    "%s 299)", origin, l->name[0] ? l->name : a,
                    l->mode == LM_QUIC ? "quic" : l->mode == LM_TPROXY ? "tproxy" : "transparent", a,
                    port_of(&l->addr), l->mode == LM_QUIC ? "udp" : "tcp");
    }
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

/* one rule per interface of firewall_interfaces (none: every interface), matched as the packet's input interface
 * (key "iifname") or its output interface ("oifname") */
static void per_if(sbuf *b, const config *c, const char *key, const char *rest)
{
    if (c->fw_any_iface || !c->n_fw_ifaces) {
        sbuf_add(b, "\t\t", 2);
        sbuf_add(b, rest, strlen(rest));
        sbuf_add(b, "\n", 1);
        return;
    }
    for (uint32_t i = 0; i < c->n_fw_ifaces; i++) {
        sbuf_printf(b, "\t\t%s \"%s\" ", key, c->fw_ifaces[i]);
        sbuf_add(b, rest, strlen(rest));
        sbuf_add(b, "\n", 1);
    }
}

static void per_iface(sbuf *b, const config *c, const char *rest)
{
    per_if(b, c, "iifname", rest);
}

/* whether firewall_bypass names port of proto (IPPROTO_TCP or IPPROTO_UDP) */
bool sys_bypassed(const config *c, uint8_t proto, uint16_t port)
{
    for (uint32_t i = 0; i < c->n_fw_bypass; i++) {
        const fw_bypass_t *e = &c->fw_bypass[i];
        if (e->proto == proto && port >= e->lo && port <= e->hi)
            return true;
    }
    return false;
}

/* the ports firewall_ports all (u: firewall_quic_ports all) leaves alone: those of firewall_bypass of the protocol
 * and, with firewall_forward deny, DNS (53 and 853: DNS over TLS, over QUIC), which the forward chain then drops
 * unless firewall_bypass names it; false when there are none */
static bool excluded(const config *c, bool u)
{
    uint8_t pr = u ? IPPROTO_UDP : IPPROTO_TCP;
    for (uint32_t i = 0; i < c->n_fw_bypass; i++)
        if (c->fw_bypass[i].proto == pr)
            return true;
    return c->fw_forward_deny;
}

static void port_elements(sbuf *b, const config *c, uint8_t pr, bool dns)
{
    bool first = true;
    for (uint32_t i = 0; i < c->n_fw_bypass; i++) {
        const fw_bypass_t *e = &c->fw_bypass[i];
        if (e->proto != pr)
            continue;
        if (e->lo == e->hi) sbuf_printf(b, "%s%u", first ? "" : ", ", e->lo);
        else sbuf_printf(b, "%s%u-%u", first ? "" : ", ", e->lo, e->hi);
        first = false;
    }
    static const uint16_t DNS[2] = { 53, 853 };
    for (int i = 0; dns && i < 2; i++)
        if (!sys_bypassed(c, pr, DNS[i])) {
            sbuf_printf(b, "%s%u", first ? "" : ", ", DNS[i]);
            first = false;
        }
}

/* the ports a rule takes: "tcp dport { 80, 443 }" of firewall_ports (u: udp, firewall_quic_ports), with all "meta
 * l4proto tcp" and the ports of excluded() left out by the set fw_excl_tcp (fw_excl_udp); dir "dport" or "sport" */
static void taken(sbuf *b, const config *c, bool u, const char *dir)
{
    const char *pn = u ? "udp" : "tcp";
    if (!(u ? c->fw_quic_all : c->fw_ports_all)) {
        sbuf_printf(b, "%s %s ", pn, dir);
        if (u) ports(b, c->fw_quic_ports, c->n_fw_quic_ports);
        else ports(b, c->fw_ports, c->n_fw_ports);
        return;
    }
    sbuf_printf(b, "meta l4proto %s", pn);
    if (excluded(c, u))
        sbuf_printf(b, " %s %s != @fw_excl_%s", pn, dir, pn);
}

/* the destinations a LAN rule takes: with explicit ports any but this machine's own addresses, with all only
 * unicast (a broadcast or multicast datagram, DHCP, mDNS or SSDP, is never handed to titer) */
static const char *lan_daddr(const config *c, bool u)
{
    return (u ? c->fw_quic_all : c->fw_ports_all) ? "fib daddr type unicast" : "fib daddr type != local";
}

/* whether firewall_bypass names a protocol other than TCP and UDP (as a whole) */
static bool sys_bypassed_proto(const config *c)
{
    for (uint32_t i = 0; i < c->n_fw_bypass; i++)
        if (c->fw_bypass[i].proto != IPPROTO_TCP && c->fw_bypass[i].proto != IPPROTO_UDP)
            return true;
    return false;
}

bool sys_bypassed_any(const config *c, uint8_t proto)
{
    for (uint32_t i = 0; i < c->n_fw_bypass; i++)
        if (c->fw_bypass[i].proto == proto)
            return true;
    return false;
}

/* firewall_forward deny: the chain the forward chain jumps to for every packet that arrives on firewall_interfaces
 * and is not one of a port forward (DNAT, accepted before). What titer takes is delivered to titer and never
 * forwarded, so the TCP and UDP that come here passed titer by: they are dropped, both families (also one
 * forwarding does not name: nothing goes around titer on the other family), every packet (a connection of before
 * the table included), except what goes back out on firewall_interfaces (between the LAN's own networks) and
 * firewall_bypass. Every other protocol (ICMP of both families, ESP, AH, GRE, ...) passes: only TCP and UDP are
 * refused; with strict every protocol is, but ICMP and ICMPv6 and the protocols firewall_bypass names. The
 * router's own services (DHCP, titer's dns listener, SSH, the admin endpoint) are input, not forward, and never
 * come here.
 * A drop is handed to titer through NFLOG group FW_NFLOG_GROUP (at most 1000 a second; titer counts them per
 * protocol and port, src/fwlog.c) and answered: TCP with a reset, any other protocol with an ICMP administratively
 * prohibited, so that a client falls back at once (to titer's listener, to TCP, to IPv4) instead of waiting */
static void forward_deny(sbuf *b, const config *c)
{
    sbuf_printf(b, "\tchain forward_deny {\n");
    per_if(b, c, "oifname", "return");
    if (!c->fw_forward_strict) {
        sbuf_printf(b, "\t\tmeta l4proto != { tcp, udp } return\n");
    } else {
        /* strict: ICMP and ICMPv6 always (echo, errors, path MTU discovery; neighbour discovery is not forwarded),
         * the protocols firewall_bypass names; every other protocol is refused as TCP and UDP are */
        sbuf_printf(b, "\t\tmeta l4proto { %u, %u } return\n", IPPROTO_ICMP, IPPROTO_ICMPV6);
        if (sys_bypassed_proto(c))
            sbuf_printf(b, "\t\tmeta l4proto @fw_bypass_proto return\n");
    }
    if (sys_bypassed_any(c, IPPROTO_TCP))
        sbuf_printf(b, "\t\ttcp dport @fw_bypass_tcp return\n");
    if (sys_bypassed_any(c, IPPROTO_UDP))
        sbuf_printf(b, "\t\tudp dport @fw_bypass_udp return\n");
    sbuf_printf(b, "\t\tlimit rate 1000/second burst 1000 packets log group %u\n"
                   "\t\tmeta l4proto tcp counter reject with tcp reset\n"
                   "\t\tcounter reject with icmpx admin-prohibited\n\t}\n", FW_NFLOG_GROUP);
}

#if !defined(__linux__) || defined(TITER_PF_TEXT)
/* ---- the rules of the pf anchor titer (FreeBSD) -------------------------------------------------------------------
 * What titer takes is redirected with rdr-to as the anchor's rules are evaluated (pass in quick ... rdr-to: the
 * connection is titer's whatever rules follow); titer finds the address the client asked for in the state
 * (DIOCNATLOOK, src/pfnat.c). The destinations taken are any but <titer_local> (this machine's addresses when the
 * anchor is loaded, multicast and broadcast) and the packets tagged titer_self: to or from an address this machine
 * has now, as pf's dynamic (self) names them (pf_tag_self). A
 * connection of the redirected ports that passes titer by (one of before the anchor, whose state the apply ends, or
 * a packet without a state) is refused in both directions (block return: a reset, an ICMP unreachable); with
 * firewall_forward deny every TCP and UDP connection the LAN would have forwarded past titer is refused and logged to
 * pflog0 (titer counts them, src/fwlog.c): what stays here or in the LAN (<titer_stay>: <titer_local> and the networks
 * of firewall_interfaces) and firewall_bypass pass on to the rules after the anchor. */

/* the text of OpenBSD's pf (divert-to, the self tag) or FreeBSD's (rdr-to); tests/unit/test_pfrules.c builds both
 * (TITER_PF_TEXT), with the addresses and the interfaces it gives */
#if defined(TITER_PF_TEXT)
static bool pf_obsd;
static const char *pf_test_here = "", *pf_test_ifs = "";
#define PF_OBSD pf_obsd
#elif defined(__OpenBSD__)
#define PF_OBSD 1
#else
#define PF_OBSD 0
#endif

#ifdef __OpenBSD__
/* whether the interface name is in the routing domain this command runs in (getrtable(2)): pf has one ruleset for
 * every rdomain, and its self names the addresses of all of them; titer's own are those of its rdomain. The rdomain
 * is the one of the interface's link entry in ia (getifaddrs(3): struct if_data's ifi_rdomain, from the routing
 * sysctl), not ioctl(SIOCGIFRDOMAIN), which pledge(2) refuses the daemon (GET /status computes the plans) */
static bool if_here(const struct ifaddrs *ia, const char *name)
{
    for (const struct ifaddrs *x = ia; x; x = x->ifa_next)
        if (x->ifa_addr && x->ifa_addr->sa_family == AF_LINK && x->ifa_data && !strcmp(x->ifa_name, name))
            return ((const struct if_data *)x->ifa_data)->ifi_rdomain == (u_int32_t)getrtable();
    return true;                                /* unknown: counted as this machine's (never diverted) */
}
#endif

#if defined(__OpenBSD__) && !defined(TITER_PF_TEXT)
/* the addresses of this rdomain's interfaces, in place of pf's self (link-local ones as fe80::/10) */
static void pf_self(sbuf *b)
{
    struct ifaddrs *ia = NULL;
    if (getifaddrs(&ia) == 0)
        for (struct ifaddrs *x = ia; x; x = x->ifa_next) {
            if (!x->ifa_addr || (x->ifa_addr->sa_family != AF_INET && x->ifa_addr->sa_family != AF_INET6) ||
                !if_here(ia, x->ifa_name))
                continue;
            char a[INET6_ADDRSTRLEN];
            if (x->ifa_addr->sa_family == AF_INET)
                inet_ntop(AF_INET, &((const struct sockaddr_in *)(const void *)x->ifa_addr)->sin_addr, a, sizeof a);
            else if (IN6_IS_ADDR_LINKLOCAL(&((const struct sockaddr_in6 *)(const void *)x->ifa_addr)->sin6_addr))
                continue;
            else
                inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)(const void *)x->ifa_addr)->sin6_addr, a, sizeof a);
            sbuf_printf(b, "%s, ", a);
        }
    freeifaddrs(ia);
    sbuf_printf(b, "fe80::/10");
}

/* the interfaces of this rdomain, each with f called on its name */
static void pf_here_ifs(sbuf *b, const config *c, void (*f)(sbuf *, const config *, const char *))
{
    struct ifaddrs *ia = NULL;
    if (getifaddrs(&ia) == 0)
        for (struct ifaddrs *x = ia; x; x = x->ifa_next)       /* one link entry per interface, in index order */
            if (x->ifa_addr && x->ifa_addr->sa_family == AF_LINK && if_here(ia, x->ifa_name))
                f(b, c, x->ifa_name);
    freeifaddrs(ia);
}
#else
/* FreeBSD: pf's self (one ruleset per vnet); the unit test: the addresses and interfaces it gives */
static void pf_self(sbuf *b)
{
#ifdef TITER_PF_TEXT
    const char *t = PF_OBSD ? pf_test_here : "self";
    sbuf_add(b, t, strlen(t));
#else
    sbuf_printf(b, "self");
#endif
}

static void pf_here_ifs(sbuf *b, const config *c, void (*f)(sbuf *, const config *, const char *))
{
#ifdef TITER_PF_TEXT
    char n[IFNAMSIZ];
    for (const char *p = pf_test_ifs; *p; ) {
        size_t l = strcspn(p, " ");
        snprintf(n, sizeof n, "%.*s", (int)l, p);
        f(b, c, n);
        p += l + (p[l] == ' ');
    }
#else
    (void)b, (void)c, (void)f;
#endif
}
#endif

/* the tag of the packets to (in) or from (out) an address of this machine, one pair of rules per interface of
 * titer's rdomain: pf updates an interface's addresses in parentheses, (em0), whenever one is added or removed (a new
 * DHCP lease, a SLAAC temporary address, an alias), with titer running or not, where the table <titer_local> holds
 * those of when the anchor was loaded; the rules below that send to titer or refuse are for untagged packets only.
 * On OpenBSD pf's (self) names the addresses of every rdomain, which are destinations like any other for this rdomain's
 * clients: not used. An interface made after the load is not named: titer refuses a connection to an address of this machine
 * (src/proxy.c), the next titer system apply names it */
#define PF_SELF_TAG "titer_self"
/* the mark of the states of the anchor's divert-to rules, read back from DIOCGETSTATES (which exports neither a tag
 * nor a label, and the number of a rule in an anchor as -1): the largest MSS, which no segment exceeds (no change of
 * a packet); the rule numbers would change when pf.conf is loaded again */
#define PF_OURS_MSS 65535u
static void pf_on(sbuf *b, const config *c);
static void pf_tag_if(sbuf *b, const config *c, const char *ifn)
{
    for (int d = 0; d < 2; d++) {
        sbuf_printf(b, "match %s", d ? "out" : "in");
        pf_on(b, c);
        sbuf_printf(b, " %s (%s) tag " PF_SELF_TAG "\n", d ? "from" : "to", ifn);
    }
}
#define PF_NOT_SELF " ! tagged " PF_SELF_TAG
#define PF_MARK_TAG_FMT "titer_mark_0x%x"         /* firewall_mark as the pf tag of the divert-to/rdr-to rules */

#ifdef __OpenBSD__
#define PF_RTABLE() getrtable()                 /* titer's rdomain: the one this command runs in (pf_here_ifs) */
#else
#define PF_RTABLE() 0
#endif

/* the guard of titer-opener's sockets (pf_ruleset): UDP leaving from an address of an interface of titer's rdomain */
#define PF_OWN_TAG "titer_own"
static void pf_own_tag(sbuf *b, const config *c, const char *ifn)
{
    (void)c;
    sbuf_printf(b, "match out on rdomain %d from (%s) tag " PF_OWN_TAG "\n", PF_RTABLE(), ifn);
}

/* FreeBSD: the same tag through pf's dynamic (self), which names the addresses of every interface of the vnet, made
 * after the load too (pf's interface group all), updated by pf at every address change: one pf and one set of local
 * addresses per vnet, whatever the FIB of an interface (an address of any interface is delivered locally) */
static void pf_tag_self(sbuf *b, const config *c)
{
    for (int d = 0; d < 2; d++) {
        sbuf_printf(b, "match %s", d ? "out" : "in");
        pf_on(b, c);
        sbuf_printf(b, " %s (self) tag " PF_SELF_TAG "\n", d ? "from" : "to");
    }
}

/* " on { em1, em2 }", or nothing for every interface; a prefix (em*) is the group of its driver (em) */
static void pf_on(sbuf *b, const config *c)
{
    if (c->fw_any_iface || !c->n_fw_ifaces)
        return;
    sbuf_printf(b, " on { ");
    for (uint32_t i = 0; i < c->n_fw_ifaces; i++) {
        const char *n = c->fw_ifaces[i];
        size_t l = strlen(n);
        sbuf_printf(b, "%s%.*s", i ? ", " : "", (int)(n[l - 1] == '*' ? l - 1 : l), n);
    }
    sbuf_printf(b, " }");
}

/* " port { lo:hi, ... }": every port but those of firewall_bypass of pr and, with dns, 53 and 853 (pf has no negated
 * list: the ranges between them); nothing when no port is left out */
static void pf_but(sbuf *b, const config *c, uint8_t pr, bool dns)
{
    static uint8_t out[65536 / 8];
    memset(out, 0, sizeof out);
    bool any = false;
    for (uint32_t i = 0; i < c->n_fw_bypass; i++) {
        const fw_bypass_t *e = &c->fw_bypass[i];
        if (e->proto != pr)
            continue;
        for (uint32_t p = e->lo; p <= e->hi && p <= 65535; p++)
            out[p / 8] |= (uint8_t)(1u << (p % 8));
        any = true;
    }
    if (dns) {
        out[53 / 8] |= (uint8_t)(1u << (53 % 8));
        out[853 / 8] |= (uint8_t)(1u << (853 % 8));
        any = true;
    }
    if (!any)
        return;
    sbuf_printf(b, " port { ");
    bool first = true;
    for (uint32_t p = 1; p <= 65535;) {
        if (out[p / 8] & (1u << (p % 8))) {
            p++;
            continue;
        }
        uint32_t lo = p;
        while (p <= 65535 && !(out[p / 8] & (1u << (p % 8))))
            p++;
        if (lo == p - 1) sbuf_printf(b, "%s%u", first ? "" : ", ", lo);
        else sbuf_printf(b, "%s%u:%u", first ? "" : ", ", lo, p - 1);
        first = false;
    }
    sbuf_printf(b, " }");
}

/* the ports a rule takes: firewall_ports (u: firewall_quic_ports), or all but excluded() */
static void pf_taken(sbuf *b, const config *c, bool u)
{
    if (!(u ? c->fw_quic_all : c->fw_ports_all)) {
        sbuf_printf(b, " port ");
        if (u) ports(b, c->fw_quic_ports, c->n_fw_quic_ports);
        else ports(b, c->fw_ports, c->n_fw_ports);
        return;
    }
    if (excluded(c, u))
        pf_but(b, c, u ? IPPROTO_UDP : IPPROTO_TCP, c->fw_forward_deny);
}

/* the marker of a ruleset with the forward guard: apply ends the states it refuses (pf_states_end) */
#define PF_GUARD "# the forward guard\n"

static void pf_ruleset(const config *c, const plan *p, uid_t uid, sbuf *b)
{
    static const char *const fam[2] = { "inet", "inet6" }, *const lo[2] = { "127.0.0.1", "::1" };
    sbuf_printf(b, "# titer system apply: the anchor " PF_ANCHOR " (titer.conf(5) firewall)\n");
    /* pf negates one table, not a list: <titer_stay> repeats <titer_local> with the LAN's networks */
    for (int t = 0; t < (c->fw_forward_deny ? 2 : 1); t++) {
        sbuf_printf(b, "table <%s> const { ", t ? "titer_stay" : "titer_local");
        pf_self(b);
        sbuf_printf(b, ", 224.0.0.0/4, 255.255.255.255, ff00::/8");
        for (uint32_t i = 0; !c->fw_any_iface && i < c->n_fw_ifaces; i++) {
            const char *n = c->fw_ifaces[i];
            size_t l = strlen(n);
            if (!strchr(n, '*'))
                sbuf_printf(b, ", %s:broadcast", n);
            if (t)
                sbuf_printf(b, ", %.*s:network", (int)(n[l - 1] == '*' ? l - 1 : l), n);
        }
        sbuf_printf(b, " }\n");
    }
    /* OpenBSD: the guard of titer-opener's sockets bound to a foreign address (titer-opener(8)): UDP made on this
     * machine, leaving through an interface of titer's rdomain from an address that is none of that rdomain's
     * interfaces, passes only in a flow pf diverted to a quic listener (its replies match the flow's state before
     * any rule). The interfaces' own addresses are told by a tag through (IF), which pf updates at every address
     * change (a lease, a SLAAC address, an alias made after the apply): the machine's own UDP stays allowed. Both
     * families and every port whenever a quic listener is configured; only titer's rdomain, where the opener's
     * sockets are. Before the titer_self tags below: a packet carries one tag. A socket its holder connected again
     * is bound to an address of this machine: the guard of titer-opener's own anchor refuses that one */
    if (PF_OBSD && (p->l[P_QUIC][0] || p->l[P_QUIC][1])) {
        pf_here_ifs(b, c, pf_own_tag);
        for (int f = 0; f < 2; f++)
            sbuf_printf(b, "block return out quick on rdomain %d %s proto udp ! received-on any ! tagged " PF_OWN_TAG
                        "\n", PF_RTABLE(), fam[f]);
    }
    if (PF_OBSD)
        pf_here_ifs(b, c, pf_tag_if);
    else
        pf_tag_self(b, c);
    /* the redirects: TCP to the transparent or tproxy listener, UDP to the quic listener, per family */
    bool tcp[2], udp[2];
    for (int f = 0; f < 2; f++) {
        tcp[f] = p->l[P_NAT][f] || p->l[P_TPROXY][f];
        udp[f] = p->l[P_QUIC][f] != NULL;
    }
    for (int u = 0; u < 2; u++)
        for (int f = 0; f < 2; f++) {
            const listener_cfg *l = u ? p->l[P_QUIC][f] : p->l[P_NAT][f] ? p->l[P_NAT][f] : p->l[P_TPROXY][f];
            if (!l)
                continue;
            char a[INET6_ADDRSTRLEN] = "";
            if (PF_OBSD) {
            /* divert-to: the connection is delivered unchanged to the socket bound to the address the rule names
             * (the listener's, never any: sys_config_check); titer reads the original destination with getsockname */
            if (l->addr.ss_family == AF_INET)
                inet_ntop(AF_INET, &((const struct sockaddr_in *)&l->addr)->sin_addr, a, sizeof a);
            else
                inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)&l->addr)->sin6_addr, a, sizeof a);
            sbuf_printf(b, "pass in quick");
            pf_on(b, c);
            sbuf_printf(b, " %s proto %s from any to ! <titer_local>", fam[f], u ? "udp" : "tcp");
            pf_taken(b, c, u);
            /* the divert-to rules of a tproxy or quic listener carry firewall_mark as the pf tag titer_mark_0xMARK
             * (Linux: meta mark), which tells them apart in pfctl -sr: the packets end at titer's socket and the later
             * ones match their state, so no later rule sees it; a pass rule sets one tag, and these rules take only
             * packets without the self tag. No rtable: divert-to delivers without one, and a table there would route
             * the kernel's refusals while titer is not running away from the clients (measured, L-FW-09) */
            if (u || l == p->l[P_TPROXY][f])
                sbuf_printf(b, "%s tag " PF_MARK_TAG_FMT " scrub (max-mss %u) divert-to %s port %u\n", PF_NOT_SELF,
                            (unsigned)c->fw_mark, PF_OURS_MSS, a, port_of(&l->addr));
            else
            sbuf_printf(b, "%s scrub (max-mss %u) divert-to %s port %u\n", PF_NOT_SELF, PF_OURS_MSS, a,
                        port_of(&l->addr));
            continue;
            }
            /* firewall_mark: the rdr-to rules of a tproxy or quic listener (the packets Linux marks) carry the pf tag
             * titer_mark_0xMARK, by which they are told apart in pfctl -sr; transparent listeners carry none, as on
             * Linux. No later rule sees the tag (rdr-to delivers the packets to titer's socket, the later ones match
             * their state), and firewall_table is read and not used: a pf rtable here would make the syncache answer
             * the client through that FIB (measured: the connection timed out) */
            char tg[40] = "";
            if (u || !p->l[P_NAT][f])
                snprintf(tg, sizeof tg, " tag " PF_MARK_TAG_FMT, (unsigned)c->fw_mark);
            if (f == 1 && is_any(&l->addr)) {
                /* IPv6 to a listener on any address: the address of the interface the packet arrives on, (IF) in
                 * pf, one rule per interface (the kernel drops a packet redirected to ::1 there) */
                for (uint32_t i = 0; i < c->n_fw_ifaces; i++) {
                    const char *n = c->fw_ifaces[i];
                    int nl = (int)strlen(n) - (n[strlen(n) - 1] == '*');
                    sbuf_printf(b, "pass in quick on %.*s %s proto %s from any to ! <titer_local>", nl, n, fam[f],
                                u ? "udp" : "tcp");
                    pf_taken(b, c, u);
                    sbuf_printf(b, "%s%s rdr-to (%.*s) port %u\n", PF_NOT_SELF, tg, nl, n, port_of(&l->addr));
                }
                continue;
            }
            if (is_any(&l->addr))
                snprintf(a, sizeof a, "%s", lo[f]);
            else if (l->addr.ss_family == AF_INET)
                inet_ntop(AF_INET, &((const struct sockaddr_in *)&l->addr)->sin_addr, a, sizeof a);
            else
                inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)&l->addr)->sin6_addr, a, sizeof a);
            sbuf_printf(b, "pass in quick");
            pf_on(b, c);
            sbuf_printf(b, " %s proto %s from any to ! <titer_local>", fam[f], u ? "udp" : "tcp");
            pf_taken(b, c, u);
            sbuf_printf(b, "%s%s rdr-to %s port %u\n", PF_NOT_SELF, tg, a, port_of(&l->addr));
        }
    /* keep_client_ip: titer's connections from a client's address (SO_BINDANY) get their replies through
     * divert-reply; titer runs as root then (uid: keep_client_ip is refused together with user) */
    for (int f = 0; PF_OBSD && f < 2; f++)
        if (p->l[P_TPROXY][f] && p->l[P_TPROXY][f]->keep_client_ip)
            sbuf_printf(b, "pass out quick %s proto tcp from ! <titer_local> to any user %u%s divert-reply\n", fam[f],
                        (unsigned)uid, PF_NOT_SELF);
    bool guard = tcp[0] || tcp[1] || udp[0] || udp[1];
    if (guard || c->fw_forward_deny)
        sbuf_printf(b, PF_GUARD);
    for (int u = 0; u < 2; u++) {
        const bool *on = u ? udp : tcp;
        if (!on[0] && !on[1])
            continue;
        for (int d = 0; d < 2; d++) {
            sbuf_printf(b, "block return %s quick", d ? "out" : "in");
            pf_on(b, c);
            if (!(on[0] && on[1]))
                sbuf_printf(b, " %s", fam[on[1]]);
            /* in: the client's packets to the ports; out: the server's replies from them, towards the LAN */
            sbuf_printf(b, " proto %s from %s", u ? "udp" : "tcp", d ? "! <titer_local>" : "any to ! <titer_local>");
            pf_taken(b, c, u);
            sbuf_printf(b, "%s%s\n", d ? " to any" : "", PF_NOT_SELF);
        }
    }
    if (c->fw_forward_deny) {
        for (int u = 0; u < 2; u++) {
            sbuf_printf(b, "block return in log quick");
            pf_on(b, c);
            sbuf_printf(b, " proto %s from any to ! <titer_stay>", u ? "udp" : "tcp");
            pf_but(b, c, u ? IPPROTO_UDP : IPPROTO_TCP, false);
            sbuf_printf(b, "%s\n", PF_NOT_SELF);
        }
        if (c->fw_forward_strict) {
            /* every other protocol but ICMP, ICMPv6 and those firewall_bypass names */
            sbuf_printf(b, "block return in log quick");
            pf_on(b, c);
            sbuf_printf(b, " proto {");
            bool first = true;
            for (unsigned pr = 1; pr < 255; pr++) {
                if (pr == IPPROTO_TCP || pr == IPPROTO_UDP || pr == IPPROTO_ICMP || pr == IPPROTO_ICMPV6 ||
                    sys_bypassed_any(c, (uint8_t)pr))
                    continue;
                sbuf_printf(b, "%s %u", first ? "" : ",", pr);
                first = false;
            }
            sbuf_printf(b, " } from any to ! <titer_stay>%s\n", PF_NOT_SELF);
        }
    }
}
#endif

#ifdef __linux__
/* the listener of family f (0 IPv4, 1 IPv6) whose TCP connections (udp: UDP flows) the kernel carries once titer approved
 * them, or NULL */
static const listener_cfg *handed_over(const plan *p, bool udp, int f)
{
    const listener_cfg *l = udp ? p->l[P_QUIC][f] : p->l[P_NAT][f] ? p->l[P_NAT][f] : p->l[P_TPROXY][f];
    return l && l->handover ? l : NULL;
}

static bool any_handed_over(const plan *p, bool udp) { return handed_over(p, udp, 0) || handed_over(p, udp, 1); }

/* Listen option handover (src/handover.h): the SYN of a connection the listener would get, or the first datagram of a UDP
 * flow, goes to titer first. With titer's label INLINE it stays in the kernel's forwarding (the chains that redirect let it
 * pass), where the chain handover holds what titer has to see; without it, or without titer (bypass), it goes to the
 * listener. The entry gets room for labels by the first label set here; a TCP one is given up soon after its end, which is
 * when titer counts and logs it, a UDP one a minute after idle_timeout, by which titer has ended it. */
static void handover_syn(sbuf *b, const config *c, const plan *p)
{
    static const char *const ip[2] = { "ip", "ip6" };
    uint64_t idle = c->idle_timeout_ms ? c->idle_timeout_ms / 1000 + 60 : 86400;
    for (int u = 0; u < 2; u++)
        for (int f = 0; f < 2; f++)
            if (handed_over(p, u, f)) {
                sbuf_printf(b, "\tct timeout handover_%s%s {\n\t\tprotocol %s\n\t\tl3proto %s\n\t\tpolicy = { ",
                            u ? "udp_" : "", ip[f], u ? "udp" : "tcp", ip[f]);
                sbuf_printf(b, u ? "unreplied : 30s, replied : %llus }\n\t}\n" : "close : 2s, time_wait : 2s }\n\t}\n",
                            (unsigned long long)idle);
            }
    sbuf_printf(b, "\tchain handover_syn {\n\t\ttype filter hook prerouting priority mangle - 1; policy accept;\n");
    if (any_handed_over(p, true))       /* asked once: an entry has a label from then on */
        sbuf_printf(b, "\t\tmeta l4proto udp ct label %d accept\n", CTL_ASKED);
    for (int u = 0; u < 2; u++)
        for (int f = 0; f < 2; f++) {
            if (!handed_over(p, u, f))
                continue;
            char r[1024];
            sbuf t;
            sbuf_init(&t, sizeof r);
            sbuf_printf(&t, "%s meta nfproto ipv%d ", lan_daddr(c, u), f ? 6 : 4);
            taken(&t, c, u, "dport");
            sbuf_printf(&t, "%s ct timeout set \"handover_%s%s\" ct label set %d queue flags bypass to %d",
                        u ? "" : " tcp flags syn / fin,syn,rst,ack", u ? "udp_" : "", ip[f], CTL_ASKED, HQ_SYN);
            snprintf(r, sizeof r, "%s", t.p ? t.p : "");
            sbuf_free(&t);
            per_iface(b, c, r);
        }
    sbuf_printf(b, "\t}\n");
}

/* The same for UDP. A flow is never in the flowtable: a client could open another QUIC connection on its addresses at any
 * time, so its datagrams with a long header (the first bit) keep coming to titer, all of them of a QUIC flow, those of the
 * versions a hello can be read of in one that is not. A packet of 2400 bytes and more may be several datagrams joined (by a
 * virtual card, or by receive offload where someone turned it on for forwarding), of which nftables sees the first one's
 * bytes: the queue gives titer each by itself. In a smaller one no Initial of the 1200 bytes a server asks for is behind
 * another datagram. */
static void handover_udp_chain(sbuf *b)
{
    sbuf_printf(b, "\tchain handover_udp {\n\t\tct direction original meta length >= 2400 queue to %d\n", HQ_UDP_CLIENT);
    for (int i = 0; i < 2; i++)
        sbuf_printf(b, "\t\tct direction reply ct label %d accept\n\t\t@th,64,8 & 0x80 == 0 ct label %d accept\n",
                    i ? CTL_PLAIN : CTL_RELEASED, i ? CTL_PLAIN : CTL_RELEASED);
    sbuf_printf(b, "\t\t@th,72,32 != { 0x%x, 0x%x } ct label %d accept\n"
                   "\t\tct direction original queue to %d\n\t\tqueue to %d\n\t}\n", QUIC_V1, QUIC_V2, CTL_PLAIN,
                HQ_UDP_CLIENT, HQ_UDP_SERVER);
}

/* The connections titer reads while the kernel forwards them. Refused: a reset, to whichever side sends. Released:
 * accepted. Between them nothing with data passes but by titer's verdict; without titer it is dropped (no bypass). An
 * ICMP error about the connection carries nothing of it and is needed at once (path MTU discovery of a large hello). A
 * client's bare acknowledgement tells titer nothing and is not worth a verdict: IP without options, TCP with none or
 * with the timestamps alone, no data. With firewall_flowtable a released connection also goes into the kernel's
 * flowtable, but only the uplink's devices hand their packets to it: the server's packets go to the client ahead of every
 * chain, the client's come through here. A flowtable passes a SYN on the addresses of a connection it has, and there are
 * ways to end one that it does not notice (a reset in fragments), so nothing a client sends may take it. */
static void handover_chain(sbuf *b, const config *c, const plan *p)
{
    static const struct { const char *ip; int doff; } BARE[] = {
        { "ip hdrlength 5 ip length 52", 8 }, { "ip hdrlength 5 ip length 40", 5 },
        { "ip6 nexthdr tcp ip6 length 32", 8 }, { "ip6 nexthdr tcp ip6 length 20", 5 } };
    char flow[200] = "";
    if (c->n_fw_flow) {
        sbuf_printf(b, "\tflowtable handover {\n\t\thook ingress priority filter\n\t\tdevices = {");
        for (uint32_t i = 0; i < c->n_fw_flow; i++)
            sbuf_printf(b, "%s \"%s\"", i ? "," : "", c->fw_flow[i]);
        sbuf_printf(b, " }\n\t\tcounter\n\t}\n");
        /* a connection the flowtable gives back (at the server's FIN) counts as an open one again for the kernel, which
         * then forgets its end for minutes: it is kept in two labels (handover.c, on_entry), and with either the
         * connection does not enter again */
        snprintf(flow, sizeof flow,
                 "\t\tct label %d tcp flags & (fin | rst) != 0 jump handover_end\n"
                 "\t\tct label %d accept\n\t\tct label %d accept\n"
                 "\t\tct label %d flow add @handover\n", CTL_RELEASED, CTL_ENDED, CTL_ENDED + 1, CTL_RELEASED);
        sbuf_printf(b, "\tchain handover_end {\n");
        for (int i = 0; i < 2; i++)
            sbuf_printf(b, "\t\ttcp flags & rst != 0 ct label set %d\n\t\tct direction %s ct label set %d\n",
                        CTL_ENDED + i, i ? "reply" : "original", CTL_ENDED + i);
        sbuf_printf(b, "\t}\n");
    }
    bool udp = any_handed_over(p, true);
    if (udp)
        handover_udp_chain(b);
    sbuf_printf(b, "\tchain handover {\n%s"
                   "\t\tmeta l4proto { icmp, ipv6-icmp } accept\n"
                   "\t\tct label %d reject with tcp reset\n%s"
                   "\t\tct label %d accept\n"
                   "\t\tct direction original tcp flags syn / fin,syn,rst,ack accept\n"
                   "\t\ttcp flags rst / syn,rst accept\n",
                udp ? "\t\tmeta l4proto udp goto handover_udp\n" : "", CTL_REFUSED, flow, CTL_RELEASED);
    for (size_t i = 0; i < sizeof BARE / sizeof BARE[0]; i++)
        sbuf_printf(b, "\t\tct direction original %s tcp doff %d tcp flags ack / fin,syn,rst,psh,ack,urg accept\n",
                    BARE[i].ip, BARE[i].doff);
    sbuf_printf(b, "\t\tct direction original queue to %d\n\t\tqueue to %d\n\t}\n", HQ_CLIENT, HQ_SERVER);
}
#endif

/* the ruleset of table inet titer (empty when the configuration has no firewall); the families TPROXY's policy
 * routing is needed for in *route (bit 0 IPv4, bit 1 IPv6). FreeBSD: the rules of the pf anchor titer */
static void ruleset(const config *c, const plan *p, uid_t uid, sbuf *b, unsigned *route)
{
    *route = 0;
    if (!c->firewall)
        return;
#ifndef __linux__
    pf_ruleset(c, p, uid, b);
    return;
#endif
    static const char *const fam[2] = { "ipv4", "ipv6" }, *const ip[2] = { "ip", "ip6" };
    char r[1024], a[64];
    sbuf_printf(b, "table inet titer\ndelete table inet titer\ntable inet titer {\n");
    /* named sets keep each rule short: the ruleset of 16 interfaces stays below the 60000 bytes nft is given */
    for (int u = 0; u < 2; u++) {
        bool tk = u ? c->fw_quic_all && (p->l[P_QUIC][0] || p->l[P_QUIC][1])
                    : c->fw_ports_all && (p->l[P_NAT][0] || p->l[P_NAT][1] || p->l[P_LOCAL][0] || p->l[P_LOCAL][1] ||
                                          p->l[P_TPROXY][0] || p->l[P_TPROXY][1]);
        if (tk && excluded(c, u)) {
            sbuf_printf(b, "\tset fw_excl_%s {\n\t\ttype inet_service; flags interval; auto-merge;\n\t\telements = { ",
                        u ? "udp" : "tcp");
            port_elements(b, c, u ? IPPROTO_UDP : IPPROTO_TCP, c->fw_forward_deny);
            sbuf_printf(b, " }\n\t}\n");
        }
        if (c->fw_forward_deny && sys_bypassed_any(c, u ? IPPROTO_UDP : IPPROTO_TCP)) {
            sbuf_printf(b, "\tset fw_bypass_%s {\n\t\ttype inet_service; flags interval; auto-merge;\n\t\telements = { ",
                        u ? "udp" : "tcp");
            port_elements(b, c, u ? IPPROTO_UDP : IPPROTO_TCP, false);
            sbuf_printf(b, " }\n\t}\n");
        }
    }
    if (c->fw_forward_deny && c->fw_forward_strict && sys_bypassed_proto(c)) {
        sbuf_printf(b, "\tset fw_bypass_proto {\n\t\ttype inet_proto;\n\t\telements = { ");
        bool first = true;
        for (uint32_t i = 0; i < c->n_fw_bypass; i++) {
            uint8_t pr = c->fw_bypass[i].proto;
            if (pr == IPPROTO_TCP || pr == IPPROTO_UDP)
                continue;
            sbuf_printf(b, "%s%u", first ? "" : ", ", pr);
            first = false;
        }
        sbuf_printf(b, " }\n\t}\n");
    }
    bool handover = any_handed_over(p, false) || any_handed_over(p, true);
    char inline_ok[40] = "";
    if (handover) {
        handover_syn(b, c, p);
        snprintf(inline_ok, sizeof inline_ok, "\t\tct label %d accept\n", CTL_INLINE);
    }
    if (p->l[P_NAT][0] || p->l[P_NAT][1]) {
        sbuf_printf(b, "\tchain nat_prerouting {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n%s",
                    inline_ok);
        for (int f = 0; f < 2; f++) {
            const listener_cfg *l = p->l[P_NAT][f];
            if (!l)
                continue;
            sbuf t;
            sbuf_init(&t, 1024);
            sbuf_printf(&t, "%s meta nfproto %s ", lan_daddr(c, false), fam[f]);
            taken(&t, c, false, "dport");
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
            sbuf_printf(b, "\t\tmeta skuid != %u oifname != \"lo\" meta nfproto %s ", (unsigned)uid, fam[f]);
            taken(b, c, false, "dport");
            addr_text(l, f, a, sizeof a);
            sbuf_printf(b, " dnat %s to %s\n", ip[f], a);
        }
        sbuf_printf(b, "\t}\n");
    }
    if (p->l[P_TPROXY][0] || p->l[P_TPROXY][1] || p->l[P_QUIC][0] || p->l[P_QUIC][1]) {
        sbuf_printf(b, "\tchain tproxy_prerouting {\n\t\ttype filter hook prerouting priority mangle; policy accept;\n%s"
                       "\t\tsocket transparent 1 meta mark set 0x%x accept\n", inline_ok, c->fw_mark);
        for (int k = P_TPROXY; k <= P_QUIC; k++)
            for (int f = 0; f < 2; f++) {
                const listener_cfg *l = p->l[k][f];
                if (!l)
                    continue;
                *route |= 1u << f;
                sbuf t;
                sbuf_init(&t, 1024);
                sbuf_printf(&t, "%s meta nfproto %s ", lan_daddr(c, k == P_QUIC), fam[f]);
                taken(&t, c, k == P_QUIC, "dport");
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
    /* the forwarded connections of firewall_interfaces to the redirected ports that bypass titer:
     * a connection the kernel's connection tracking already knew before the table was made (titer restarted, the
     * table missing for a moment) is never redirected, nat sees only a connection's first packet; with a tproxy or
     * quic listener down, TPROXY finds no socket and lets the packet through. A redirected connection is delivered
     * to titer and never forwarded, so every packet of such a connection here is one titer does not see: TCP gets a
     * reset (the client from its own packets, the server from its replies), UDP to the quic ports an ICMP port
     * unreachable, in both directions, every packet, not only a connection's first. The rules name no conntrack
     * direction: a connection tracked anew in the middle (its entry deleted by apply, see ct_flush, or expired)
     * may have the server's side as its original direction, and a packet without a conntrack entry (invalid,
     * untracked) is rejected as well. A connection another firewall sent elsewhere by DNAT (a port forward) is left
     * alone: its packets leave the chain first (ct status dnat, a test of that bit, not of the whole status word);
     * the machine's own traffic is never forwarded */
    bool tcp[2], udp[2], any = false;
    for (int f = 0; f < 2; f++) {
        tcp[f] = p->l[P_NAT][f] || p->l[P_TPROXY][f];
        udp[f] = p->l[P_QUIC][f] != NULL;
        any |= tcp[f] || udp[f];
    }
    if (handover)
        handover_chain(b, c, p);
    if (any || c->fw_forward_deny) {
        sbuf_printf(b, "\tchain forward {\n\t\ttype filter hook forward priority filter; policy accept;\n");
        if (handover)
            sbuf_printf(b, "\t\tct label %d jump handover\n", CTL_INLINE);
        sbuf_printf(b, "\t\tct status dnat accept\n");
        /* with both families one rule serves both (reject picks the ICMP of the packet's family): the ruleset of
         * 16 interfaces and 29 ports of each kind stays below the 60000 bytes nft is given */
        for (int u = 0; u < 2; u++)
            for (int f = 0; f < 2; f++) {
                const bool *on = u ? udp : tcp;
                if (!on[f] || (f == 1 && on[0]))
                    continue;
                bool both = f == 0 && on[1];
                for (int d = 0; d < 2; d++) {
                    sbuf t;
                    sbuf_init(&t, 1024);
                    if (!both)
                        sbuf_printf(&t, "meta nfproto %s ", fam[f]);
                    taken(&t, c, u, d ? "sport" : "dport");
                    sbuf_printf(&t, " counter reject%s", u ? "" : " with tcp reset");
                    snprintf(r, sizeof r, "%s", t.p ? t.p : "");
                    sbuf_free(&t);
                    per_if(b, c, d ? "oifname" : "iifname", r);
                }
            }
        if (c->fw_forward_deny)
            per_iface(b, c, "jump forward_deny");
        sbuf_printf(b, "\t}\n");
    }
    if (c->fw_forward_deny)
        forward_deny(b, c);
    sbuf_printf(b, "}\n");
}

#ifdef __FreeBSD__
/* the protocols and families whose keep_client_ip listeners need ipfw's rules (IPFW_TCP4...); 0 for none */
static unsigned ipfw_keep(const plan *p)
{
    unsigned k = 0;
    for (int f = 0; f < 2; f++) {
        if (p->l[P_TPROXY][f] && p->l[P_TPROXY][f]->keep_client_ip)
            k |= f ? IPFW_TCP6 : IPFW_TCP4;
        if (p->l[P_QUIC][f] && p->l[P_QUIC][f]->keep_client_ip)
            k |= f ? IPFW_UDP6 : IPFW_UDP4;
    }
    return k;
}
#endif

#ifdef __FreeBSD__
static long ipfw_sysctl(const char *name)
{
    int v = 0;
    size_t len = sizeof v;
    return sysctlbyname(name, &v, &len, NULL, 0) == 0 && len == sizeof v ? v : -1;
}

/* what the system's ipfw settings would cost titer's keep_client_ip connections, on stderr (the apply stands): a
 * state table smaller than the connections (a packet whose state cannot be made is dropped), TCP keep-alives off or
 * slower than the states' lifetime (ipfw's own keep-alive probes of an idle state reach the real client, whose reset
 * ends the state), and the states of UDP, which end after net.inet.ip.fw.dyn_udp_lifetime seconds of quiet */
static void ipfw_warn(const config *c, unsigned keep)
{
    long max = ipfw_sysctl("net.inet.ip.fw.dyn_max"), ack = ipfw_sysctl("net.inet.ip.fw.dyn_ack_lifetime"),
         udp = ipfw_sysctl("net.inet.ip.fw.dyn_udp_lifetime");
    if (max >= 0 && (uint64_t)max < c->max_connections)
        fprintf(stderr, "titer system apply: warning: net.inet.ip.fw.dyn_max %ld is below max_connections %u: a "
                "keep_client_ip connection past %ld states is dropped (sysctl net.inet.ip.fw.dyn_max=%u)\n", max,
                c->max_connections, max, c->max_connections);
    if ((keep & (IPFW_TCP4 | IPFW_TCP6)) && ack > 0 && (!c->keepalive_cnt || c->keepalive_idle_s + 20 >= (uint64_t)ack))
        fprintf(stderr, "titer system apply: warning: keepalive %s: an idle keep_client_ip connection outlives ipfw's "
                "state (net.inet.ip.fw.dyn_ack_lifetime %ld s), and its server's next answer goes to the client "
                "(keepalive with IDLE below %ld s)\n", c->keepalive_cnt ? "slower than the state" : "off", ack, ack - 20);
    if ((keep & (IPFW_UDP4 | IPFW_UDP6)) && udp > 0 && (uint64_t)udp * 1000 < c->idle_timeout_ms)
        fprintf(stderr, "titer system apply: warning: net.inet.ip.fw.dyn_udp_lifetime %ld s is shorter than "
                "idle_timeout: a server's datagram after that long a quiet goes to the client, until titer sends on "
                "the flow again (sysctl net.inet.ip.fw.dyn_udp_lifetime=%llu)\n", udp,
                (unsigned long long)(c->idle_timeout_ms / 1000));
}
#endif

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
#ifdef __linux__
    if (c->firewall && (any_handed_over(p, false) || any_handed_over(p, true))) {
        memset(&w[n], 0, sizeof w[n]);
        w[n].kind = K_SYSCTL;                   /* the bytes and the idle time of what the kernel carries */
        snprintf(w[n].name, sizeof w[n].name, "%s", CT_ACCT);
        snprintf(w[n].value, sizeof w[n].value, "1");
        n++;
    }
#endif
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
#ifndef __linux__
    if (c->firewall) {
        memset(&w[n], 0, sizeof w[n]);
        w[n].kind = K_PF;
        snprintf(w[n].name, sizeof w[n].name, PF_ANCHOR);
        n++;
    }
#ifdef __FreeBSD__
    unsigned keep = ipfw_keep(p);
    if (c->firewall && keep) {
        memset(&w[n], 0, sizeof w[n]);
        w[n].kind = K_IPFW;
        snprintf(w[n].name, sizeof w[n].name, IPFW_NAME);
        w[n].mark = keep;                       /* which protocols and families: not journaled (undo drops the set) */
        n++;
    }
#endif
#else
    if (c->firewall) {
        memset(&w[n], 0, sizeof w[n]);
        w[n].kind = K_NFT;
        snprintf(w[n].name, sizeof w[n].name, "titer");
        n++;
    }
    if (c->firewall && c->fw_forward_deny) {
        memset(&w[n], 0, sizeof w[n]);
        w[n].kind = K_MODULE;
        snprintf(w[n].name, sizeof w[n].name, FW_MODULE);
        n++;
    }
#endif
    for (unsigned i = 0; i < n; i++) {
        w[i].owner = O_TITER;
        if (w[i].kind != K_MODULE)              /* a file: it outlives the boot */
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
 * err; the resolved path in real (CFG_PATH_MAX), the file's owner in owner. */
#ifdef __OpenBSD__
/* OpenBSD has no O_PATH: the walks below open directories to be read, and look at every other name (a link, the file
 * at the end) through its directory, never opened */
#define O_PATH 0
#endif
#define WALK_NOFD (-2)

/* a name of a walk, looked at without following a link: its descriptor with its stat in *st (O_PATH | O_NOFOLLOW;
 * OpenBSD: a directory, opened and checked to be the one looked at, else WALK_NOFD), -1 with errno */
static int walk_name(int dfd, const char *name, struct stat *st)
{
#ifdef __OpenBSD__
    if (fstatat(dfd, name, st, AT_SYMLINK_NOFOLLOW) != 0)
        return -1;
    if (!S_ISDIR(st->st_mode))
        return WALK_NOFD;
    int fd = openat(dfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat o;
    if (fd >= 0 && (fstat(fd, &o) != 0 || o.st_dev != st->st_dev || o.st_ino != st->st_ino)) {
        close(fd);
        errno = ESTALE;                         /* replaced while it was looked at */
        return -1;
    }
    return fd;
#else
    int fd = openat(dfd, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (fd >= 0 && fstat(fd, st) != 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
#endif
}

/* the target of the link name of dfd that walk_name gave fd for */
static ssize_t walk_link(int dfd, const char *name, int fd, char *to, size_t cap)
{
#ifdef __OpenBSD__
    (void)fd;
    return readlinkat(dfd, name, to, cap);
#else
    (void)dfd;
    (void)name;
    return readlinkat(fd, "", to, cap);
#endif
}

static void walk_close(int fd)
{
    if (fd >= 0)
        close(fd);
}

static char *read_config(const char *conf, char *real, bool *trusted, uid_t *owner, char *why, size_t whylen,
                         char *err, size_t errlen)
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
        int fd = walk_name(dfd, name, &fs);
        if (fd == -1) {
            if (last)
                fail(err, errlen, "%s: %s", here, strerror(errno));
            else
                fail(err, errlen, "%s: its directory %s: %s", conf, here, strerror(errno));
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
            else if ((n = walk_link(dfd, name, fd, to, sizeof to - 1)) <= 0)
                fail(err, errlen, "%s: %s", here, n < 0 ? strerror(errno) : "an empty link");
            walk_close(fd);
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
            if (!S_ISDIR(fs.st_mode) || fd < 0) {
                fail(err, errlen, "%s: its directory %s: %s", conf, here, strerror(ENOTDIR));
                walk_close(fd);
                close(dfd);
                return NULL;
            }
            close(dfd);
            dfd = fd;
            ds = fs;
            memcpy(rpath, here, strlen(here) + 1);
            continue;
        }
        walk_close(fd);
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
        *owner = st.st_uid;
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
    sbuf_init(&b, 1 << 20);
    unsigned route;
    ruleset(&c, &p, uid, &b, &route);
    if (b.failed) {
        fprintf(stderr, "titer system show: the firewall's rules could not be made (out of memory or over 1 MiB)\n");
        sbuf_free(&b);
        return 1;
    }
    change w[9];
    unsigned n = wanted(&c, &p, route, conf, w);
    if (!n) {
        printf("# %s asks for no system change\n", conf);
        sbuf_free(&b);
        return 0;
    }
    printf("# the system changes of %s (titer system apply)\n", conf);
    for (unsigned i = 0; i < n; i++) {
#ifndef __linux__
        if (w[i].kind == K_SYSCTL)
            printf("sysctl %s=%s\n", w[i].name, w[i].value);
        else if (w[i].kind == K_PF)
            printf("pfctl -a " PF_ANCHOR " -f - <<'EOF'\n%sEOF\n", b.p ? b.p : "");
#ifdef __FreeBSD__
        else if (w[i].kind == K_IPFW) {
            sbuf r;
            sbuf_init(&r, 4096);
            ipfw_text(&r, w[i].mark);
            printf("ipfw -q /dev/stdin <<'EOF'\n%sEOF\n", r.p ? r.p : "");
            sbuf_free(&r);
        }
#endif
#else
        if (w[i].kind == K_ROUTE)
            printf("ip -%u route add local %s dev lo table %u\n", w[i].family, fam_any(w[i].family), w[i].table);
        else if (w[i].kind == K_RULE)
            printf("ip -%u rule add fwmark 0x%x lookup %u\n", w[i].family, w[i].mark, w[i].table);
        else if (w[i].kind == K_SYSCTL)
            printf("sysctl -w %s=%s\n", w[i].name, w[i].value);
        else if (w[i].kind == K_NFT)
            printf("nft -f - <<'EOF'\n%sEOF\n", b.p ? b.p : "");
        else if (w[i].kind == K_MODULE)
            printf("modprobe " FW_MODULE "; echo " FW_MODULE " > %s/" FW_MODULE_FILE "\n", modules_dir());
#endif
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
#ifdef __linux__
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
#else
    if (c.kind == K_PF && !pf_ready(err, errlen))
        return false;                           /* before the journal names it: nothing was made */
#ifdef __FreeBSD__
    if (c.kind == K_IPFW && !ipfw_ready(err, errlen))
        return false;
#endif
#endif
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
#ifndef __linux__
    case K_PF:
        (void)rc;
        return pf_load(rules, err, errlen);
#ifdef __FreeBSD__
    case K_IPFW:
        (void)rc;
        return ipfw_load(c.mark, err, errlen);
#endif
#else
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
    case K_MODULE:
        module_load();
        return true;
#endif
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

static bool port_in(const uint16_t *list, uint32_t n, uint16_t port)
{
    for (uint32_t i = 0; i < n; i++)
        if (list[i] == port)
            return true;
    return false;
}

static bool ct_taken(const config *c, bool u, uint16_t port)
{
    if (!(u ? c->fw_quic_all : c->fw_ports_all))
        return u ? port_in(c->fw_quic_ports, c->n_fw_quic_ports, port) : port_in(c->fw_ports, c->n_fw_ports, port);
    return !sys_bypassed(c, u ? IPPROTO_UDP : IPPROTO_TCP, port) &&
           !(c->fw_forward_deny && (port == 53 || port == 853));
}

typedef struct { long gone, left; int err; } ct_result;

#ifdef __linux__
/* ---- connection tracking (ctnetlink) -------------------------------------------------------------------------------
 * The forward guard sees a connection's packets at the forward chain. A connection a flowtable switches (flow offload:
 * OpenWrt fw4's flow_offloading, any "flow add @ft") never reaches that chain again, so a connection forwarded and
 * offloaded before the guard covered it would go on past titer. Every apply that loads a chain forward therefore
 * deletes the connection tracking entries of the connections the guard rejects: forwarded (neither address of the
 * original direction is one of this machine's: a route lookup of type local), not redirected by DNAT, TCP to
 * firewall_ports (UDP to firewall_quic_ports) of a family that has the guard, whose client is reached through an
 * interface of firewall_interfaces (the route lookup of its address; any interface with firewall_interfaces any),
 * and for which this machine holds no socket of exactly that connection (sock_diag: a connection TPROXY delivers
 * to titer has titer's connected socket, and is never forwarded; a listening or unconnected socket of the port does
 * not count). A lookup that fails decides nothing and the entry is deleted: a connection deleted wrongly is only
 * tracked anew. Deleting an entry ends its flowtable entry too; the connection's
 * next packet is tracked anew and meets the table (redirected, or rejected by the guard). */
typedef struct { bool tcp[2], udp[2], handover; const config *c; int rt, diag; bool diag_tcp, diag_udp; } ct_match;

/* the route to addr (family AF_INET or AF_INET6): its type and output interface; false without one */
static bool ct_route(int fd, int family, const unsigned char *addr, unsigned char *type, unsigned *oif)
{
    struct { struct nlmsghdr h; struct rtmsg r; char a[32]; } m;
    memset(&m, 0, sizeof m);
    size_t len = family == AF_INET ? 4 : 16;
    m.h.nlmsg_len = NLMSG_LENGTH(sizeof m.r);
    m.h.nlmsg_type = RTM_GETROUTE;
    m.h.nlmsg_flags = NLM_F_REQUEST;
    m.r.rtm_family = (unsigned char)family;
    m.r.rtm_dst_len = (unsigned char)(len * 8);
    struct rtattr *a = (struct rtattr *)((char *)&m + NLMSG_ALIGN(m.h.nlmsg_len));
    a->rta_type = RTA_DST;
    a->rta_len = (unsigned short)RTA_LENGTH(len);
    memcpy(RTA_DATA(a), addr, len);
    m.h.nlmsg_len = NLMSG_ALIGN(m.h.nlmsg_len) + RTA_ALIGN(a->rta_len);
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (sendto(fd, &m, m.h.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof sa) != (ssize_t)m.h.nlmsg_len)
        return false;
    char buf[4096];
    for (;;) {
        ssize_t k = recv(fd, buf, sizeof buf, 0);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            return false;
        struct nlmsghdr *h = (struct nlmsghdr *)buf;
        if (!NL_OK(h, k) || h->nlmsg_type == NLMSG_ERROR)
            return false;
        if (h->nlmsg_type != RTM_NEWROUTE)
            continue;
        struct rtmsg *r = NLMSG_DATA(h);
        *type = r->rtm_type;
        *oif = 0;
        int al = (int)RTM_PAYLOAD(h);
        for (struct rtattr *x = RTM_RTA(r); RTA_OK(x, al); x = RTA_NEXT(x, al))
            if (x->rta_type == RTA_OIF && RTA_PAYLOAD(x) >= 4)
                memcpy(oif, RTA_DATA(x), 4);
        return true;
    }
}

/* whether this machine has a socket of exactly this connection (local side lsrc:lport, remote rdst:rport), as titer
 * holds for a connection TPROXY delivered to it: sock_diag's lookup falls back to a listening or unconnected socket
 * of the port, so the socket it answers with must be connected to the same remote address and port, from the same
 * local ones, and not listening. Anything else, a failed lookup included, is no (the entry is deleted: a connection
 * deleted wrongly is only tracked anew) */
static bool ct_socket(int fd, int family, unsigned char proto, const unsigned char *lsrc, uint16_t lport,
                      const unsigned char *rdst, uint16_t rport)
{
    struct { struct nlmsghdr h; struct inet_diag_req_v2 r; } m;
    memset(&m, 0, sizeof m);
    size_t len = family == AF_INET ? 4 : 16;
    m.h.nlmsg_len = sizeof m;
    m.h.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    m.h.nlmsg_flags = NLM_F_REQUEST;
    m.r.sdiag_family = (unsigned char)family;
    m.r.sdiag_protocol = proto;
    m.r.idiag_states = ~0u;
    m.r.id.idiag_sport = htons(lport);
    m.r.id.idiag_dport = htons(rport);
    memcpy(m.r.id.idiag_src, lsrc, len);
    memcpy(m.r.id.idiag_dst, rdst, len);
    m.r.id.idiag_cookie[0] = m.r.id.idiag_cookie[1] = INET_DIAG_NOCOOKIE;
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (sendto(fd, &m, sizeof m, 0, (struct sockaddr *)&sa, sizeof sa) != (ssize_t)sizeof m)
        return false;
    char buf[8192];
    for (;;) {
        ssize_t k = recv(fd, buf, sizeof buf, 0);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            return false;
        bool exact = false, done = false;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NL_OK(h, k); h = NLMSG_NEXT(h, k)) {
            if (h->nlmsg_type == SOCK_DIAG_BY_FAMILY && h->nlmsg_len >= NLMSG_LENGTH(sizeof(struct inet_diag_msg))) {
                const struct inet_diag_msg *d = NLMSG_DATA(h);
                exact |= d->idiag_state != 10 /* TCP_LISTEN */ && d->id.idiag_sport == htons(lport) &&
                         d->id.idiag_dport == htons(rport) && !memcmp(d->id.idiag_src, lsrc, len) &&
                         !memcmp(d->id.idiag_dst, rdst, len);
                done = true;
            } else if (h->nlmsg_type == NLMSG_ERROR || h->nlmsg_type == NLMSG_DONE) {
                done = true;
            }
        }
        if (done)
            return exact;
    }
}

/* whether the kernel can look up sockets of proto (tcp_diag, udp_diag), asked once per apply. A kernel built without
 * one (some distributions leave out udp_diag) runs modprobe for every single lookup, minutes for a full table, and answers
 * ENOENT, as for a socket that does not exist; a dump (of no state: no socket is listed) ends with the error only
 * where the lookup is missing. No answer counts as missing: ct_socket would answer no, and the entry is deleted */
static bool ct_diag_has(int fd, unsigned char proto)
{
    struct { struct nlmsghdr h; struct inet_diag_req_v2 r; } m;
    memset(&m, 0, sizeof m);
    m.h.nlmsg_len = sizeof m;
    m.h.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    m.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    m.r.sdiag_family = AF_INET;
    m.r.sdiag_protocol = proto;
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (sendto(fd, &m, sizeof m, 0, (struct sockaddr *)&sa, sizeof sa) != (ssize_t)sizeof m)
        return false;
    char buf[8192];
    for (;;) {
        ssize_t k = recv(fd, buf, sizeof buf, 0);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            return false;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NL_OK(h, k); h = NLMSG_NEXT(h, k)) {
            if (h->nlmsg_type == NLMSG_ERROR)
                return false;
            if (h->nlmsg_type == NLMSG_DONE) {
                int e = 0;
                if (h->nlmsg_len >= NLMSG_LENGTH(sizeof e))
                    memcpy(&e, NLMSG_DATA(h), sizeof e);
                return e >= 0;
            }
        }
    }
}

/* whether titer takes TCP (u: UDP) to port: one of firewall_ports (firewall_quic_ports), with all any but those
 * excluded() names */

/* whether the conntrack entry of message h (family f: 0 IPv4, 1 IPv6) is one the guard or firewall_forward deny
 * rejects */
static bool ct_wanted(const ct_match *cm, int f, const struct nlmsghdr *h)
{
    const void *p = (const char *)h + NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(struct nfgenmsg));
    int len = (int)h->nlmsg_len - NLMSG_SPACE(sizeof(struct nfgenmsg));
    const struct nlattr *st = nla_find(p, len, CTA_STATUS), *orig = nla_find(p, len, CTA_TUPLE_ORIG);
    if (!st || NLA_LEN(st) < 4 || !orig)
        return false;
    uint32_t status;
    memcpy(&status, NLA_DATA(st), 4);
    if (ntohl(status) & IPS_DST_NAT)
        return false;
    const struct nlattr *lb = nla_find(p, len, CTA_LABELS);
    ct_labels labels;
    if (cm->handover && lb && NLA_LEN(lb) == (int)sizeof labels &&
        ct_label_test(memcpy(&labels, NLA_DATA(lb), sizeof labels), CTL_INLINE))
        return false;                       /* titer's decision goes with it (chain handover); a titer that starts cuts
                                             * those of one before it */
    const struct nlattr *ip = nla_find(NLA_DATA(orig), NLA_LEN(orig), CTA_TUPLE_IP),
                        *pr = nla_find(NLA_DATA(orig), NLA_LEN(orig), CTA_TUPLE_PROTO);
    if (!ip || !pr)
        return false;
    int family = f ? AF_INET6 : AF_INET;
    size_t alen = f ? 16 : 4;
    const struct nlattr *src = nla_find(NLA_DATA(ip), NLA_LEN(ip), f ? CTA_IP_V6_SRC : CTA_IP_V4_SRC),
                        *dst = nla_find(NLA_DATA(ip), NLA_LEN(ip), f ? CTA_IP_V6_DST : CTA_IP_V4_DST),
                        *num = nla_find(NLA_DATA(pr), NLA_LEN(pr), CTA_PROTO_NUM),
                        *sp = nla_find(NLA_DATA(pr), NLA_LEN(pr), CTA_PROTO_SRC_PORT),
                        *dp = nla_find(NLA_DATA(pr), NLA_LEN(pr), CTA_PROTO_DST_PORT);
    if (!src || !dst || !num || NLA_LEN(src) < (int)alen || NLA_LEN(dst) < (int)alen || NLA_LEN(num) < 1)
        return false;
    unsigned char proto = *(const unsigned char *)NLA_DATA(num);
    bool tu = proto == IPPROTO_TCP || proto == IPPROTO_UDP;
    if (tu && (!sp || !dp || NLA_LEN(sp) < 2 || NLA_LEN(dp) < 2))
        return false;
    uint16_t sport = 0, dport = 0;
    if (tu) {
        memcpy(&sport, NLA_DATA(sp), 2);
        memcpy(&dport, NLA_DATA(dp), 2);
        sport = ntohs(sport);
        dport = ntohs(dport);
    }
    const config *c = cm->c;
    /* the guard: TCP to the ports titer takes (UDP to the quic ports) of a family with such a listener */
    bool guard = proto == IPPROTO_TCP ? cm->tcp[f] && ct_taken(c, false, dport) :
                 proto == IPPROTO_UDP ? cm->udp[f] && ct_taken(c, true, dport) : false;
    /* firewall_forward deny: any other TCP and UDP from the LAN but firewall_bypass (other protocols pass); strict:
     * every other protocol too, but ICMP, ICMPv6 and the protocols firewall_bypass names */
    bool deny = c->fw_forward_deny &&
                (tu ? !sys_bypassed(c, proto, dport)
                    : c->fw_forward_strict && proto != IPPROTO_ICMP && proto != IPPROTO_ICMPV6 &&
                      !sys_bypassed(c, proto, 0));
    if (!guard && !deny)
        return false;
    unsigned char ts, td;
    unsigned os, od;
    /* a route that cannot be looked up decides nothing: the entry is deleted (fail closed; a connection deleted
     * wrongly is only tracked anew) */
    bool rs = ct_route(cm->rt, family, NLA_DATA(src), &ts, &os), rd = ct_route(cm->rt, family, NLA_DATA(dst), &td, &od);
    if ((rs && ts == RTN_LOCAL) || (rd && td == RTN_LOCAL))
        return false;                       /* the machine's own: never forwarded */
    if (rs && !cm->c->fw_any_iface && cm->c->n_fw_ifaces) {
        char name[IF_NAMESIZE];
        if (!os || !if_indextoname(os, name) || !if_name_match(cm->c, name))
            return false;
    }
    if (!guard && rd && od) {               /* deny only: between the LAN's own networks it is not dropped */
        char name[IF_NAMESIZE];
        if (if_indextoname(od, name) && if_name_match(cm->c, name))
            return false;
    }
    if (tu && (proto == IPPROTO_TCP ? cm->diag_tcp : cm->diag_udp) &&
        ct_socket(cm->diag, family, proto, NLA_DATA(dst), dport, NLA_DATA(src), sport))
        return false;                       /* titer's own (TPROXY): delivered here, never forwarded */
    return true;
}

/* one ctnetlink request with an acknowledgement: 0 or the negative errno */
static int ct_ack(int fd, void *msg, size_t len, char *buf, size_t cap)
{
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (sendto(fd, msg, len, 0, (struct sockaddr *)&sa, sizeof sa) != (ssize_t)len)
        return -errno;
    for (;;) {
        ssize_t k = recv(fd, buf, cap, 0);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            return k < 0 ? -errno : -EIO;
        struct nlmsghdr *h = (struct nlmsghdr *)buf;
        if (NL_OK(h, k) && h->nlmsg_type == NLMSG_ERROR)
            return ((struct nlmsgerr *)NLMSG_DATA(h))->error;
    }
}

enum { CT_TUPLE_MAX = 160, CT_PASSES = 8 };
typedef struct { unsigned char t[CT_TUPLE_MAX]; uint16_t tlen; uint32_t id; uint8_t family; } ct_entry;

/* deletes the entries the guard rejects (above): dumps and deletes in passes until a pass deletes nothing; the
 * number deleted, and the number of wanted entries that stay (a delete refused, memory that failed)
 * with the first error */
static ct_result ct_flush(const config *c, const plan *p)
{
    ct_result res = { 0, 0, 0 };
    static ct_match cm;
    memset(&cm, 0, sizeof cm);
    cm.c = c;
    bool any = false;
    for (int f = 0; f < 2; f++) {
        cm.tcp[f] = p->l[P_NAT][f] || p->l[P_TPROXY][f];
        cm.udp[f] = p->l[P_QUIC][f] != NULL;
        cm.handover |= handed_over(p, false, f) || handed_over(p, true, f);
        any |= cm.tcp[f] || cm.udp[f];
    }
    if (!any && !c->fw_forward_deny)
        return res;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    cm.rt = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    cm.diag = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (fd < 0) {                           /* without the route and socket lookups the entries are deleted */
        res.err = -errno;
        goto out;
    }
    struct timeval tv = { 5, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(cm.rt, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(cm.diag, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    cm.diag_tcp = ct_diag_has(cm.diag, IPPROTO_TCP);
    cm.diag_udp = ct_diag_has(cm.diag, IPPROTO_UDP);
    static char buf[1 << 16];
    for (int pass = 0; pass < CT_PASSES; pass++) {
        ct_entry *del = NULL;
        size_t ndel = 0, cap = 0;
        long left = 0;
        struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
        for (int f = 0; f < 2; f++) {
            if (!cm.tcp[f] && !cm.udp[f] && !c->fw_forward_deny)
                continue;                   /* deny drops every family's forwarded traffic, listener or not */
            struct { struct nlmsghdr h; struct nfgenmsg g; } q;
            memset(&q, 0, sizeof q);
            q.h.nlmsg_len = NLMSG_LENGTH(sizeof q.g);
            q.h.nlmsg_type = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET;
            q.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
            q.g.nfgen_family = f ? AF_INET6 : AF_INET;
            q.g.version = NFNETLINK_V0;
            if (sendto(fd, &q, q.h.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof sa) != (ssize_t)q.h.nlmsg_len) {
                if (!res.err)
                    res.err = -errno;
                continue;
            }
            for (bool done = false; !done;) {
                ssize_t k = recv(fd, buf, sizeof buf, 0);
                if (k < 0 && errno == EINTR)
                    continue;
                if (k <= 0) {
                    if (!res.err)
                        res.err = k < 0 ? -errno : -EIO;
                    break;
                }
                for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NL_OK(h, k); h = NLMSG_NEXT(h, k)) {
                    if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
                        int e = h->nlmsg_type == NLMSG_ERROR ? ((struct nlmsgerr *)NLMSG_DATA(h))->error : 0;
                        if (e && !res.err)
                            res.err = e;
                        done = true;
                        break;
                    }
                    if (h->nlmsg_len < NLMSG_SPACE(sizeof(struct nfgenmsg)))
                        continue;
                    if (!ct_wanted(&cm, f, h))
                        continue;
                    const void *pa = (const char *)NLMSG_DATA(h) + NLMSG_ALIGN(sizeof(struct nfgenmsg));
                    int plen = (int)h->nlmsg_len - NLMSG_SPACE(sizeof(struct nfgenmsg));
                    const struct nlattr *orig = nla_find(pa, plen, CTA_TUPLE_ORIG), *id = nla_find(pa, plen, CTA_ID);
                    if (orig->nla_len > CT_TUPLE_MAX || !id || NLA_LEN(id) < 4) {
                        left++;
                        continue;
                    }
                    if (ndel == cap) {
                        size_t nc = cap ? cap * 2 : 256;
                        ct_entry *d = realloc(del, nc * sizeof *d);
                        if (!d) {
                            left++;
                            continue;
                        }
                        del = d;
                        cap = nc;
                    }
                    memcpy(del[ndel].t, orig, orig->nla_len);
                    del[ndel].tlen = orig->nla_len;
                    memcpy(&del[ndel].id, NLA_DATA(id), 4);
                    del[ndel].family = (uint8_t)q.g.nfgen_family;
                    ndel++;
                }
            }
        }
        long gone = 0;
        for (size_t i = 0; i < ndel; i++) {
            struct { struct nlmsghdr h; struct nfgenmsg g; unsigned char a[CT_TUPLE_MAX + 16]; } m;
            memset(&m, 0, sizeof m);
            m.h.nlmsg_type = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE;
            m.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
            m.g.nfgen_family = del[i].family;
            m.g.version = NFNETLINK_V0;
            size_t off = NLMSG_LENGTH(sizeof m.g);
            memcpy((char *)&m + off, del[i].t, del[i].tlen);
            off += NLA_ALIGN(del[i].tlen);
            struct nlattr *ida = (struct nlattr *)((char *)&m + off);
            ida->nla_type = CTA_ID;
            ida->nla_len = NLA_HDRLEN + 4;
            memcpy((char *)ida + NLA_HDRLEN, &del[i].id, 4);
            off += NLA_ALIGN(ida->nla_len);
            m.h.nlmsg_len = (uint32_t)off;
            int e = ct_ack(fd, &m, off, buf, sizeof buf);
            if (!e)
                gone++;
            else if (e != -ENOENT) {            /* ENOENT: ended on its own since the dump */
                left++;
                if (!res.err)
                    res.err = e;
            }
        }
        free(del);
        res.gone += gone;
        res.left = left;
        if (!gone)
            break;
    }
out:
    if (fd >= 0)
        close(fd);
    if (cm.rt >= 0)
        close(cm.rt);
    if (cm.diag >= 0)
        close(cm.diag);
    return res;
}
#else
/* ---- the states of pf (FreeBSD, OpenBSD) -------------------------------------------------------------------------
 * pf passes a packet of a connection it holds a state for without evaluating the rules: a connection forwarded
 * before the anchor was loaded (or before a wider guard) would go on past titer. Every apply that loads the guard
 * therefore ends the states of the connections the anchor refuses, as ct_flush does on Linux: created inbound on an
 * interface of firewall_interfaces (any, with firewall_interfaces any), not translated (a redirect of titer's, a
 * port forward: the state's two keys differ), neither address one of this machine's, TCP to the ports titer takes
 * (UDP to the quic ports) of a family with such a listener, or with firewall_forward deny any TCP and UDP but
 * firewall_bypass (strict: every protocol but ICMP, ICMPv6 and those firewall_bypass names) whose destination is
 * not in a network of firewall_interfaces. The states are read from pf's netlink family (pfctl, PFNL_CMD_GETSTATES,
 * as pfctl -s states reads them; OpenBSD: DIOCGETSTATES of /dev/pf) and each is ended by its id (pfctl -k id); the
 * connection's next packet meets the anchor. The connections of this machine (SSH to it among them) are never
 * touched. OpenBSD's divert-to translates nothing: the connections titer took are told by the mark the anchor's
 * divert-to rules leave in their states (PF_OURS_MSS), and the states of other rdomains (whose networks may be the
 * LAN's too) are left alone. */
typedef struct {
    uint64_t id;                    /* as the netlink family sends them, the numbers pfctl -s states -v prints */
    uint32_t creatorid;
    uint8_t  af, proto, dir;
    char     ifname[IFNAMSIZ], orig[IFNAMSIZ];
    struct pf_addr addr[2][2];      /* [wire, stack][index]; inbound: index 0 the source, 1 the destination */
    uint16_t port[2][2];            /* network order */
    int32_t  rtable;                /* OpenBSD: the rdomain of its wire side */
    bool     ours;                  /* OpenBSD: made by a divert-to rule of the anchor (PF_OURS_MSS) */
} pf_st;
typedef struct { struct sockaddr_storage a, m; bool lan; } pf_if_addr;

static bool pf_addr_is(const struct pf_addr *x, int af, const struct sockaddr_storage *a,
                       const struct sockaddr_storage *mask)
{
    if (a->ss_family != af)
        return false;
    const uint8_t *p = af == AF_INET ? (const uint8_t *)&((const struct sockaddr_in *)a)->sin_addr :
                                       (const uint8_t *)&((const struct sockaddr_in6 *)a)->sin6_addr;
    const uint8_t *m = NULL;
    if (mask && mask->ss_family == af)
        m = af == AF_INET ? (const uint8_t *)&((const struct sockaddr_in *)mask)->sin_addr :
                            (const uint8_t *)&((const struct sockaddr_in6 *)mask)->sin6_addr;
    size_t n = af == AF_INET ? 4 : 16;
    for (size_t i = 0; i < n; i++) {
        uint8_t k = m ? m[i] : 0xff;
        if ((x->addr8[i] & k) != (p[i] & k))
            return false;
    }
    return true;
}

static bool pf_local(const struct pf_addr *x, int af, const pf_if_addr *ifs, size_t n)
{
    if (af == AF_INET ? (ntohl(x->v4.s_addr) >> 24) == 127 : IN6_IS_ADDR_LOOPBACK(&x->v6))
        return true;
    for (size_t i = 0; i < n; i++)
        if (pf_addr_is(x, af, &ifs[i].a, NULL))
            return true;
    return false;
}

static bool pf_in_lan(const struct pf_addr *x, int af, const pf_if_addr *ifs, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (ifs[i].lan && pf_addr_is(x, af, &ifs[i].a, &ifs[i].m))
            return true;
    return false;
}

#ifdef __OpenBSD__
/* the interface the route of addr (family af) in this command's rdomain leaves by (RTM_GET of the routing socket, the
 * name from its RTA_IFP), as the kernel would send a reply to that address; false when there is no route or no
 * answer */
/* a sockaddr's length in a routing message: rounded up to a long, as the kernel walks them (sockaddr_in6, 28 bytes,
 * takes 32) */
#define RT_SA_LEN(l) (((l) + sizeof(long) - 1) & ~(sizeof(long) - 1))
static bool pf_route_ifname(const struct pf_addr *addr, int af, char ifn[IFNAMSIZ])
{
    int s = socket(AF_ROUTE, SOCK_RAW | SOCK_CLOEXEC, af);
    if (s < 0)
        return false;
    struct { struct rt_msghdr h; char space[512]; } m;
    memset(&m, 0, sizeof m);
    m.h.rtm_version = RTM_VERSION;
    m.h.rtm_type = RTM_GET;
    m.h.rtm_hdrlen = sizeof m.h;
    m.h.rtm_tableid = (u_short)getrtable();
    m.h.rtm_addrs = RTA_DST | RTA_IFP;
    m.h.rtm_pid = getpid();
    m.h.rtm_seq = 1;
    char *q = (char *)&m + sizeof m.h;
    if (af == AF_INET) {
        struct sockaddr_in sin = { .sin_len = sizeof sin, .sin_family = AF_INET, .sin_addr = addr->v4 };
        memcpy(q, &sin, sizeof sin);
        q += RT_SA_LEN(sizeof sin);
    } else {
        struct sockaddr_in6 sin6 = { .sin6_len = sizeof sin6, .sin6_family = AF_INET6, .sin6_addr = addr->v6 };
        memcpy(q, &sin6, sizeof sin6);
        q += RT_SA_LEN(sizeof sin6);
    }
    struct sockaddr_dl ifp = { .sdl_len = sizeof ifp, .sdl_family = AF_LINK };    /* RTA_IFP: asks for the name */
    memcpy(q, &ifp, sizeof ifp);
    q += RT_SA_LEN(sizeof ifp);
    m.h.rtm_msglen = (u_short)(q - (char *)&m);
    bool ok = false;
    if (write(s, &m, m.h.rtm_msglen) == (ssize_t)m.h.rtm_msglen) {
        struct pollfd pfd = { s, POLLIN, 0 };
        for (int tries = 0; tries < 16 && !ok && poll(&pfd, 1, 1000) == 1; tries++) {
            ssize_t n = read(s, &m, sizeof m);
            if (n < (ssize_t)sizeof m.h || m.h.rtm_pid != getpid() || m.h.rtm_seq != 1 || m.h.rtm_type != RTM_GET)
                continue;                       /* another process's message on the socket */
            if (m.h.rtm_errno || !(m.h.rtm_addrs & RTA_IFP))
                break;
            const char *a = (const char *)&m + m.h.rtm_hdrlen, *end = (const char *)&m + n;
            for (int bit = 0; bit < RTAX_MAX && a < end; bit++) {
                if (!(m.h.rtm_addrs & (1 << bit)))
                    continue;
                const struct sockaddr *sa = (const struct sockaddr *)(const void *)a;
                if (a + sizeof(struct sockaddr) > end || sa->sa_len > end - a)
                    break;
                if (bit == RTAX_IFP && sa->sa_family == AF_LINK) {
                    const struct sockaddr_dl *dl = (const struct sockaddr_dl *)(const void *)sa;
                    if (dl->sdl_nlen > 0 && dl->sdl_nlen < IFNAMSIZ && offsetof(struct sockaddr_dl, sdl_data) +
                        (size_t)dl->sdl_nlen <= dl->sdl_len) {
                        memcpy(ifn, dl->sdl_data, dl->sdl_nlen);
                        ifn[dl->sdl_nlen] = 0;
                        ok = true;
                    }
                    break;
                }
                a += sa->sa_len ? RT_SA_LEN(sa->sa_len) : sizeof(long);
            }
            break;
        }
    }
    close(s);
    return ok;
}
#endif

static bool pf_state_refused(const config *c, const plan *p, const pf_st *st, const pf_if_addr *ifs, size_t nifs)
{
    if (st->dir != PF_IN || (st->af != AF_INET && st->af != AF_INET6) || st->ours)
        return false;
#ifdef __OpenBSD__
    if (st->rtable != getrtable())
        return false;                           /* another rdomain's, whose networks may be the LAN's too */
#endif
    int f = st->af == AF_INET6;
    if (memcmp(st->addr[0], st->addr[1], sizeof st->addr[0]) || memcmp(st->port[0], st->port[1], sizeof st->port[0]))
        return false;                           /* translated: titer's redirect, or a port forward */
    const char *ifn = st->orig[0] ? st->orig : st->ifname;
    const struct pf_addr *src = &st->addr[0][0], *dst = &st->addr[0][1];
#ifdef __OpenBSD__
    /* a floating state (state-policy floating, OpenBSD's default) names no interface ("all"): it is the LAN's when
     * the route to its source leaves by an interface of firewall_interfaces (a client behind another router of the
     * LAN too), as on Linux; without a route, when its source is in a network of firewall_interfaces */
    if (!strcmp(ifn, "all")) {
        char rif[IFNAMSIZ];
        if (!c->fw_any_iface && c->n_fw_ifaces &&
            !(pf_route_ifname(src, st->af, rif) ? if_name_match(c, rif) : pf_in_lan(src, st->af, ifs, nifs)))
            return false;
    } else
#endif
    if (!c->fw_any_iface && c->n_fw_ifaces && !if_name_match(c, ifn))
        return false;
    if (pf_local(dst, st->af, ifs, nifs) || pf_local(src, st->af, ifs, nifs))
        return false;
    uint8_t proto = st->proto;
    bool tu = proto == IPPROTO_TCP || proto == IPPROTO_UDP;
    uint16_t dport = tu ? ntohs(st->port[0][1]) : 0;
    bool tcp = p->l[P_NAT][f] || p->l[P_TPROXY][f], udp = p->l[P_QUIC][f] != NULL;
    bool guard = proto == IPPROTO_TCP ? tcp && ct_taken(c, false, dport) :
                 proto == IPPROTO_UDP ? udp && ct_taken(c, true, dport) : false;
    bool deny = c->fw_forward_deny &&
                (tu ? !sys_bypassed(c, proto, dport)
                    : c->fw_forward_strict && proto != IPPROTO_ICMP && proto != IPPROTO_ICMPV6 &&
                      !sys_bypassed(c, proto, 0));
    if (!guard && deny && pf_in_lan(dst, st->af, ifs, nifs))
        return false;                           /* deny only: between the LAN's own networks it is not refused */
    return guard || deny;
}

#ifdef __OpenBSD__
/* every state of pf (DIOCGETSTATES, as pfctl -s states reads them); NULL with *err on failure */
static pf_st *pf_states_read(size_t *count, int *err)
{
    *count = 0;
    int dev = open("/dev/pf", O_RDWR | O_CLOEXEC);
    if (dev < 0) {
        *err = -errno;
        return NULL;
    }
    struct pfioc_states ps;
    char *buf = NULL;
    size_t len = 0;
    for (int tries = 0; tries < 16; tries++) {
        ps.ps_len = len;
        ps.ps_buf = buf;
        if (ioctl(dev, DIOCGETSTATES, &ps) != 0) {
            *err = -errno;
            free(buf);
            close(dev);
            return NULL;
        }
        if (len && ps.ps_len + sizeof(struct pfioc_states) < len)
            break;                              /* all of them fitted */
        if (!len && !ps.ps_len)
            break;                              /* no state */
        len = (len ? len : ps.ps_len) * 2;
        char *t = realloc(buf, len);
        if (!t) {
            *err = -ENOMEM;
            free(buf);
            close(dev);
            return NULL;
        }
        buf = t;
    }
    close(dev);
    size_t n = len ? ps.ps_len / sizeof(struct pfsync_state) : 0;
    pf_st *v = n ? calloc(n, sizeof *v) : NULL;
    if (n && !v) {
        *err = -ENOMEM;
        free(buf);
        return NULL;
    }
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        struct pfsync_state ss;
        memcpy(&ss, buf + i * sizeof ss, sizeof ss);
        pf_st *st = &v[k];
        st->id = be64toh(ss.id);
        st->creatorid = ntohl(ss.creatorid);
        st->af = ss.af;
        st->proto = ss.proto;
        st->dir = ss.direction;
        snprintf(st->ifname, sizeof st->ifname, "%.*s", (int)strnlen(ss.ifname, sizeof ss.ifname), ss.ifname);
        for (int w = 0; w < 2; w++)             /* PF_SK_WIRE, PF_SK_STACK */
            for (int x = 0; x < 2; x++) {
                memcpy(&st->addr[w][x], &ss.key[w].addr[x], sizeof st->addr[w][x]);
                st->port[w][x] = ss.key[w].port[x];
            }
        st->rtable = ntohs(ss.key[PF_SK_WIRE].rdomain);
        st->ours = ntohs(ss.max_mss) == PF_OURS_MSS && ss.direction == PF_IN;
        if (st->id)
            k++;
    }
    free(buf);
    *count = k;
    return v;
}
#else
/* the attributes of one netlink message or nested attribute: a walk that stops at the first malformed one */
#define PF_NLA_EACH(a, base, len) \
    for (const struct nlattr *a = (const struct nlattr *)(base); \
         (const char *)a + sizeof *a <= (const char *)(base) + (len) && a->nla_len >= sizeof *a && \
         (const char *)a + a->nla_len <= (const char *)(base) + (len); \
         a = (const struct nlattr *)((const char *)a + NLA_ALIGN(a->nla_len)))

static const void *pf_nla_data(const struct nlattr *a) { return (const char *)a + NLA_HDRLEN; }
static size_t pf_nla_len(const struct nlattr *a) { return a->nla_len - NLA_HDRLEN; }

static void pf_nla_key(const struct nlattr *k, struct pf_addr addr[2], uint16_t port[2])
{
    PF_NLA_EACH(a, pf_nla_data(k), pf_nla_len(k)) {
        size_t l = pf_nla_len(a);
        int t = a->nla_type & NLA_TYPE_MASK;
        if ((t == PF_STK_ADDR0 || t == PF_STK_ADDR1) && (l == 4 || l == 16))
            memcpy(&addr[t == PF_STK_ADDR1], pf_nla_data(a), l);
        else if ((t == PF_STK_PORT0 || t == PF_STK_PORT1) && l >= 2)
            memcpy(&port[t == PF_STK_PORT1], pf_nla_data(a), 2);
    }
}

/* every state of pf, from its netlink family (a dump of PFNL_CMD_GETSTATES); NULL with *err on failure */
static pf_st *pf_states_read(size_t *count, int *err)
{
    *count = 0;
    struct snl_state ss;
    if (!snl_init(&ss, NETLINK_GENERIC)) {
        *err = -errno;
        return NULL;
    }
    uint16_t fam = snl_get_genl_family(&ss, PFNL_FAMILY_NAME);
    struct snl_writer nw;
    snl_init_writer(&ss, &nw);
    struct nlmsghdr *h = fam ? snl_create_genl_msg_request(&nw, fam, PFNL_CMD_GETSTATES) : NULL;
    if (h)
        h->nlmsg_flags |= NLM_F_DUMP;
    if (!h || !(h = snl_finalize_msg(&nw)) || !snl_send_message(&ss, h)) {
        *err = fam ? -EIO : -ENOENT;
        snl_free(&ss);
        return NULL;
    }
    uint32_t seq = h->nlmsg_seq;
    pf_st *v = NULL;
    size_t n = 0, cap = 0;
    struct nlmsghdr *m;
    while ((m = snl_read_message(&ss)) != NULL) {
        if (m->nlmsg_seq != seq)
            continue;
        if (m->nlmsg_type == NLMSG_DONE)
            break;
        if (m->nlmsg_type == NLMSG_ERROR) {
            const struct nlmsgerr *e = (const struct nlmsgerr *)(m + 1);
            if (m->nlmsg_len >= NLMSG_HDRLEN + sizeof *e && e->error) {
                *err = e->error < 0 ? e->error : -e->error;
                free(v);
                snl_free(&ss);
                return NULL;
            }
            break;
        }
        size_t off = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(struct genlmsghdr));
        if (m->nlmsg_len < off)
            continue;
        if (n == cap) {
            pf_st *t = realloc(v, (cap = cap ? cap * 2 : 256) * sizeof *t);
            if (!t) {
                *err = -ENOMEM;
                break;
            }
            v = t;
        }
        pf_st *st = &v[n];
        memset(st, 0, sizeof *st);
        PF_NLA_EACH(a, (const char *)m + off, m->nlmsg_len - off) {
            size_t l = pf_nla_len(a);
            const void *d = pf_nla_data(a);
            switch (a->nla_type & NLA_TYPE_MASK) {
            case PF_ST_ID: if (l == 8) memcpy(&st->id, d, 8); break;
            case PF_ST_CREATORID: if (l == 4) memcpy(&st->creatorid, d, 4); break;
            case PF_ST_IFNAME: snprintf(st->ifname, sizeof st->ifname, "%.*s", (int)strnlen(d, l), (const char *)d); break;
            case PF_ST_ORIG_IFNAME: snprintf(st->orig, sizeof st->orig, "%.*s", (int)strnlen(d, l), (const char *)d); break;
            case PF_ST_KEY_WIRE: pf_nla_key(a, st->addr[0], st->port[0]); break;
            case PF_ST_KEY_STACK: pf_nla_key(a, st->addr[1], st->port[1]); break;
            case PF_ST_AF: if (l >= 1) st->af = *(const uint8_t *)d; break;
            case PF_ST_PROTO: if (l >= 1) st->proto = *(const uint8_t *)d; break;
            case PF_ST_DIRECTION: if (l >= 1) st->dir = *(const uint8_t *)d; break;
            default: break;
            }
        }
        if (st->id)
            n++;
    }
    snl_free(&ss);
    *count = n;
    return v;
}
#endif

static ct_result pf_states_end(const config *c, const plan *p)
{
    ct_result res = { 0, 0, 0 };
    struct ifaddrs *ia = NULL;
    if (getifaddrs(&ia) != 0) {
        res.err = -errno;
        return res;
    }
    size_t nifs = 0, cap = 0;
    pf_if_addr *ifs = NULL;
    for (struct ifaddrs *x = ia; x; x = x->ifa_next) {
        if (!x->ifa_addr || (x->ifa_addr->sa_family != AF_INET && x->ifa_addr->sa_family != AF_INET6))
            continue;
#ifdef __OpenBSD__
        if (!if_here(ia, x->ifa_name))
            continue;                           /* another rdomain's: not this machine's own for pf's rules */
#endif
        if (nifs == cap) {
            pf_if_addr *t = realloc(ifs, (cap = cap ? cap * 2 : 32) * sizeof *t);
            if (!t)
                break;
            ifs = t;
        }
        memset(&ifs[nifs], 0, sizeof ifs[nifs]);
        size_t l = x->ifa_addr->sa_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
        memcpy(&ifs[nifs].a, x->ifa_addr, l);
        if (x->ifa_netmask)
            memcpy(&ifs[nifs].m, x->ifa_netmask, l);
        ifs[nifs].m.ss_family = x->ifa_addr->sa_family;
        ifs[nifs].lan = !c->fw_any_iface && if_name_match(c, x->ifa_name);
        nifs++;
    }
    freeifaddrs(ia);
    size_t n = 0;
    pf_st *sts = pf_states_read(&n, &res.err);
    for (size_t i = 0; i < n; i++) {
        if (!pf_state_refused(c, p, &sts[i], ifs, nifs))
            continue;
        char id[40], out[256];
        snprintf(id, sizeof id, "%016jx/%08x", (uintmax_t)sts[i].id, sts[i].creatorid);
        const char *args[] = { "-k", "id", "-k", id, NULL };
        if (run("pfctl", args, NULL, out, sizeof out) == 0)
            res.gone++;
        else
            res.left++;
    }
    free(sts);
    free(ifs);
    return res;
}
#endif

/* applies the system plan of text (the configuration real, read by root): what it no longer asks for is taken
 * back, then each change is made; nothing half made on a failure. The exit status; the number of changes asked for
 * in made, the user titer runs as in user */
/* lk: the journal's lock when the caller holds it, else -1 (taken and released here) */
/* a redirect target of the loaded firewall, the same on every system: the family (AF_INET, AF_INET6), the protocol
 * (IPPROTO_TCP, IPPROTO_UDP), the address and the port. any: no address of its own, the address of the interface the
 * packet arrives on (nftables' "redirect to :N" and "tproxy ... to :N", pf's "rdr-to (IF)"), which only a socket bound
 * to the family's any address takes on every interface. A titer's socket holds a target only when protocol, family,
 * address and port match (a socket bound to any address covers its family's addresses; OpenBSD's divert-to reaches a
 * socket of that address alone): a titer on tcp only, or on one address, leaves the rest bindable */
typedef struct {
    int      fam, proto;
    uint8_t  addr[16];
    unsigned port;
    bool     any;
} lp_target;

/* the targets of 1024 or above the loaded firewall sends connections to: nftables' "redirect to :N", "tproxy ip[6] to
 * [ADDR]:N" and "dnat ip[6] to ADDR:N", pf's "rdr-to ADDR|(IF) port N" and "divert-to ADDR port N", in a listing as
 * the firewall prints it (nft list table inet titer; pfctl -a titer -sr, of one form on FreeBSD and OpenBSD). The
 * protocol is read from the rule ("tcp dport", "udp dport", "l4proto tcp", pf's "proto tcp"), the family from the
 * address, "ip to"/"ip6 to", "nfproto ipv4"/"ipv6" or pf's "inet"/"inet6"; a rule that names neither gives a target of
 * each protocol or family, an address that does not parse counts as any: each such guess asks more of a holder, never
 * less. Each target once; their number, cap + 1 when there are more than cap (then taken for one no titer holds) */
#define LOWPORT_TARGETS_MAX 64
static unsigned lp_add(lp_target *t, unsigned n, unsigned cap, const lp_target *x)
{
    for (unsigned m = 0; m < n && m < cap; m++)
        if (t[m].proto == x->proto && t[m].fam == x->fam && t[m].any == x->any && t[m].port == x->port &&
            !memcmp(t[m].addr, x->addr, sizeof x->addr))
            return n;
    if (n < cap)
        t[n] = *x;
    return n <= cap ? n + 1 : n;
}

static bool lp_has(const char *line, size_t len, const char *w)
{
    return memmem(line, len, w, strlen(w)) != NULL;
}

static unsigned listed_targets(const char *text, lp_target *t, unsigned cap)
{
    static const char *const kw[] = { "redirect to ", "tproxy ", "dnat ", "rdr-to ", "divert-to " };
    unsigned n = 0;
    for (const char *line = text; line && *line;) {
        const char *end = strchr(line, '\n');
        size_t len = end ? (size_t)(end - line) : strlen(line);
        const char *stop = line + len;
        for (size_t k = 0; k < sizeof kw / sizeof kw[0]; k++) {
            const char *at = line;
            while ((at = memmem(at, (size_t)(stop - at), kw[k], strlen(kw[k])))) {
                const char *q = at + strlen(kw[k]), *num = NULL, *tok = q, *te = q;
                at = q;
                int fam = 0;
                if (k >= 3) {                       /* pf: ADDR port N */
                    te = memmem(q, (size_t)(stop - q), " port ", 6);
                    num = te ? te + 6 : NULL;
                } else {                            /* nftables: [ip[6] ]to [ADDR]:N, the port after the last colon */
                    const char *to = q;
                    if (k > 0) {
                        to = memmem(q, (size_t)(stop - q), "to ", 3);
                        if (to && to >= q + 4 && !memcmp(to - 4, "ip6 ", 4))
                            fam = AF_INET6;
                        else if (to && to >= q + 3 && !memcmp(to - 3, "ip ", 3))
                            fam = AF_INET;
                        to = to ? to + 3 : NULL;
                    }
                    if (to) {
                        tok = to;
                        for (te = tok; te < stop && *te != ' '; te++)
                            ;
                        for (const char *c = te; c > tok; c--)
                            if (c[-1] == ':') {
                                num = c;
                                te = c - 1;         /* the address ends at the port's colon */
                                break;
                            }
                    }
                }
                if (!num || *num < '0' || *num > '9')
                    continue;
                unsigned long v = strtoul(num, NULL, 10);
                if (v < 1024 || v > 65535)
                    continue;
                lp_target x;
                memset(&x, 0, sizeof x);
                x.port = (unsigned)v;
                x.any = true;
                char as[INET6_ADDRSTRLEN + 2];
                size_t al = (size_t)(te - tok);
                if (te > tok && al < sizeof as) {
                    memcpy(as, tok, al);
                    as[al] = '\0';
                    char *s = as;
                    if (s[0] == '[' && al > 1 && s[al - 1] == ']') {
                        s[al - 1] = '\0';
                        s++;
                    }
                    if (inet_pton(AF_INET, s, x.addr) == 1) {
                        x.any = false;
                        fam = AF_INET;
                    } else if (inet_pton(AF_INET6, s, x.addr) == 1) {
                        x.any = false;
                        fam = AF_INET6;
                    } else {
                        memset(x.addr, 0, sizeof x.addr);
                    }
                }
                if (!fam) {
                    bool f4 = lp_has(line, len, "nfproto ipv4") || lp_has(line, len, " inet "),
                         f6 = lp_has(line, len, "nfproto ipv6") || lp_has(line, len, " inet6 ");
                    fam = f4 && !f6 ? AF_INET : f6 && !f4 ? AF_INET6 : 0;
                }
                bool tcp = lp_has(line, len, "tcp dport") || lp_has(line, len, "proto tcp"),
                     udp = lp_has(line, len, "udp dport") || lp_has(line, len, "proto udp");
                for (int pi = 0; pi < 2; pi++) {
                    if (tcp != udp && (pi == 0 ? !tcp : !udp))
                        continue;
                    x.proto = pi == 0 ? IPPROTO_TCP : IPPROTO_UDP;
                    for (int fi = 0; fi < 2; fi++) {
                        x.fam = fi == 0 ? AF_INET : AF_INET6;
                        if (!fam || fam == x.fam)
                            n = lp_add(t, n, cap, &x);
                    }
                }
            }
        }
        line = end ? end + 1 : NULL;
    }
    return n;
}

#ifndef __OpenBSD__                                 /* OpenBSD: divert-to takes the exact address alone */
/* whether a socket of family sfam bound to saddr (v6only: an AF_INET6 socket that takes no IPv4) receives what is sent
 * to the target t of the same protocol and port: the target's family and address, or the family's any address, or an
 * IPv6 socket that takes IPv4 (any address, or t's mapped into ::ffff:0:0/96) for an IPv4 target. A target of no
 * address of its own (any) is the any address's alone */
static bool lp_covers(const lp_target *t, int sfam, const uint8_t *saddr, bool v6only)
{
    static const uint8_t zero[16], mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (sfam == t->fam) {
        size_t l = sfam == AF_INET ? 4 : 16;
        return !memcmp(saddr, zero, l) || (!t->any && !memcmp(saddr, t->addr, l));
    }
    if (sfam != AF_INET6 || t->fam != AF_INET || v6only)
        return false;
    return !memcmp(saddr, zero, 16) || (!t->any && !memcmp(saddr, mapped, 12) && !memcmp(saddr + 12, t->addr, 4));
}
#endif

/* the target as text, for the messages */
static const char *lp_text(const lp_target *t, char *b, size_t bl)
{
    char a[INET6_ADDRSTRLEN] = "the interface's address";
    if (!t->any)
        inet_ntop(t->fam, t->addr, a, sizeof a);
    snprintf(b, bl, "%s %s %s port %u", t->proto == IPPROTO_UDP ? "udp" : "tcp", t->fam == AF_INET6 ? "IPv6" : "IPv4",
             a, t->port);
    return b;
}

/* the targets of 1024 or above the firewall loaded now sends connections to (none when nothing is loaded): their
 * number (listed_targets), -1 when it cannot be told (why says so) */
static int loaded_targets(lp_target *ports, unsigned cap, char *why, size_t whylen)
{
    static char out[1 << 20];
    bool cut = false;
#ifdef __linux__
    static const char *const list[] = { "list", "table", "inet", "titer", NULL };
    int r = run_x("nft", list, NULL, out, sizeof out, false, &cut);
    if (r < 0) {
        snprintf(why, whylen, "nft list table inet titer could not be run: %.300s", out[0] ? out : strerror(errno));
        return -1;
    }
    if (r != 0)
        return strstr(out, "No such file") || strstr(out, "does not exist") ? 0 :
               (snprintf(why, whylen, "nft list table inet titer: %.300s", out), -1);
    if (cut) {
        snprintf(why, whylen, "the listing of table inet titer is longer than %zu bytes", sizeof out);
        return -1;
    }
    return (int)listed_targets(out, ports, cap);
#else
    static const char *const sets[2][5] = { { "-a", PF_ANCHOR, "-sn", NULL }, { "-a", PF_ANCHOR, "-sr", NULL } };
    static char all[2 << 20];
    all[0] = '\0';
    for (int i = 0; i < 2; i++) {
#ifndef __FreeBSD__
        if (i == 0)
            continue;                               /* OpenBSD: divert-to rules alone, no translation section */
#endif
        int r = run_x("pfctl", sets[i], NULL, out, sizeof out, false, &cut);
        if (r != 0 || cut) {
            snprintf(why, whylen, "pfctl -a %s %s: %.300s", PF_ANCHOR, sets[i][2], cut ? "listing too long" : out);
            return -1;
        }
        strncat(all, out, sizeof all - strlen(all) - 1);
    }
    return (int)listed_targets(all, ports, cap);
#endif
}

/* a holder of a port counts only when its real user is root or the packages' service user (titer; _titer on OpenBSD):
 * a titer any other local user runs on that port is not the service, and the redirect to it is what the refusal of
 * such ports keeps from such users */
static inline bool holder_user_ok(uid_t ruid)
{
    if (ruid == 0)
        return true;
#ifdef __OpenBSD__
    const struct passwd *pw = getpwnam("_titer");
#else
    const struct passwd *pw = getpwnam("titer");
#endif
    return pw && pw->pw_uid != 0 && pw->pw_uid == ruid;
}

#ifdef __FreeBSD__
static bool kproc(pid_t pid, struct kinfo_proc *kp)
{
    size_t l = sizeof *kp;
    int m[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)pid };
    return pid > 0 && sysctl(m, 4, kp, &l, NULL, 0) == 0 && l == sizeof *kp && kp->ki_structsize == (int)sizeof *kp;
}

/* whether pid is the daemon(8) of the rc script: its pid in a pid file of root's in /var/run (titer.pid, titer-NAME.pid
 * of a profile: a regular file of root's with one link that only root may write, in a directory of root's), its real
 * user root and its executable /usr/sbin/daemon */
static bool rc_daemon(pid_t pid, const struct kinfo_proc *kp)
{
    struct stat st;
    if (kp->ki_ruid != 0 || lstat("/var/run", &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & 022))
        return false;
    char exe[PATH_MAX];
    size_t el = sizeof exe;
    int pm[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, (int)pid };
    if (sysctl(pm, 4, exe, &el, NULL, 0) != 0 || strcmp(exe, "/usr/sbin/daemon"))
        return false;
    DIR *d = opendir("/var/run");
    if (!d)
        return false;
    bool found = false;
    struct dirent *e;
    while (!found && (e = readdir(d))) {
        size_t n = strlen(e->d_name);
        if (strcmp(e->d_name, "titer.pid") && (strncmp(e->d_name, "titer-", 6) || n < 11 || strcmp(e->d_name + n - 4, ".pid")))
            continue;
        int fd = openat(dirfd(d), e->d_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0)
            continue;
        char b[24];
        ssize_t r = -1;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 && st.st_nlink == 1 && !(st.st_mode & 022))
            r = read(fd, b, sizeof b - 1);
        close(fd);
        if (r <= 0)
            continue;
        b[r] = '\0';
        char *end;
        long v = strtol(b, &end, 10);
        found = end != b && (*end == '\n' || !*end) && v == (long)pid;
    }
    closedir(d);
    return found;
}

/* a titer whose binary a package upgrade replaced (no path left in kern.proc.pathname) is the service's when its parents
 * are titer-supervise processes of root or the service user up to the rc script's daemon(8) (rc_daemon), every one in
 * the jail of this process (a jail's root is not the host's); the rc script starts nothing else there */
static bool rc_service_child(pid_t ppid, int jid)
{
    struct kinfo_proc kp;
    for (int depth = 0; depth < 4 && kproc(ppid, &kp) && kp.ki_jid == jid; depth++) {
        if (!strcmp(kp.ki_comm, "titer-supervise") && holder_user_ok(kp.ki_ruid)) {
            ppid = kp.ki_ppid;
            continue;
        }
        return depth > 0 && rc_daemon(ppid, &kp);
    }
    return false;
}
#endif

#ifdef __linux__
/* whether the IPv6 socket of inode ino (protocol proto) takes no IPv4 (IPV6_V6ONLY), by sock_diag (INET_DIAG_SKV6ONLY,
 * which the kernel gives for listening and unconnected sockets): 1 yes, 0 no; not told (no such lookup in this kernel,
 * the socket gone) counts as yes, so that such a socket holds no IPv4 target */
static int diag_v6only(int proto, unsigned long ino)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG);
    if (fd < 0)
        return 1;
    struct { struct nlmsghdr h; struct inet_diag_req_v2 r; } m;
    memset(&m, 0, sizeof m);
    m.h.nlmsg_len = sizeof m;
    m.h.nlmsg_type = SOCK_DIAG_BY_FAMILY;
    m.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    m.r.sdiag_family = AF_INET6;
    m.r.sdiag_protocol = (uint8_t)proto;
    m.r.idiag_states = proto == IPPROTO_TCP ? 1u << 10 : 1u << 7;      /* TCP_LISTEN; TCP_CLOSE, an unconnected UDP */
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    int r = 1;
    bool done = sendto(fd, &m, sizeof m, 0, (struct sockaddr *)&sa, sizeof sa) != (ssize_t)sizeof m;
    static char buf[32768];
    while (!done) {
        ssize_t k = recv(fd, buf, sizeof buf, 0);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            break;
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, k); h = NLMSG_NEXT(h, k)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
                done = true;
                break;
            }
            if (h->nlmsg_type != SOCK_DIAG_BY_FAMILY || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct inet_diag_msg)))
                continue;
            struct inet_diag_msg *d = NLMSG_DATA(h);
            if (d->idiag_inode != ino)
                continue;
            int al = (int)(h->nlmsg_len - NLMSG_LENGTH(sizeof *d));
            for (struct rtattr *a = (struct rtattr *)(d + 1); RTA_OK(a, al); a = RTA_NEXT(a, al))
                if (a->rta_type == INET_DIAG_SKV6ONLY && RTA_PAYLOAD(a) >= 1)
                    r = *(const uint8_t *)RTA_DATA(a) != 0;
            done = true;
            break;
        }
    }
    close(fd);
    return r;
}

/* an address of /proc/net/{tcp,udp}{,6}: the kernel prints each 32-bit word of it in hex in the machine's order */
static bool proc_addr(const char *hex, uint8_t *out, size_t len)
{
    if (strlen(hex) != len * 2)
        return false;
    for (size_t w = 0; w < len / 4; w++) {
        char p[9];
        memcpy(p, hex + w * 8, 8);
        p[8] = '\0';
        char *e;
        uint32_t v = (uint32_t)strtoul(p, &e, 16);
        if (*e)
            return false;
        memcpy(out + w * 4, &v, 4);
    }
    return true;
}
#endif

/* whether a live titer (a process running this titer's binary, by the kernel's record of its executable, a replaced
 * binary's "(deleted)" path included) holds the target tg: a listening TCP or a bound UDP socket of its protocol and
 * port whose family and address take what is sent to it (lp_covers): 1 yes, 0 no, -1 when it cannot be
 * told (why). Root-owned facts only: the kernel's socket tables and every process's executable and descriptors, never
 * a name or a path a service user may choose */
static int titer_holds(const lp_target *tg, char *why, size_t whylen)
{
    unsigned port = tg->port;
#ifdef __linux__
    static const char *const tabs[] = { "/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6" };
    /* every socket of the target, however many: a local user's own sockets on it (SO_REUSEPORT, a UDP port bound
     * with SO_REUSEADDR) must not make it a state that cannot be told, which keeps the redirect */
    static struct { unsigned long ino; bool v6chk; } *inodes;
    static size_t icap;
    unsigned ni = 0;
    for (size_t t = 0; t < sizeof tabs / sizeof tabs[0]; t++) {
        bool tcp = t < 2, v6 = t % 2;
        if ((tg->proto == IPPROTO_TCP) != tcp)
            continue;                               /* another protocol's sockets hold nothing of the target */
        FILE *f = fopen(tabs[t], "re");
        if (!f) {
            if (errno == ENOENT)
                continue;                           /* no IPv6 in this kernel */
            snprintf(why, whylen, "%s: %s", tabs[t], strerror(errno));
            return -1;
        }
        char line[512];
        if (!fgets(line, sizeof line, f)) {         /* the header */
            fclose(f);
            continue;
        }
        while (fgets(line, sizeof line, f)) {
            unsigned lport, st;
            unsigned long ino;
            char la[40];
            uint8_t a[16];
            if (sscanf(line, " %*u: %32[0-9A-Fa-f]:%X %*[0-9A-Fa-f]:%*X %X %*s %*s %*s %*u %*u %lu", la, &lport, &st,
                       &ino) != 4)
                continue;
            if (lport != port || (tcp ? st != 0x0A : st != 0x07) || !ino || !proc_addr(la, a, v6 ? 16 : 4))
                continue;                           /* TCP: LISTEN; UDP: unconnected (bound) */
            /* the family and address. Whether an IPv6 socket takes IPv4 is asked of sock_diag only
             * for a socket found among a verified titer's descriptors: one dump per socket of the table would let a
             * local user's many sockets on the port stall the cleanup */
            if (!lp_covers(tg, v6 ? AF_INET6 : AF_INET, a, false))
                continue;
            if (ni == icap) {
                void *g = icap < (1u << 24) ? realloc(inodes, (icap ? icap * 2 : 256) * sizeof *inodes) : NULL;
                if (!g) {
                    fclose(f);
                    snprintf(why, whylen, "the sockets of port %u: out of memory", port);
                    return -1;
                }
                inodes = g;
                icap = icap ? icap * 2 : 256;
            }
            inodes[ni].ino = ino;
            inodes[ni++].v6chk = v6 && tg->fam == AF_INET;
        }
        fclose(f);
    }
    if (!ni)
        return 0;
    char self[PATH_MAX];
    ssize_t sl = readlink("/proc/self/exe", self, sizeof self - 1);
    if (sl <= 0) {
        snprintf(why, whylen, "/proc/self/exe: %s", strerror(errno));
        return -1;
    }
    self[sl] = '\0';
    char *del = strstr(self, " (deleted)");
    if (del && !del[10])
        *del = '\0';
    DIR *d = opendir("/proc");
    if (!d) {
        snprintf(why, whylen, "/proc: %s", strerror(errno));
        return -1;
    }
    int held = 0;
    struct dirent *e;
    while (!held && (e = readdir(d))) {
        if (e->d_name[0] < '1' || e->d_name[0] > '9' || strspn(e->d_name, "0123456789") != strlen(e->d_name))
            continue;
        char p[300], exe[PATH_MAX];
        snprintf(p, sizeof p, "/proc/%s/exe", e->d_name);
        ssize_t el = readlink(p, exe, sizeof exe - 1);
        if (el <= 0)
            continue;                               /* a kernel thread, or a process gone meanwhile */
        exe[el] = '\0';
        char *dd = strstr(exe, " (deleted)");
        if (dd && !dd[10])
            *dd = '\0';
        if (strcmp(exe, self))
            continue;
        snprintf(p, sizeof p, "/proc/%s/status", e->d_name);
        FILE *sf = fopen(p, "re");
        long ruid = -1;
        char sl2[256];
        while (sf && fgets(sl2, sizeof sl2, sf))
            if (sscanf(sl2, "Uid: %ld", &ruid) == 1)
                break;
        if (sf)
            fclose(sf);
        if (ruid < 0 || !holder_user_ok((uid_t)ruid))
            continue;                               /* another user's titer, or gone meanwhile */
        snprintf(p, sizeof p, "/proc/%s/fd", e->d_name);
        DIR *fd = opendir(p);
        if (!fd)
            continue;
        struct dirent *g;
        while (!held && (g = readdir(fd))) {
            char fp[600], target[64];
            snprintf(fp, sizeof fp, "/proc/%s/fd/%s", e->d_name, g->d_name);
            ssize_t tl = readlink(fp, target, sizeof target - 1);
            if (tl <= 0)
                continue;
            target[tl] = '\0';
            unsigned long ino;
            if (sscanf(target, "socket:[%lu]", &ino) != 1)
                continue;
            for (unsigned k = 0; k < ni && !held; k++)
                held = inodes[k].ino == ino && (!inodes[k].v6chk || !diag_v6only(tg->proto, ino));
        }
        closedir(fd);
    }
    closedir(d);
    return held;
#elif defined(__FreeBSD__)
    /* the kernel's tables by sysctl(3), the form sockstat(1) reads: the listening TCP and bound UDP sockets of port
     * (net.inet.tcp.pcblist, net.inet.udp.pcblist, both families), the descriptors that hold them (kern.file, by the
     * socket's kernel address) and each holder's executable (kern.proc.pathname), a holder of root or the service user
     * alone. A process whose binary was replaced or removed has no path there (a package upgrade renames the new file
     * over the old one): such a titer counts when it runs under the rc script's supervisor (rc_service_child) */
    static kvaddr_t *socks;                         /* however many, as on Linux */
    static size_t scap;
    unsigned ns = 0;
    static const char *const tabs[] = { "net.inet.tcp.pcblist", "net.inet.udp.pcblist" };
    for (size_t t = 0; t < sizeof tabs / sizeof tabs[0]; t++) {
        bool tcp = t == 0;
        if ((tg->proto == IPPROTO_TCP) != tcp)
            continue;                               /* another protocol's sockets hold nothing of the target */
        size_t len = 0;
        char *buf = NULL;
        for (int tries = 0; tries < 8; tries++) {     /* the table may grow between the two calls */
            if (sysctlbyname(tabs[t], NULL, &len, NULL, 0) != 0)
                break;
            len += len / 4 + 4096;
            free(buf);
            buf = malloc(len);
            if (!buf || sysctlbyname(tabs[t], buf, &len, NULL, 0) == 0 || errno != ENOMEM)
                break;
        }
        if (!buf || len < sizeof(struct xinpgen)) {
            snprintf(why, whylen, "sysctl %s: %s", tabs[t], buf ? "short answer" : strerror(errno));
            free(buf);
            return -1;
        }
        const struct xinpgen *g = (const void *)buf;
        size_t want = tcp ? sizeof(struct xtcpcb) : sizeof(struct xinpcb);
        if (g->xig_len != sizeof *g) {
            snprintf(why, whylen, "sysctl %s: a table of another kernel's form", tabs[t]);
            free(buf);
            return -1;
        }
        for (size_t off = g->xig_len; off + sizeof(struct xinpgen) <= len;) {
            ksize_t el;
            memcpy(&el, buf + off, sizeof el);
            if (el == sizeof(struct xinpgen))
                break;                                  /* the closing generation record */
            if (el != want || off + el > len) {
                snprintf(why, whylen, "sysctl %s: a table of another kernel's form", tabs[t]);
                free(buf);
                return -1;
            }
            const struct xinpcb *ip;
            bool take;
            if (tcp) {
                const struct xtcpcb *x = (const void *)(buf + off);
                ip = &x->xt_inp;
                take = x->t_state == TCPS_LISTEN;
            } else {
                ip = (const void *)(buf + off);
                take = ip->inp_fport == 0;              /* unconnected (bound) */
            }
            off += el;
            if (!take || ntohs(ip->inp_lport) != port || !ip->xi_socket.xso_so)
                continue;
            /* the family and address: an IPv6 socket takes IPv4 when bound without IPV6_V6ONLY to
             * the any address (the kernel adds INP_IPV4 to its inp_vflag then) or to a mapped address */
            if (ip->inp_vflag & INP_IPV6) {
                if (!lp_covers(tg, AF_INET6, (const uint8_t *)&ip->in6p_laddr, !(ip->inp_vflag & INP_IPV4) &&
                               !IN6_IS_ADDR_V4MAPPED(&ip->in6p_laddr)))
                    continue;
            } else if (!(ip->inp_vflag & INP_IPV4) || !lp_covers(tg, AF_INET, (const uint8_t *)&ip->inp_laddr, true)) {
                continue;
            }
            if (ns == scap) {
                kvaddr_t *ng = scap < (1u << 24) ? realloc(socks, (scap ? scap * 2 : 256) * sizeof *ng) : NULL;
                if (!ng) {
                    snprintf(why, whylen, "the sockets of port %u: out of memory", port);
                    free(buf);
                    return -1;
                }
                socks = ng;
                scap = scap ? scap * 2 : 256;
            }
            socks[ns++] = ip->xi_socket.xso_so;
        }
        free(buf);
    }
    if (!ns)
        return 0;
    char self[PATH_MAX];
    size_t sl = sizeof self;
    int me[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, -1 };
    if (sysctl(me, 4, self, &sl, NULL, 0) != 0 || sl < 2) {
        snprintf(why, whylen, "kern.proc.pathname of this process: %s", strerror(errno));
        return -1;
    }
    size_t len = 0;
    struct xfile *xf = NULL;
    for (int tries = 0; tries < 8; tries++) {
        if (sysctlbyname("kern.file", NULL, &len, NULL, 0) != 0)
            break;
        len += len / 4 + 4096;
        free(xf);
        xf = malloc(len);
        if (!xf || sysctlbyname("kern.file", xf, &len, NULL, 0) == 0 || errno != ENOMEM)
            break;
    }
    if (!xf || (len && xf[0].xf_size != sizeof *xf)) {
        snprintf(why, whylen, "sysctl kern.file: %s", xf ? "a table of another kernel's form" : strerror(errno));
        free(xf);
        return -1;
    }
    struct kinfo_proc mine_kp;
    if (!kproc(getpid(), &mine_kp)) {
        free(xf);
        snprintf(why, whylen, "kern.proc.pid of this process: %s", strerror(errno));
        return -1;
    }
    int me_jid = mine_kp.ki_jid;
    int held = 0;
    pid_t seen = -1;
    for (size_t i = 0; i < len / sizeof *xf && !held; i++) {
        if (xf[i].xf_type != DTYPE_SOCKET || xf[i].xf_pid == seen)
            continue;
        bool mine = false;
        for (unsigned k = 0; k < ns && !mine; k++)
            mine = xf[i].xf_data == socks[k];
        if (!mine)
            continue;
        seen = xf[i].xf_pid;
        struct kinfo_proc kp;
        if (!kproc(xf[i].xf_pid, &kp) || !holder_user_ok(kp.ki_ruid) || kp.ki_jid != me_jid)
            continue;               /* gone meanwhile, another user's, or of another jail */
        char exe[PATH_MAX];
        size_t el = sizeof exe;
        int pm[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, (int)xf[i].xf_pid };
        if (sysctl(pm, 4, exe, &el, NULL, 0) == 0 && el >= 2) {
            exe[sizeof exe - 1] = '\0';
            held = !strcmp(exe, self);
            continue;
        }
        if (strcmp(kp.ki_comm, "titer"))
            continue;
        held = rc_service_child(kp.ki_ppid, me_jid);
        if (!held)
            fprintf(stderr, "titer system: pid %d holds port %u with a replaced binary and is not a child of the "
                    "service's titer-supervise: not taken for a running titer\n", (int)xf[i].xf_pid, port);
    }
    free(xf);
    return held;
#elif defined(__OpenBSD__)
    /* OpenBSD has no name for a process's executable: the kernel's file table (KERN_FILE_BYPID of every process, as
     * fstat(1) reads it) gives each socket's local port and state and each process's text vnode (KERN_FILE_TEXT:
     * device, inode, links). A holder is titer when its text vnode is this binary's, or, for the binary a package
     * upgrade replaced (its inode unlinked: no links left, on this binary's file system), when it is named titer and
     * its parent is titer-supervise (the rc script's daemon, which starts TITER_BIN alone). Every holder, and that
     * parent, of real user root or the service user only: another user's process holds nothing. A copy
     * of titer elsewhere, or a replaced binary run without the supervisor, holds nothing. pf's divert-to reaches a
     * socket bound to its address alone, never one of another address or of any address (no IPv4 in an IPv6 socket on
     * OpenBSD either): the socket's protocol, family and address are the target's exactly; a target of no address of
     * its own (an address that did not parse) is held by no socket */
    if (tg->any)
        return 0;
    int fm[6] = { CTL_KERN, KERN_FILE, KERN_FILE_BYPID, -1, (int)sizeof(struct kinfo_file), 0 };
    struct kinfo_file *kf = NULL;
    size_t fl = 0;
    for (int tries = 0;; tries++) {
        fm[5] = 0;
        if (sysctl(fm, 6, NULL, &fl, NULL, 0) != 0) {
            snprintf(why, whylen, "sysctl kern.file: %s", strerror(errno));
            return -1;
        }
        fl += fl / 4 + 64 * sizeof *kf;             /* room for the descriptors opened meanwhile */
        struct kinfo_file *nk = realloc(kf, fl);
        if (!nk) {
            free(kf);
            snprintf(why, whylen, "the kernel's file table: out of memory (%zu bytes)", fl);
            return -1;
        }
        kf = nk;
        fm[5] = (int)(fl / sizeof *kf);
        if (sysctl(fm, 6, kf, &fl, NULL, 0) == 0)
            break;
        if (errno != ENOMEM || tries == 3) {
            free(kf);
            snprintf(why, whylen, "sysctl kern.file: %s", strerror(errno));
            return -1;
        }
    }
    size_t nk = fl / sizeof *kf;
    uint64_t my_ino = 0;
    uint32_t my_dev = 0;
    bool mine = false;
    pid_t me = getpid();
    for (size_t i = 0; i < nk && !mine; i++)
        if ((pid_t)kf[i].p_pid == me && kf[i].fd_fd == KERN_FILE_TEXT) {
            mine = true;
            my_ino = kf[i].va_fileid;
            my_dev = kf[i].va_fsid;
        }
    if (!mine) {
        free(kf);
        snprintf(why, whylen, "the kernel's file table names no text vnode of this titer");
        return -1;
    }
    int held = 0;
    for (size_t i = 0; i < nk && !held; i++) {
        const struct kinfo_file *s = &kf[i];
        if (s->f_type != DTYPE_SOCKET || (s->so_family != AF_INET && s->so_family != AF_INET6) ||
            ntohs((uint16_t)s->inp_lport) != port)
            continue;
        bool listening = s->so_type == SOCK_STREAM && s->so_protocol == IPPROTO_TCP && s->t_state == TCPS_LISTEN;
        bool bound = s->so_type == SOCK_DGRAM && s->so_protocol == IPPROTO_UDP && s->inp_fport == 0;
        if (!listening && !bound)
            continue;                               /* TCP: LISTEN; UDP: unconnected (bound) */
        if ((int)s->so_family != tg->fam || (int)s->so_protocol != tg->proto ||
            memcmp(tg->addr, s->inp_laddru, tg->fam == AF_INET ? 4 : 16))
            continue;                               /* another address (any address included), family or protocol */
        const struct kinfo_file *t = NULL;
        for (size_t k = 0; k < nk && !t; k++)
            if (kf[k].p_pid == s->p_pid && kf[k].fd_fd == KERN_FILE_TEXT)
                t = &kf[k];
        if (!t)
            continue;
        struct kinfo_proc kp;
        size_t kl = sizeof kp;
        int km[6] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)s->p_pid, (int)sizeof kp, 1 };
        if (sysctl(km, 6, &kp, &kl, NULL, 0) != 0 || kl != sizeof kp || !holder_user_ok(kp.p_ruid))
            continue;                               /* gone meanwhile, or another user's */
        if (t->va_fileid == my_ino && t->va_fsid == my_dev) {
            held = 1;
            continue;
        }
        if (t->va_nlink != 0 || t->va_fsid != my_dev || strcmp(kp.p_comm, "titer"))
            continue;
        struct kinfo_proc pp;
        size_t pl = sizeof pp;
        int pm[6] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)kp.p_ppid, (int)sizeof pp, 1 };
        bool ok = kp.p_ppid > 1 && sysctl(pm, 6, &pp, &pl, NULL, 0) == 0 && pl == sizeof pp &&
               holder_user_ok(pp.p_ruid) && !strcmp(pp.p_comm, "titer-supervise");
        held = ok;
        if (!ok)
            fprintf(stderr, "titer system: pid %d holds port %u with a replaced binary and is not a child of the "
                    "service's titer-supervise: not taken for a running titer\n", (int)s->p_pid, port);
    }
    free(kf);
    return held;
#else
    (void)port;
    snprintf(why, whylen, "whether a running titer holds a port is not read on this system: the next start of the "
             "service takes the firewall back");
    return -1;
#endif
}

/* under the journal's lock (held by the caller): titer's runtime changes of the configuration real are taken back when
 * the firewall loaded now sends connections to a port of 1024 or above: decided on what is loaded, not on a
 * configuration that may not parse or have no accepted copy. With live (titer system undo --low-port,
 * where a titer may run) only when one such port is held by no live titer: a running titer serves it;
 * the start's apply needs no such look, nothing of the configuration runs then. 1 taken back, 0 nothing of real
 * loaded, no such port or every one served, -1 an error or a state that cannot be told (why) */
static int lowport_takeback(const char *real, bool live, char *why, size_t whylen)
{
    static journal j;
    if (!load(&j, true, why, whylen))
        return -1;
    /* the loaded firewall (table inet titer, the pf anchor) belongs to one configuration (make() refuses a second):
     * only the configuration whose runtime changes hold it is judged by its rules, so that the changes of another
     * one (a forwarding sysctl alone) are never taken back for a firewall that is not its own */
    bool any = false;
    for (unsigned i = 0; i < j.n && !any; i++)
#ifdef __linux__
        any = titer_runtime(&j.c[i], real) && j.c[i].kind == K_NFT;
#else
        any = titer_runtime(&j.c[i], real) && j.c[i].kind == K_PF;
#endif
    if (!any)
        return 0;
    static lp_target tg[LOWPORT_TARGETS_MAX];
    int n = loaded_targets(tg, LOWPORT_TARGETS_MAX, why, whylen);
    if (n <= 0)
        return n;
    char what[120] = "";
    if (live) {
        bool unserved = n > LOWPORT_TARGETS_MAX;    /* more targets than are looked at: one is taken for unserved */
        for (int k = 0; k < n && !unserved; k++) {
            int h = titer_holds(&tg[k], why, whylen);
            if (h < 0)
                return -1;
            if ((unserved = !h))
                snprintf(what, sizeof what, " (%s)", lp_text(&tg[k], (char[96]){ 0 }, 96));
        }
        if (!unserved)
            return 0;
    }
    if (!undo_where(&j, titer_runtime, real, true, why, whylen))
        return -1;
    fprintf(stderr, "titer system: the firewall of %s sent connections to a port of 1024 or above%s%s: taken back\n", real,
            live ? " that no running titer holds" : "", what);
    return 1;
}

/* titer system apply --start: the apply of a service's start (ExecStartPre=, OpenRC start_pre, the rc scripts' pre-start),
 * when no titer of the configuration runs; only such an apply takes back the firewall of a configuration refused for
 * a listener port of 1024 or above. A reload, an upgrade or root's own apply leaves a loaded firewall to the titer
 * that serves it */
static bool apply_start;

static int apply_text(const char *text, const char *real, unsigned *made, char *user, size_t usercap, int lk)
{
    bool held = lk >= 0;
    static config c;
    plan p;
    uid_t uid;
    char err[1536];
    if (!load_config(text, real, &c, &p, &uid, err, sizeof err)) {
        fprintf(stderr, "titer system apply: %s\n", err);
        if (apply_start) {
            /* at a start: a firewall an earlier apply loaded for this configuration that sends the LAN's connections to
             * a port of 1024 or above (a release that only warned) would stay while titer cannot start, for any local
             * user to take: decided on what is loaded, never on the refused text, and taken back; the clients go
             * directly as with titer stopped. A reload keeps it for the titer that serves it
             * */
            char e2[512];
            int l2 = held ? lk : lock_journal(e2, sizeof e2);
            if (l2 < 0 || lowport_takeback(real, false, e2, sizeof e2) < 0)
                fprintf(stderr, "titer system apply: the firewall of an earlier apply: %s\n", e2);
            if (l2 >= 0 && !held)
                close(l2);
        }
        return 1;
    }
    snprintf(user, usercap, "%s", c.user[0] ? c.user : "titer");
    sbuf b;
    sbuf_init(&b, 1 << 20);
    unsigned route;
    ruleset(&c, &p, uid, &b, &route);
    if (b.failed) {
        fprintf(stderr, "titer system apply: the firewall's rules could not be made (out of memory or over 1 MiB): "
                "nothing changed\n");
        sbuf_free(&b);
        return 1;
    }
    change w[9];
    unsigned n = wanted(&c, &p, route, real, w);
    *made = n;
    if (!held)
        lk = lock_journal(err, sizeof err);
    static journal j;
    if (lk < 0 || !load(&j, true, err, sizeof err)) {
        fprintf(stderr, "titer system apply: %s\n", err);
        sbuf_free(&b);
        if (lk >= 0 && !held)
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
    /* every apply that loads the guard takes the connections it rejects out of connection tracking (a flowtable
     * would keep switching them past the forward chain: connections forwarded before the table, or before a wider
     * guard); what stays is reported, the apply stands (the guard still resets them at their next packet, unless
     * they are offloaded) */
#ifndef __linux__
#ifdef __FreeBSD__
    if (ok && c.firewall && ipfw_keep(&p))
        ipfw_warn(&c, ipfw_keep(&p));
#endif
    if (ok && c.firewall && c.fw_forward_deny && if_nametoindex("pflog0") == 0)
        fprintf(stderr, "titer system apply: warning: no pflog0: the drops of firewall_forward deny are made but not "
                "counted nor logged (" PFLOG_HINT ")\n");
    if (ok && b.p && strstr(b.p, PF_GUARD)) {
        ct_result r = pf_states_end(&c, &p);
        if (r.gone)
            printf("titer system: %ld forwarded connection(s) of the redirected ports ended (pf states)\n", r.gone);
#else
    if (ok && b.p && strstr(b.p, "\tchain forward {\n")) {
        ct_result r = ct_flush(&c, &p);
        if (r.gone)
            printf("titer system: %ld forwarded connection(s) of the redirected ports taken out of connection "
                   "tracking\n", r.gone);
#endif
        if (r.left || (r.err && !r.gone))
            fprintf(stderr, "titer system apply: warning: %ld forwarded connection(s) of the redirected ports stay "
                    "tracked%s%s%s\n", r.left, r.err ? " (connection tracking: " : "", r.err ? strerror(-r.err) : "",
                    r.err ? ")" : "");
    }
    sbuf_free(&b);
    if (!held)
        close(lk);
    return ok ? 0 : 1;
}

static int cmd_apply(const char *conf, bool start)
{
    if (!need_root("apply"))
        return 1;
    apply_start = start;
    char err[1536];
    char real[CFG_PATH_MAX], untrusted[768];
    bool trusted;
    uid_t owner;
    char *text = read_config(conf, real, &trusted, &owner, untrusted, sizeof untrusted, err, sizeof err);
    if (!text) {
        fprintf(stderr, "titer system apply: %s\n", err);
        return 1;
    }
    unsigned made;
    char user[64];
    if (!trusted) {
        /* a file anyone but root may change is never acted on as root; it is read for one answer
         * only, without parsing it further: whether it sets a directive of titer system. None: nothing to do, the
         * journal untouched (the service starts); one: refused, the service does not start */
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
    int r = apply_text(text, real, &made, user, sizeof user, -1);
    free(text);
    return r;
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

/* titer system undo --low-port: the package scripts' cleanup after an upgrade. Every configuration root's journal holds
 * titer's runtime changes of (instances and profiles, removed, renamed and unusual paths too), or the one of -c, has
 * those changes taken back when the firewall loaded for it sends connections to a port of 1024 or above that no live
 * titer holds. Decided under the journal's lock on root-owned facts: the loaded
 * rules, the kernel's sockets and the executables of the processes that hold them, never a name, a unit or a path a
 * service user may choose. Exit 0 when one was taken back, 3 when none was, 1 on an error or a state that cannot be
 * told */
static int cmd_undo_lowport(const char *conf)
{
    if (!need_root("undo"))
        return 1;
    char err[1536], rp[PATH_MAX];
    static char paths[SYS_MAX_CHANGES][CFG_PATH_MAX];
    int lk = lock_journal(err, sizeof err);
    if (lk < 0) {
        fprintf(stderr, "titer system undo: %s\n", err);
        return 1;
    }
    unsigned n = 0;
    if (conf) {
        /* a removed configuration: as the journal names it */
        const char *q = realpath(conf, rp) ? rp : conf;
        if (strlen(q) >= sizeof paths[0]) {
            fprintf(stderr, "titer system undo: %s: longer than %zu bytes, as no configuration of the journal\n", conf,
                    sizeof paths[0] - 1);
            close(lk);
            return 1;
        }
        memcpy(paths[0], q, strlen(q) + 1);
        n = 1;
    } else {
        static journal j;
        if (!load(&j, true, err, sizeof err)) {
            fprintf(stderr, "titer system undo: %s\n", err);
            close(lk);
            return 1;
        }
        for (unsigned i = 0; i < j.n; i++) {
            if (j.c[i].owner != O_TITER || !j.c[i].boot[0])
                continue;
            bool seen = false;
            for (unsigned m = 0; m < n && !seen; m++)
                seen = !strcmp(paths[m], j.c[i].src);
            if (!seen && n < SYS_MAX_CHANGES)
                snprintf(paths[n++], sizeof paths[0], "%s", j.c[i].src);
        }
    }
    int r = 3;
    for (unsigned m = 0; m < n; m++) {
        int t = lowport_takeback(paths[m], true, err, sizeof err);
        if (t < 0) {
            fprintf(stderr, "titer system undo: %s: %s (kept in %s)\n", paths[m], err, journal_path());
            r = 1;
        } else if (t > 0 && r == 3) {
            r = 0;
        }
    }
    close(lk);
    return r;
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
#ifndef __linux__
        /* whether the anchor holds rules now, read from pf (root alone may: /dev/pf) */
        if (j.c[i].kind == K_PF && geteuid() == 0) {
            static const char *const args[] = { "-a", PF_ANCHOR, "-sr", NULL };
            static char out[1 << 16];
            unsigned rules = 0;
            bool cut;
            if (run_x("pfctl", args, NULL, out, sizeof out, false, &cut) == 0) {
                for (const char *q = out; *q; q++)    /* run() made the lines one: each rule starts with its action */
                    rules += (q == out || q[-1] == ' ') && (!strncmp(q, "pass ", 5) || !strncmp(q, "block ", 6) ||
                                                           !strncmp(q, "match ", 6));
                snprintf(what + strlen(what), sizeof what - strlen(what), cut ? ": loaded, at least %u rule(s)" :
                         rules ? ": loaded, %u rule(s)" : ": not loaded (no rule in pf)", rules);
            }
        }
#ifdef __FreeBSD__
        /* whether ipfw holds titer's rules now (root alone may read them) */
        if (j.c[i].kind == K_IPFW && geteuid() == 0) {
            static const char *const args[] = { "-S", "list", "50-59", NULL };
            static char out[1 << 14];
            unsigned rules = 0;
            bool cut = false;
            if (ipfw_loaded() && run_x("ipfw", args, NULL, out, sizeof out, false, &cut) == 0)
                for (const char *q = out; (q = strstr(q, " set " IPFW_SET " ")) != NULL; q++)
                    rules++;
            snprintf(what + strlen(what), sizeof what - strlen(what), cut ? ": loaded, at least %u rule(s)" :
                     rules ? ": loaded, %u rule(s)" :
                     !ipfw_loaded() ? ": not loaded (ipfw is not loaded)" : ": not loaded (no rule in set " IPFW_SET ")",
                     rules);
            char nums[128];
            if (ipfw_loaded() && ipfw_foreign(nums, sizeof nums) > 0)
                snprintf(what + strlen(what), sizeof what - strlen(what), "; rules %s of another set come first", nums);
        }
#endif
#endif
        printf("  %2u. %s (%s%s%s, %s)\n", i + 1, what, OWNER[j.c[i].owner], j.c[i].src[0] ? " " : "", j.c[i].src, when);
    }
    return 0;
}

static void sys_usage(FILE *f)
{
    fprintf(f, "usage: titer system show|apply [-c CONFIG]\n"
               "       titer system apply --start [-c CONFIG]\n"
               "       titer system undo [--stop] [-c CONFIG]\n"
               "       titer system undo --low-port [-c CONFIG]\n"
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
        { "start", no_argument, NULL, 's' }, { "low-port", no_argument, NULL, 'l' },
        { "json", no_argument, NULL, 'j' }, { "help", no_argument, NULL, 'h' }, { NULL, 0, NULL, 0 } };
    const char *conf = DEFAULT_CONFIG;
    bool conf_given = false;
    bool stop = false, json = false, start = false, lowport = false;
    int o;
    optind = 2;
    while ((o = getopt_long(argc, argv, "+c:h", longopts, NULL)) != -1) {
        switch (o) {
        case 'c': conf = optarg; conf_given = true; break;
        case 'r': stop = true; break;
        case 's': start = true; break;
        case 'l': lowport = true; break;
        case 'j': json = true; break;
        case 'h': sys_usage(stdout); return 0;
        default: sys_usage(stderr); return 2;
        }
    }
    int rest = argc - optind;
    if (start && strcmp(cmd, "apply")) {
        fprintf(stderr, "titer system: --start belongs to titer system apply\n");
        return 2;
    }
    if (lowport && strcmp(cmd, "undo")) {
        fprintf(stderr, "titer system: --low-port belongs to titer system undo\n");
        return 2;
    }
    if (lowport && !rest)
        return cmd_undo_lowport(conf_given ? conf : NULL);
    if (!strcmp(cmd, "show") && !rest) return cmd_show(conf);
    if (!strcmp(cmd, "apply") && !rest) return cmd_apply(conf, start);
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

#ifdef __linux__
#define FW_WHAT "table inet titer"
#else
#define FW_WHAT "pf anchor " PF_ANCHOR
#endif

void sys_start_check(const config *c)
{
    if (!c->firewall && !c->forwarding)
        return;
    static journal j;
    char err[512];
    if (geteuid() != 0) {
        /* The journal is root's: a daemon of another user (User=titer) reads it only where its mode allows, and
         * is never given more. Not readable: the check cannot be made from here, and the apply that precedes the
         * service is the one to say it failed. */
        int fd = open(journal_path(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd >= 0)
            close(fd);
        else if (errno == EACCES || errno == EPERM) {
            log_debug("system changes: %s is not readable by this user: the firewall check at the start is left to "
                      "titer system apply", journal_path());
            return;
        }
    }
    if (!load(&j, false, err, sizeof err)) {
        log_warn("system changes: %s", err);
        return;
    }
    char now[64];
    here(now, sizeof now);
    bool fw = !c->firewall;
    for (unsigned i = 0; i < j.n; i++)
#ifdef __linux__
        if (j.c[i].kind == K_NFT && j.c[i].owner == O_TITER && (!now[0] || !strcmp(j.c[i].boot, now)))
#else
        if (j.c[i].kind == K_PF && j.c[i].owner == O_TITER && (!now[0] || !strcmp(j.c[i].boot, now)))
#endif
            fw = true;
    if (!fw)
        log_warn("firewall yes, but titer system apply has not loaded the %s in this boot (the packaged services run "
                 "it before titer; a titer started otherwise needs it first, as root): no connection is sent to titer "
                 "yet", FW_WHAT);
}
