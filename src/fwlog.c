/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <arpa/inet.h>
#include <errno.h>
#ifdef __linux__
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_log.h>
#include <linux/netlink.h>
/* NLMSG_OK with a signed length: a length NLMSG_NEXT took below zero (NLMSG_ALIGN past the last message) ends the walk
 * instead of reading as a huge unsigned value */
#define NL_OK(h, len) ((len) >= (int)sizeof(struct nlmsghdr) && NLMSG_OK((h), (unsigned)(len)))
#else                                       /* FreeBSD, OpenBSD: pf logs to pflog0, read through bpf(4) */
#include <fcntl.h>
#include <sys/ioctl.h>
#include <net/bpf.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>
#include <net/if_pflog.h>
#ifdef __FreeBSD__
#include <sys/capsicum.h>
#define PFLOG_NO_LOG_HINT "sysrc pflog_enable=YES; service pflog start"
#else
/* OpenBSD: no capability mode: BIOCLOCK alone holds the descriptor to pflog0 */
#define ECAPMODE EPERM
#define PFLOG_NO_LOG_HINT "ifconfig pflog0 create; rcctl enable pflogd"
#endif
#define FW_PFLOG_IF "pflog0"
#endif
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef __linux__
#include <sys/random.h>
#endif
#include <sys/socket.h>
#include <unistd.h>

#include "clientaddr.h"
#include "evq.h"
#include "fwlog.h"
#include "live.h"
#include "log.h"
#include "syschange.h"
#include "upgrade.h"
#include "util.h"

typedef struct { uint8_t proto; uint16_t port; uint64_t n; } fw_key;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static fw_key g_keys[FWLOG_KEYS];
static uint32_t g_nkeys;
static uint64_t g_other[256];               /* per protocol, the packets of the ports beyond FWLOG_KEYS */
static uint64_t g_lost;                     /* the reader's socket overflowed (ENOBUFS) */
static atomic_bool g_bound, g_wanted;
static int g_fd = -1;                       /* the reader's alone once it runs */
static bool g_start_want;
static int g_last_err;                      /* the last failure to bind told in the error log (0: none) */
static atomic_int g_reason;                 /* why the group is not bound: one of the R_ below */
static atomic_bool g_handed;                /* a binary upgrade took the socket over: this process reads no more */
enum { R_OFF, R_COUNTING, R_RESTART, R_BUSY, R_ERROR, R_MODULE, R_SANDBOX };
static const char *const R_NAME[] = { "off", "counting", "restart_needed", "busy", "error", "module_missing",
                                      "sandbox" };

static pthread_t g_th;
static bool g_running;
static int g_wake[2] = { -1, -1 };     /* evq_wake: an eventfd, or a pipe where there is none */
static atomic_bool g_stop;

#ifdef __linux__
static uint32_t g_seq;

/* one configuration request for the group with an acknowledgement: 0 or the negative errno */
static int cfg_request(int fd, uint16_t type, const void *data, uint16_t dlen)
{
    union { struct nlmsghdr h; char b[128]; } m;
    memset(&m, 0, sizeof m);
    struct nlmsghdr *h = &m.h;
    struct nfgenmsg *g = NLMSG_DATA(h);
    g->nfgen_family = AF_UNSPEC;
    g->version = NFNETLINK_V0;
    g->res_id = htons(FW_NFLOG_GROUP);
    struct nlattr *a = (struct nlattr *)((char *)g + NLMSG_ALIGN(sizeof *g));
    a->nla_type = type;
    a->nla_len = (uint16_t)(NLA_HDRLEN + dlen);
    memcpy((char *)a + NLA_HDRLEN, data, dlen);
    h->nlmsg_len = (uint32_t)(NLMSG_HDRLEN + NLMSG_ALIGN(sizeof *g) + NLA_ALIGN(a->nla_len));
    h->nlmsg_type = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG;
    h->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    h->nlmsg_seq = ++g_seq;
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (sendto(fd, h, h->nlmsg_len, 0, (struct sockaddr *)&sa, sizeof sa) != (ssize_t)h->nlmsg_len)
        return -errno;
    char buf[4096];
    for (int tries = 0; tries < 64; tries++) {      /* packets of the group may come before the answer */
        ssize_t k = recv(fd, buf, sizeof buf, 0);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            return k < 0 ? -errno : -EIO;
        int left = (int)k;                      /* signed: a last message padded past the end ends the walk */
        for (struct nlmsghdr *r = (struct nlmsghdr *)buf; NL_OK(r, left); r = NLMSG_NEXT(r, left))
            if (r->nlmsg_type == NLMSG_ERROR && r->nlmsg_seq == g_seq &&
                r->nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr)))
                return ((struct nlmsgerr *)NLMSG_DATA(r))->error;
    }
    return -EIO;
}

/* binds the group on a new socket: 0 or the negative errno */
static int bind_group(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (fd < 0)
        return -errno;
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    int rb = 1 << 20;
    struct timeval tv = { 2, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rb, sizeof rb);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    int rc = bind(fd, (struct sockaddr *)&sa, sizeof sa) ? -errno : 0;
    struct nfulnl_msg_config_cmd cmd = { NFULNL_CFG_CMD_BIND };
    /* the network and transport headers are all that is read: 128 bytes */
    struct nfulnl_msg_config_mode mode = { htonl(128), NFULNL_COPY_PACKET, 0 };
    if (!rc)
        rc = cfg_request(fd, NFULA_CFG_CMD, &cmd, sizeof cmd);
    if (!rc)
        rc = cfg_request(fd, NFULA_CFG_MODE, &mode, sizeof mode);
    if (rc) {
        close(fd);
        return rc;
    }
    struct timeval none = { 0, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &none, sizeof none);
    g_fd = fd;
    atomic_store(&g_bound, true);
    return 0;
}

static void try_bind(bool at_start)
{
    int rc = bind_group();
    if (!rc) {
        log_info("firewall_forward deny: the drops are counted (NFLOG group %u)", FW_NFLOG_GROUP);
        atomic_store(&g_reason, R_COUNTING);
        g_last_err = 0;
        return;
    }
    /* the kernel module of NFLOG (nfnetlink_log) not loaded: the kernel loads it on demand only for a process with
     * the capability in the first user namespace; titer system apply loads it */
    /* EAFNOSUPPORT: AF_NETLINK is always in the kernel, so only a filter refuses the family (systemd's
     * RestrictAddressFamilies= without AF_NETLINK, a container's seccomp profile); told before a missing module */
    bool sandbox = rc == -EAFNOSUPPORT;
    bool nomod = !sandbox && rc != -EPERM && rc != -EBUSY && access("/sys/module/nfnetlink_log", F_OK) != 0;
    atomic_store(&g_reason, rc == -EPERM ? R_RESTART : rc == -EBUSY ? R_BUSY : sandbox ? R_SANDBOX :
                            nomod ? R_MODULE : R_ERROR);
    if (rc == g_last_err)
        return;
    g_last_err = rc;
    if (rc == -EPERM && at_start)
        log_warn("firewall_forward deny: the drops are not counted: binding NFLOG group %u needs CAP_NET_ADMIN "
                 "(the packets are dropped all the same)", FW_NFLOG_GROUP);
    else if (rc == -EPERM)
        log_warn("firewall_forward deny: the drops are enforced but not counted until titer restarts: NFLOG group "
                 "%u is bound at the start, with CAP_NET_ADMIN, which titer has given up since", FW_NFLOG_GROUP);
    else if (sandbox)
        log_warn("firewall_forward deny: the drops are not counted: a sandbox refuses netlink sockets (NFLOG group "
                 "%u: %s): systemd's RestrictAddressFamilies= of the unit needs AF_NETLINK (the units of the "
                 "package name it; a drop-in of one's own, or a container's seccomp profile, may lack it); a service "
                 "running since before a unit change keeps the sandbox of its start (a binary upgrade does not apply "
                 "it): systemctl restart titer",
                 FW_NFLOG_GROUP, strerror(-rc));
    else if (nomod)
        log_warn("firewall_forward deny: the drops are not counted: the kernel module nfnetlink_log is not loaded "
                 "(NFLOG group %u: %s); titer system apply loads it (modprobe nfnetlink_log): tried again every "
                 "second", FW_NFLOG_GROUP, strerror(-rc));
    else if (rc == -EBUSY)
        log_warn("firewall_forward deny: NFLOG group %u is bound by another process (another titer or another "
                 "program): tried again every second", FW_NFLOG_GROUP);
    else
        log_warn("firewall_forward deny: the drops are not counted: NFLOG group %u: %s", FW_NFLOG_GROUP,
                 strerror(-rc));
}

/* For upgrade_take: a netfilter netlink socket (the NFLOG group's, bound by the titer before an upgrade) */
static bool is_nflog(int fd, const void *arg)
{
    (void)arg;
    int dom = 0, pr = -1;
    socklen_t l1 = sizeof dom, l2 = sizeof pr;
    return getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &l1) == 0 && dom == AF_NETLINK &&
           getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &pr, &l2) == 0 && pr == NETLINK_NETFILTER;
}

void fwlog_open(const config *c)
{
    g_start_want = c->firewall && c->fw_forward_deny;
    if (g_fd >= 0)
        return;
    int fd = upgrade_take(is_nflog, NULL);      /* the titer before a binary upgrade: still bound */
    if (fd >= 0) {
        g_fd = fd;
        atomic_store(&g_bound, true);
        atomic_store(&g_reason, R_COUNTING);
        log_info("firewall_forward deny: the drops are counted (NFLOG group %u, taken over from the titer before)",
                 FW_NFLOG_GROUP);
    } else if (g_start_want) {
        try_bind(true);
    }
}
#else
/* bpf(4) on pflog0, which pf logs the drops of the anchor titer to (block ... log): opened as root at the start, read
 * in capability mode; 0 or the negative errno (ENXIO: no pflog0, ENOENT: no /dev/bpf, EACCES: not root) */
static int bind_group(void)
{
    int fd = open("/dev/bpf", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    u_int blen = 1u << 16, on = 1;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", FW_PFLOG_IF);
    /* BIOCLOCK: the interface and the settings fixed while root, so that the descriptor titer keeps after the user
     * switch reads pflog0 alone and is never pointed at another interface; then only read and poll are left on it */
#ifdef __FreeBSD__
    cap_rights_t rights;
#endif
    if (ioctl(fd, BIOCSBLEN, &blen) < 0 || ioctl(fd, BIOCSETIF, &ifr) < 0 || ioctl(fd, BIOCIMMEDIATE, &on) < 0 ||
        ioctl(fd, BIOCLOCK) < 0
#ifdef __FreeBSD__
        || cap_rights_limit(fd, cap_rights_init(&rights, CAP_READ, CAP_EVENT)) < 0
#endif
        ) {
        int e = errno;
        close(fd);
        return -e;
    }
    g_fd = fd;
    atomic_store(&g_bound, true);
    return 0;
}

static void try_bind(bool at_start)
{
    int rc = bind_group();
    if (!rc) {
        log_info("firewall_forward deny: the drops are counted (pf log %s, the anchor " PF_ANCHOR ")", FW_PFLOG_IF);
        atomic_store(&g_reason, R_COUNTING);
        g_last_err = 0;
        return;
    }
    bool nolog = rc == -ENXIO || rc == -EINVAL;
    bool later = !at_start && (rc == -EACCES || rc == -EPERM || rc == -ECAPMODE);
    atomic_store(&g_reason, later ? R_RESTART : nolog ? R_MODULE : rc == -EACCES || rc == -EPERM ? R_RESTART : R_ERROR);
    if (rc == g_last_err)
        return;
    g_last_err = rc;
    if (nolog)
        log_warn("firewall_forward deny: the drops are not counted: no %s (" PFLOG_NO_LOG_HINT "); the packets are dropped all the same", FW_PFLOG_IF);
    else if (later)
        log_warn("firewall_forward deny: the drops are enforced but not counted until titer restarts: %s is opened "
                 "at the start, as root, which titer has given up since", FW_PFLOG_IF);
    else
        log_warn("firewall_forward deny: the drops are not counted: /dev/bpf on %s: %s (titer starts as root to open "
                 "it)", FW_PFLOG_IF, strerror(-rc));
}

void fwlog_open(const config *c)
{
    g_start_want = c->firewall && c->fw_forward_deny;
    if (g_fd < 0 && g_start_want)
        try_bind(true);
}

#endif

int fwlog_fd(void)
{
    return atomic_load(&g_handed) ? -1 : g_fd;
}

void fwlog_handover(void)
{
    if (g_fd < 0)
        return;
    atomic_store(&g_handed, true);              /* the reader stops polling it; the new process holds it */
    if (g_running && g_wake[1] >= 0)
        evq_wake(g_wake[1]);
}

bool fwlog_packet(const uint8_t *p, size_t len, uint8_t *proto, uint16_t *port)
{
    *port = 0;
    if (len < 1)
        return false;
    size_t off;
    uint8_t nh;
    bool first = true;                          /* not a later fragment: the transport header is here */
    if (p[0] >> 4 == 4) {
        if (len < 20 || (p[0] & 15) < 5 || (size_t)(p[0] & 15) * 4 > len)
            return false;
        off = (size_t)(p[0] & 15) * 4;
        nh = p[9];
        first = ((p[6] << 8 | p[7]) & 0x1fff) == 0;
    } else if (p[0] >> 4 == 6) {
        if (len < 40)
            return false;
        off = 40;
        nh = p[6];
        /* hop-by-hop, routing, destination options, fragment and authentication headers, at most 8: the protocol
         * after them is the one nft's meta l4proto names */
        for (int i = 0; i < 8 && (nh == 0 || nh == 43 || nh == 60 || nh == 44 || nh == 51); i++) {
            if (off + 8 > len)
                return false;
            uint8_t next = p[off];
            if (nh == 44) {
                first = ((p[off + 2] << 8 | p[off + 3]) & 0xfff8) == 0;
                off += 8;
            } else if (nh == 51) {
                off += ((size_t)p[off + 1] + 2) * 4;
            } else {
                off += ((size_t)p[off + 1] + 1) * 8;
            }
            nh = next;
        }
        if (nh == 0 || nh == 43 || nh == 60 || nh == 44 || nh == 51)
            return false;
    } else {
        return false;
    }
    *proto = nh;
    if ((nh == IPPROTO_TCP || nh == IPPROTO_UDP || nh == IPPROTO_SCTP) && first) {
        if (off + 4 > len)
            return false;
        *port = (uint16_t)(p[off + 2] << 8 | p[off + 3]);
    }
    return true;
}

static void proto_name(uint8_t p, char *out, size_t cap)
{
    const char *n = fw_proto_name(p);
    if (n) snprintf(out, cap, "%s", n);
    else snprintf(out, cap, "%u", p);
}

static bool has_port(uint8_t p)
{
    return p == IPPROTO_TCP || p == IPPROTO_UDP || p == IPPROTO_SCTP;
}

/* the addresses of the packet for the log line of a new key */
static void addrs(const uint8_t *p, size_t len, char *src, char *dst, size_t cap)
{
    snprintf(src, cap, "?");
    snprintf(dst, cap, "?");
    if (p[0] >> 4 == 4 && len >= 20) {
        inet_ntop(AF_INET, p + 12, src, (socklen_t)cap);
        inet_ntop(AF_INET, p + 16, dst, (socklen_t)cap);
    } else if (p[0] >> 4 == 6 && len >= 40) {
        inet_ntop(AF_INET6, p + 8, src, (socklen_t)cap);
        inet_ntop(AF_INET6, p + 24, dst, (socklen_t)cap);
    }
}

/* ---- the refusals per flow: client, protocol, destination address and port --------------------------------- */
typedef struct {
    uint8_t  fam, proto;                    /* fam: 4 or 6 */
    uint16_t port;                          /* 0: a protocol without ports */
    uint8_t  src[16], dst[16];
} flow_key;

typedef struct {
    flow_key k;
    uint64_t total, pending;                /* refused since the flow was seen first; since its last line */
    int64_t  first, last;                   /* the wall clock (s) of its first and last refusal */
    uint64_t line_ms;                       /* the monotonic time of its last line; 0: none written yet */
    uint32_t prev, next, hnext;             /* the LRU list (most recent at g_head) and the hash chain: index + 1 */
} flow;

#define FWLOG_BUCKETS (FWLOG_FLOWS * 2)
static flow g_flow[FWLOG_FLOWS];
static uint32_t g_bucket[FWLOG_BUCKETS];    /* index + 1 of the first flow of the chain */
static uint32_t g_nflows, g_head, g_tail;   /* g_head, g_tail: index + 1 */
static uint8_t g_hkey[16];                  /* the SipHash key of the buckets: sources are forged at will */
static bool g_hkey_set;
static uint64_t g_unlogged;                 /* refusals of flows dropped from the table before a line named them */
static uint64_t g_evicted;                  /* flows dropped from the table to make room */
static int64_t g_budget_sec;
static unsigned g_budget;                   /* lines left in the second g_budget_sec */
static unsigned g_summary_s = FWLOG_SUMMARY_S;

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint32_t bucket_of(const flow_key *k)
{
    return (uint32_t)(siphash24(g_hkey, k, sizeof *k) % FWLOG_BUCKETS);
}

static void lru_unlink(uint32_t i)
{
    flow *f = &g_flow[i - 1];
    if (f->prev) g_flow[f->prev - 1].next = f->next;
    else g_head = f->next;
    if (f->next) g_flow[f->next - 1].prev = f->prev;
    else g_tail = f->prev;
    f->prev = f->next = 0;
}

static void lru_front(uint32_t i)
{
    flow *f = &g_flow[i - 1];
    f->prev = 0;
    f->next = g_head;
    if (g_head) g_flow[g_head - 1].prev = i;
    g_head = i;
    if (!g_tail) g_tail = i;
}

static void hash_unlink(uint32_t i)
{
    uint32_t *pp = &g_bucket[bucket_of(&g_flow[i - 1].k)];
    while (*pp && *pp != i)
        pp = &g_flow[*pp - 1].hnext;
    if (*pp)
        *pp = g_flow[i - 1].hnext;
}

/* one access log line (and denial of the feature api) to write once the lock is released */
typedef struct {
    flow_key k;
    uint64_t packets, total;
    int64_t  first, last;
} fw_line;

#define FWLOG_JOBS 64

typedef struct {
    fw_line j[FWLOG_JOBS];
    unsigned n;
} jobs;

/* whether a line may be written now (FWLOG_LINES_S a second across the flows); takes it */
static bool budget_take(void)
{
    int64_t t = (int64_t)time(NULL);
    if (t != g_budget_sec) {
        g_budget_sec = t;
        g_budget = FWLOG_LINES_S;
    }
    if (!g_budget)
        return false;
    g_budget--;
    return true;
}

/* flow i's line into js when one is due and allowed: its pending refusals are then told */
static bool line_for(uint32_t i, uint64_t ms, jobs *js, bool force)
{
    flow *f = &g_flow[i - 1];
    if (!f->pending || js->n >= FWLOG_JOBS)
        return false;
    if (!force && f->line_ms && ms - f->line_ms < (uint64_t)g_summary_s * 1000u)
        return false;
    if (!budget_take())
        return false;
    js->j[js->n++] = (fw_line){ f->k, f->pending, f->total, f->first, f->last };
    f->pending = 0;
    f->line_ms = ms ? ms : 1;
    return true;
}

/* the flow of k, made (the least recently refused one dropped when the table is full); index + 1 */
static uint32_t flow_get(const flow_key *k, jobs *js, bool *fresh)
{
    if (!g_hkey_set) {
        if (getentropy(g_hkey, sizeof g_hkey) != 0) {
            uint64_t t = now_ms() ^ (uint64_t)(uintptr_t)&g_hkey;
            memcpy(g_hkey, &t, sizeof t);
        }
        g_hkey_set = true;
    }
    uint32_t b = bucket_of(k);
    for (uint32_t i = g_bucket[b]; i; i = g_flow[i - 1].hnext)
        if (!memcmp(&g_flow[i - 1].k, k, sizeof *k)) {
            lru_unlink(i);
            lru_front(i);
            *fresh = false;
            return i;
        }
    uint32_t i;
    if (g_nflows < FWLOG_FLOWS) {
        i = ++g_nflows;
    } else {
        i = g_tail;                             /* the least recently refused: its count told before it goes */
        if (!line_for(i, now_ms(), js, true))
            g_unlogged += g_flow[i - 1].pending;
        lru_unlink(i);
        hash_unlink(i);
        g_evicted++;
        b = bucket_of(k);
    }
    flow *f = &g_flow[i - 1];
    memset(f, 0, sizeof *f);
    f->k = *k;
    f->hnext = g_bucket[b];
    g_bucket[b] = i;
    lru_front(i);
    *fresh = true;
    return i;
}

/* the destination as the records write it: ADDR:PORT ([ADDR]:PORT for IPv6), the address alone without a port */
static void dst_text(const flow_key *k, char *out, size_t cap)
{
    char a[INET6_ADDRSTRLEN];
    inet_ntop(k->fam == 6 ? AF_INET6 : AF_INET, k->dst, a, sizeof a);
    if (!has_port(k->proto)) snprintf(out, cap, "%s", a);
    else if (k->fam == 6) snprintf(out, cap, "[%s]:%u", a, k->port);
    else snprintf(out, cap, "%s:%u", a, k->port);
}

/* the client as the records name it (titer.conf client_address) */
static void client_text(const flow_key *k, char *out, size_t cap)
{
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof ss);
    if (k->fam == 6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
        s6->sin6_family = AF_INET6;
        memcpy(&s6->sin6_addr, k->src, 16);
    } else {
        struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
        s4->sin_family = AF_INET;
        memcpy(&s4->sin_addr, k->src, 4);
    }
    clientaddr_text(&ss, false, out, cap);
}

/* the lines of js: the access log (unless off) and the denials of the feature api */
static void write_lines(const jobs *js)
{
    if (!js->n)
        return;
    bool json = false, on = access_log_enabled();
    if (on) {
        const config *lc = live_acquire();
        json = lc && lc->access_log_json;
        live_release(lc);
    }
    for (unsigned i = 0; i < js->n; i++) {
        const fw_line *l = &js->j[i];
        char cl[CLIENTADDR_LEN], dst[INET6_ADDRSTRLEN + 8], pn[16], when[32], line[512];
        client_text(&l->k, cl, sizeof cl);
        dst_text(&l->k, dst, sizeof dst);
        proto_name(l->k.proto, pn, sizeof pn);
        if (!on)
            continue;
        time_t t = (time_t)l->last;
        struct tm tm;
        gmtime_r(&t, &tm);
        strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm);
        int n = json ? snprintf(line, sizeof line, "{\"time\":\"%s\",\"listener\":\"firewall\",\"client\":\"%s\","
                                "\"dst\":\"%s\",\"host\":\"\",\"proto\":\"%s\",\"rule\":0,\"result\":\"forward-denied\","
                                "\"packets\":%llu,\"total\":%llu}\n", when, cl, dst, pn,
                                (unsigned long long)l->packets, (unsigned long long)l->total)
                     : snprintf(line, sizeof line, "%s firewall %s %s - %s rule=0 forward-denied packets=%llu "
                                "total=%llu\n", when, cl, dst, pn, (unsigned long long)l->packets,
                                (unsigned long long)l->total);
        if (n > 0 && (size_t)n < sizeof line)
            access_log_write(line, (size_t)n);
    }
}

/* the summaries due (every flow with refusals not told for g_summary_s), and the refusals of flows dropped
 * before a line named them as one line of client "-" */
static void tick(void)
{
    jobs js;
    js.n = 0;
    uint64_t ms = now_ms(), lost = 0;
    pthread_mutex_lock(&g_lock);
    for (uint32_t i = g_head; i && js.n < FWLOG_JOBS; i = g_flow[i - 1].next)
        line_for(i, ms, &js, false);
    if (g_unlogged && js.n < FWLOG_JOBS && budget_take()) {
        lost = g_unlogged;
        g_unlogged = 0;
    }
    pthread_mutex_unlock(&g_lock);
    write_lines(&js);
    if (lost && access_log_enabled()) {
        char when[32], line[256];
        time_t t = time(NULL);
        struct tm tm;
        gmtime_r(&t, &tm);
        strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm);
        int n = snprintf(line, sizeof line, "%s firewall - - - - rule=0 forward-denied packets=%llu total=%llu\n",
                         when, (unsigned long long)lost, (unsigned long long)lost);
        if (n > 0 && (size_t)n < sizeof line)
            access_log_write(line, (size_t)n);
    }
}

static void count(const uint8_t *p, size_t len)
{
    uint8_t proto;
    uint16_t port;
    if (!fwlog_packet(p, len, &proto, &port))
        return;
    bool fresh = false, full = false, ffresh = false;
    flow_key k;
    memset(&k, 0, sizeof k);
    k.proto = proto;
    k.port = has_port(proto) ? port : 0;
    if (p[0] >> 4 == 4) {
        k.fam = 4;
        memcpy(k.src, p + 12, 4);
        memcpy(k.dst, p + 16, 4);
    } else {
        k.fam = 6;
        memcpy(k.src, p + 8, 16);
        memcpy(k.dst, p + 24, 16);
    }
    jobs js;
    js.n = 0;
    pthread_mutex_lock(&g_lock);
    uint32_t fi = flow_get(&k, &js, &ffresh);
    flow *f = &g_flow[fi - 1];
    int64_t t = (int64_t)time(NULL);
    if (ffresh)
        f->first = t;
    f->last = t;
    f->total++;
    f->pending++;
    line_for(fi, now_ms(), &js, false);         /* a new flow's first refusal at once, later ones summed up */
    uint32_t i = 0;
    while (i < g_nkeys && !(g_keys[i].proto == proto && g_keys[i].port == port))
        i++;
    if (i < g_nkeys) {
        g_keys[i].n++;
    } else if (g_nkeys < FWLOG_KEYS) {
        g_keys[g_nkeys++] = (fw_key){ proto, port, 1 };
        fresh = true;
    } else {
        full = g_other[proto]++ == 0;
    }
    pthread_mutex_unlock(&g_lock);
    write_lines(&js);
    if (!fresh && !full)
        return;
    char pn[16], s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN];
    proto_name(proto, pn, sizeof pn);
    addrs(p, len, s, d, sizeof s);
    if (full)
        log_info("firewall_forward deny: dropped %s %s -> %s: %u protocol and port pairs are counted already, the "
                 "rest of %s as port other", pn, s, d, FWLOG_KEYS, pn);
    else if (has_port(proto))
        log_info("firewall_forward deny: dropped %s %s -> %s port %u (later drops of %s/%u are counted only: "
                 "titer_forward_dropped_total)", pn, s, d, port, pn, port);
    else
        log_info("firewall_forward deny: dropped %s %s -> %s (later drops of %s are counted only: "
                 "titer_forward_dropped_total)", pn, s, d, pn);
}

void fwlog_feed(const uint8_t *p, size_t len)
{
    count(p, len);
}

#ifdef __linux__
static void drain(void)
{
    static char buf[1 << 16];
    for (;;) {
        ssize_t k = recv(g_fd, buf, sizeof buf, MSG_DONTWAIT);
        if (k < 0) {
            if (errno == ENOBUFS) {             /* the kernel dropped messages: counted, the reader goes on */
                pthread_mutex_lock(&g_lock);
                g_lost++;
                pthread_mutex_unlock(&g_lock);
                continue;
            }
            return;
        }
        if (k == 0)
            return;
        int rest = (int)k;                      /* signed: a last message padded past the end ends the walk */
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NL_OK(h, rest); h = NLMSG_NEXT(h, rest)) {
            if (h->nlmsg_type != ((NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_PACKET) ||
                h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nfgenmsg)))
                continue;
            const char *a = (const char *)NLMSG_DATA(h) + NLMSG_ALIGN(sizeof(struct nfgenmsg));
            int left = (int)h->nlmsg_len - NLMSG_LENGTH(NLMSG_ALIGN(sizeof(struct nfgenmsg)));
            while (left >= NLA_HDRLEN) {
                const struct nlattr *at = (const struct nlattr *)a;
                if (at->nla_len < NLA_HDRLEN || at->nla_len > left)
                    break;
                if ((at->nla_type & NLA_TYPE_MASK) == NFULA_PAYLOAD) {
                    count((const uint8_t *)a + NLA_HDRLEN, at->nla_len - NLA_HDRLEN);
                    break;
                }
                int step = NLA_ALIGN(at->nla_len);
                a += step;
                left -= step;
            }
        }
    }
}
#else
/* the records bpf(4) hands from pflog0: a bpf header, the pf log header (the anchor, the action), the packet; only
 * the drops of the anchor titer are counted (another ruleset's logged packets go past) */
static void drain(void)
{
    static uint8_t buf[1 << 16] __attribute__((aligned(8)));
    ssize_t k = read(g_fd, buf, sizeof buf);
    if (k <= 0)
        return;
    for (size_t off = 0; off + sizeof(struct bpf_hdr) <= (size_t)k;) {
        struct bpf_hdr bh;
        memcpy(&bh, buf + off, sizeof bh);
        size_t at = off + bh.bh_hdrlen, cap = bh.bh_caplen;
        if (bh.bh_hdrlen < sizeof bh || at + cap > (size_t)k)
            break;
        struct pfloghdr ph;
        if (cap >= sizeof ph) {
            memcpy(&ph, buf + at, sizeof ph);
            size_t hl = BPF_WORDALIGN(ph.length);
            ph.ruleset[sizeof ph.ruleset - 1] = '\0';
            if (ph.length >= PFLOG_REAL_HDRLEN && hl <= cap && ph.action == PF_DROP && !strcmp(ph.ruleset, PF_ANCHOR))
                count(buf + at + hl, cap - hl);
        }
        off += BPF_WORDALIGN(bh.bh_hdrlen + bh.bh_caplen);
    }
}
#endif

static void *fwlog_main(void *arg)
{
    (void)arg;
    thread_signals();
    uint64_t last_tick = now_ms();
    while (!atomic_load(&g_stop)) {
        const config *lc = live_acquire();     /* firewall_forward as reloaded */
        bool want = lc ? lc->firewall && lc->fw_forward_deny : g_start_want;
        live_release(lc);
        if (want && !atomic_load(&g_wanted))
            g_last_err = 0;                     /* turned on again: a failure is told again */
        atomic_store(&g_wanted, want);
        if (atomic_load(&g_handed)) {
            if (g_fd >= 0)
                close(g_fd);                    /* the new process's copy keeps the group bound */
            g_fd = -1;
            atomic_store(&g_bound, false);
        } else if (want && g_fd < 0) {
            try_bind(false);
        }
        if (!want && g_fd < 0)
            atomic_store(&g_reason, R_OFF);
        struct pollfd pf[2] = { { .fd = g_wake[0], .events = POLLIN }, { .fd = g_fd, .events = POLLIN } };
        int n = poll(pf, g_fd >= 0 ? 2 : 1, 1000);
        if (n > 0 && pf[0].revents)
            evq_wake_drain(g_wake[0]);
        if (n > 0 && g_fd >= 0 && pf[1].revents)
            drain();
        uint64_t ms = now_ms();
        if (ms - last_tick >= 1000) {           /* the summaries due, once a second */
            last_tick = ms;
            tick();
        }
    }
    return NULL;
}

bool fwlog_start(void)
{
    atomic_store(&g_stop, false);
    const char *e = getenv("TITER_FWLOG_SUMMARY_S");     /* tests: a shorter interval of the summaries, 1-60 s */
    char *end;
    long v = e ? strtol(e, &end, 10) : 0;
    if (e && *e && !*end && v >= 1 && v <= FWLOG_SUMMARY_S)
        g_summary_s = (unsigned)v;
    if (evq_wake_open(g_wake) != 0)
        return false;
    if (pthread_create(&g_th, NULL, fwlog_main, NULL) != 0) {
        evq_wake_close(g_wake);
        return false;
    }
    g_running = true;
    return true;
}

void fwlog_stop(void)
{
    if (!g_running)
        return;
    atomic_store(&g_stop, true);
    evq_wake(g_wake[1]);
    pthread_join(g_th, NULL);
    evq_wake_close(g_wake);
    g_running = false;
    if (g_fd >= 0)
        close(g_fd);
    g_fd = -1;
    atomic_store(&g_bound, false);
}

/* why nothing is counted: bound, or the last failure while deny is wanted */
static int reason(void)
{
    if (atomic_load(&g_bound))
        return R_COUNTING;
    int r = atomic_load(&g_reason);
    return r == R_COUNTING ? R_OFF : r;
}

typedef struct { flow_key k; uint64_t total; int64_t first, last; } fw_top;

/* the FWLOG_TOP flows refused most, most first; the flows in the table, the refusals not logged, the flows dropped */
static void top_of(fw_top *top, uint32_t *n, uint64_t *nflows, uint64_t *unlogged, uint64_t *evicted)
{
    *n = 0;
    pthread_mutex_lock(&g_lock);
    for (uint32_t i = g_head; i; i = g_flow[i - 1].next) {
        const flow *f = &g_flow[i - 1];
        if (*n == FWLOG_TOP && f->total <= top[FWLOG_TOP - 1].total)
            continue;
        uint32_t j = *n < FWLOG_TOP ? (*n)++ : FWLOG_TOP - 1;
        while (j > 0 && top[j - 1].total < f->total) {
            top[j] = top[j - 1];
            j--;
        }
        top[j] = (fw_top){ f->k, f->total, f->first, f->last };
    }
    *nflows = g_nflows;
    *unlogged = g_unlogged;
    *evicted = g_evicted;
    pthread_mutex_unlock(&g_lock);
}

typedef struct { fw_key k[FWLOG_KEYS]; uint32_t n; uint64_t other[256], lost; bool any; } snapshot;

static void snap(snapshot *s)
{
    pthread_mutex_lock(&g_lock);
    memcpy(s->k, g_keys, sizeof s->k);
    s->n = g_nkeys;
    memcpy(s->other, g_other, sizeof s->other);
    s->lost = g_lost;
    pthread_mutex_unlock(&g_lock);
    s->any = s->n || atomic_load(&g_wanted) || atomic_load(&g_bound) || g_start_want;
}

void fwlog_prometheus(sbuf *b)
{
    snapshot s;
    snap(&s);
    if (!s.any)
        return;
    char pn[16];
    sbuf_printf(b, "# HELP titer_forward_drop_log 1 while titer reads the drops of firewall_forward deny (NFLOG "
                   "group %u bound); reason: counting, restart_needed, busy, module_missing, sandbox, error or off.\n"
                   "# TYPE titer_forward_drop_log gauge\ntiter_forward_drop_log{reason=\"%s\"} %d\n",
                FW_NFLOG_GROUP, R_NAME[reason()], atomic_load(&g_bound) ? 1 : 0);
    sbuf_printf(b, "# HELP titer_forward_dropped_total Forwarded packets of the clients of firewall_interfaces that "
                   "titer did not take, dropped by firewall_forward deny, per protocol and destination port.\n"
                   "# TYPE titer_forward_dropped_total counter\n");
    for (uint32_t i = 0; i < s.n; i++) {
        proto_name(s.k[i].proto, pn, sizeof pn);
        if (has_port(s.k[i].proto))
            sbuf_printf(b, "titer_forward_dropped_total{proto=\"%s\",port=\"%u\"} %llu\n", pn, s.k[i].port,
                        (unsigned long long)s.k[i].n);
        else
            sbuf_printf(b, "titer_forward_dropped_total{proto=\"%s\"} %llu\n", pn, (unsigned long long)s.k[i].n);
    }
    for (int p = 0; p < 256; p++)
        if (s.other[p]) {
            proto_name((uint8_t)p, pn, sizeof pn);
            sbuf_printf(b, "titer_forward_dropped_total{proto=\"%s\",port=\"other\"} %llu\n", pn,
                        (unsigned long long)s.other[p]);
        }
    sbuf_printf(b, "# HELP titer_forward_drop_log_lost_total Times the kernel dropped drop messages because titer "
                   "read them too slowly.\n# TYPE titer_forward_drop_log_lost_total counter\n"
                   "titer_forward_drop_log_lost_total %llu\n", (unsigned long long)s.lost);
}

void fwlog_json(sbuf *b)
{
    snapshot s;
    snap(&s);
    char pn[16];
    sbuf_printf(b, ",\"forward_drops\":{\"bound\":%s,\"reason\":\"%s\",\"lost\":%llu,\"dropped\":[",
                atomic_load(&g_bound) ? "true" : "false", R_NAME[reason()], (unsigned long long)s.lost);
    bool first = true;
    for (uint32_t i = 0; i < s.n; i++) {
        proto_name(s.k[i].proto, pn, sizeof pn);
        sbuf_printf(b, "%s{\"proto\":\"%s\"", first ? "" : ",", pn);
        if (has_port(s.k[i].proto))
            sbuf_printf(b, ",\"port\":%u", s.k[i].port);
        sbuf_printf(b, ",\"packets\":%llu}", (unsigned long long)s.k[i].n);
        first = false;
    }
    for (int p = 0; p < 256; p++)
        if (s.other[p]) {
            proto_name((uint8_t)p, pn, sizeof pn);
            sbuf_printf(b, "%s{\"proto\":\"%s\",\"port\":\"other\",\"packets\":%llu}", first ? "" : ",", pn,
                        (unsigned long long)s.other[p]);
            first = false;
        }
    sbuf_add(b, "]", 1);
    fw_top top[FWLOG_TOP];
    uint32_t nt;
    uint64_t unlogged, evicted, nflows;
    top_of(top, &nt, &nflows, &unlogged, &evicted);
    sbuf_printf(b, ",\"flows\":%llu,\"flows_evicted\":%llu,\"unlogged\":%llu,\"top\":[",
                (unsigned long long)nflows, (unsigned long long)evicted, (unsigned long long)unlogged);
    for (uint32_t i = 0; i < nt; i++) {
        char cl[CLIENTADDR_LEN], dst[INET6_ADDRSTRLEN + 8];
        client_text(&top[i].k, cl, sizeof cl);
        dst_text(&top[i].k, dst, sizeof dst);
        proto_name(top[i].k.proto, pn, sizeof pn);
        /* the client as client_address writes it: "-" for none, never a quote or backslash */
        sbuf_printf(b, "%s{\"client\":\"%s\",\"dst\":\"%s\",\"proto\":\"%s\"", i ? "," : "", cl, dst, pn);
        if (has_port(top[i].k.proto))
            sbuf_printf(b, ",\"port\":%u", top[i].k.port);
        sbuf_printf(b, ",\"packets\":%llu,\"first\":%lld,\"last\":%lld}", (unsigned long long)top[i].total,
                    (long long)top[i].first, (long long)top[i].last);
    }
    sbuf_add(b, "]}", 2);
}
