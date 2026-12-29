/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "config.h"
#include "inthost.h"
#include "denypage.h"
#include "hostname.h"
#include "feature.h"
#include "fetch.h"
#include "hostset.h"
#include "httpproxy.h"
#include "priv.h"
#include "rules.h"
#include "syschange.h"
#include "util.h"

/* the IP protocols firewall_bypass and the logs of firewall_forward deny call by name (the keywords of the IANA
 * registry, lower case; 6in4 is read as ipv6) */
static const struct { uint8_t p; const char *n; } FW_PROTO[] = {
    { IPPROTO_ICMP, "icmp" }, { 2, "igmp" }, { 4, "ipip" }, { IPPROTO_TCP, "tcp" }, { IPPROTO_UDP, "udp" },
    { 33, "dccp" }, { 41, "ipv6" }, { 46, "rsvp" }, { 47, "gre" }, { 50, "esp" }, { 51, "ah" },
    { IPPROTO_ICMPV6, "ipv6-icmp" }, { 89, "ospf" }, { 97, "etherip" }, { 103, "pim" }, { 112, "vrrp" },
    { 115, "l2tp" }, { 132, "sctp" }, { 136, "udplite" }, { 137, "mpls-in-ip" } };

const char *fw_proto_name(uint8_t p)
{
    for (size_t i = 0; i < sizeof FW_PROTO / sizeof FW_PROTO[0]; i++)
        if (FW_PROTO[i].p == p)
            return FW_PROTO[i].n;
    return NULL;
}

int fw_proto_lookup(const char *name)
{
    if (!strcmp(name, "6in4"))
        return 41;
    if (!strcmp(name, "icmpv6"))
        return IPPROTO_ICMPV6;
    for (size_t i = 0; i < sizeof FW_PROTO / sizeof FW_PROTO[0]; i++)
        if (!strcmp(FW_PROTO[i].n, name))
            return FW_PROTO[i].p;
    return -1;
}

__attribute__((format(printf, 3, 4)))
static bool fail(char *err, size_t errlen, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
    return false;
}

void config_defaults(config *c)
{
    memset(c, 0, sizeof *c);
    c->landlock = true;
    c->max_connections = 65536;
    c->hello_timeout_ms = 5000;
    c->connect_timeout_ms = 5000;
    c->idle_timeout_ms = 300000;
    c->keepalive_idle_s = 60;
    c->keepalive_intvl_s = 10;
    c->keepalive_cnt = 3;
    c->upgrade_timeout_ms = 60000;
    c->drain_timeout_ms = DRAIN_TIMEOUT_DEFAULT;
    logfmt_access_default(&c->access_fmt);
    logfmt_all(&c->events_fmt);
    c->fw_ports[0] = 80;
    c->fw_ports[1] = 443;
    c->n_fw_ports = 2;
    c->fw_quic_ports[0] = 443;
    c->n_fw_quic_ports = 1;
    c->fw_mark = 0x7469;
    c->fw_table = 29801;
    c->hello_max = 16384 + 5 * 64;     /* a full 16 KiB ClientHello in small records */
    c->default_verdict = V_ALLOW;
    c->log_level = LOG_INFO;
    c->health_check = HC_TCP;
    c->health_interval_ms = 5000;
    c->health_timeout_ms = 2000;
    c->health_rise = 2;
    c->health_fall = 3;
    c->source_interval_ms = 60000;
    c->source_timeout_ms = 3000;
    str_copy(c->redis_channel, "titer:reload");
    c->classifier_timeout_ms = 500;
    c->classifier_ttl_ms = 60000;
    c->account_max = FEAT_account ? 1024 : 0;
    c->proxy_users_max = PX_USERS_MAX;
    c->account_interval_ms = 60000;
    c->account_clients = true;
    c->client_v4_bits = 24;
    c->client_v6_bits = 48;
    c->dns_access_log = true;
}

char *read_text_file(const char *path, size_t max, char *err, size_t errlen)
{
    /* close-on-exec: not left open in the new process of an upgrade; non-blocking open: a FIFO (or a
     * device) at the path is refused at once instead of waiting for a writer */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    struct stat st;
    if (fd < 0) {
        fail(err, errlen, "%s: %s", path, strerror(errno));
        return NULL;
    }
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        fail(err, errlen, "%s: not a regular file", path);
        close(fd);
        return NULL;
    }
    return read_text_fd(fd, path, max, err, errlen);
}

char *read_text_fd(int fd, const char *path, size_t max, char *err, size_t errlen)
{
    FILE *f = fdopen(fd, "rb");
    if (!f) {
        fail(err, errlen, "%s: %s", path, strerror(errno));
        close(fd);
        return NULL;
    }
    size_t cap = max < 4096 ? max : 4096, len = 0;
    char *buf = malloc(cap + 1);
    if (!buf) {
        fail(err, errlen, "%s: out of memory", path);
        goto bad;
    }
    for (;;) {
        if (len == cap) {
            if (cap >= max) {
                char probe;                 /* full at the limit: too large only if more follows */
                if (fread(&probe, 1, 1, f) == 1) {
                    fail(err, errlen, "%s: larger than %zu bytes", path, max);
                    goto bad;
                }
                break;
            }
            size_t nc = cap * 2 > max ? max : cap * 2;
            char *nb = realloc(buf, nc + 1);
            if (!nb) {
                fail(err, errlen, "%s: out of memory", path);
                goto bad;
            }
            buf = nb;
            cap = nc;
        }
        size_t n = fread(buf + len, 1, cap - len, f);
        len += n;
        if (n == 0)
            break;
    }
    if (ferror(f)) {
        fail(err, errlen, "%s: read error", path);
        goto bad;
    }
    fclose(f);
    buf[len] = '\0';
    if (memchr(buf, '\0', len)) {
        fail(err, errlen, "%s: contains a NUL byte (not a text file)", path);
        free(buf);
        return NULL;
    }
    return buf;
bad:
    free(buf);
    fclose(f);
    return NULL;
}

/* a line of titer.conf: CFG_LINE_MAX - 1 bytes, CFG_WORDS_MAX words (enough for access_log_format and
 * events_format with every field once) */
#define CFG_LINE_MAX  1024
#define CFG_WORDS_MAX 24
_Static_assert(CFG_WORDS_MAX >= LF_N + 1, "a word for the directive and one for each log field");

/* answer=IP,IP...: at most CFG_MAX_ANSWERS addresses of each family */
static bool parse_answer(const char *v, listener_cfg *l, char *err, size_t errlen)
{
    char buf[512];
    if (!*v || strlen(v) >= sizeof buf)
        return fail(err, errlen, "answer: expected IP,IP,...");
    str_copy(buf, v);
    l->n_answer4 = l->n_answer6 = 0;
    for (char *save = NULL, *t = strtok_r(buf, ",", &save); t; t = strtok_r(NULL, ",", &save)) {
        struct sockaddr_storage ss;
        socklen_t sl;
        if (!parse_ip(t, &ss, &sl))
            return fail(err, errlen, "answer '%.64s': not an IP address", t);
        bool v4 = ss.ss_family == AF_INET;
        if ((v4 ? l->n_answer4 : l->n_answer6) == CFG_MAX_ANSWERS)
            return fail(err, errlen, "answer: more than %d IPv%c addresses", CFG_MAX_ANSWERS, v4 ? '4' : '6');
        if (v4)
            l->answer4[l->n_answer4++] = ((const struct sockaddr_in *)&ss)->sin_addr;
        else
            l->answer6[l->n_answer6++] = ((const struct sockaddr_in6 *)&ss)->sin6_addr;
    }
    if (!l->n_answer4 && !l->n_answer6)
        return fail(err, errlen, "answer: expected IP,IP,...");
    return true;
}

static bool parse_listen(char **a, int n, config *c, char *err, size_t errlen)
{
    if (c->n_listeners == CFG_MAX_LISTENERS)
        return fail(err, errlen, "more than %d listen directives", CFG_MAX_LISTENERS);
    if (n < 2)
        return fail(err, errlen, "listen needs ADDRESS:PORT and a mode (transparent, tproxy, reverse, sni, proxy, socks, dns or quic)");
    listener_cfg *l = &c->listeners[c->n_listeners];
    memset(l, 0, sizeof *l);
    l->backlog = 4096;
    l->ttl = 60;
    l->dual_stack = a[0][0] == '*';
    if (!parse_sockaddr(a[0], &l->addr, &l->addr_len))
        return fail(err, errlen, "listen '%.64s': expected IP:PORT, [IPv6]:PORT or *:PORT", a[0]);
    if (!strcmp(a[1], "transparent")) l->mode = LM_TRANSPARENT;
    else if (!strcmp(a[1], "tproxy")) l->mode = LM_TPROXY;
    else if (!strcmp(a[1], "reverse")) l->mode = LM_REVERSE;
    else if (!strcmp(a[1], "sni")) l->mode = LM_SNI;
    else if (!strcmp(a[1], "proxy") && !FEAT_httpproxy)
        return fail(err, errlen, "listen mode 'proxy': %s", FEAT_MISSING("httpproxy"));
    else if (!strcmp(a[1], "proxy")) l->mode = LM_PROXY;
    else if (!strcmp(a[1], "socks") && !FEAT_socks)
        return fail(err, errlen, "listen mode 'socks': %s", FEAT_MISSING("socks"));
    else if (!strcmp(a[1], "socks")) l->mode = LM_SOCKS;
    else if (!strcmp(a[1], "dns") && !FEAT_dns)
        return fail(err, errlen, "listen mode 'dns': %s", FEAT_MISSING("dns"));
    else if (!strcmp(a[1], "dns")) l->mode = LM_DNS;
    else if (!strcmp(a[1], "quic") && !FEAT_quic)
        return fail(err, errlen, "listen mode 'quic': %s", FEAT_MISSING("quic"));
    else if (!strcmp(a[1], "quic")) l->mode = LM_QUIC;
    else return fail(err, errlen, "listen mode '%.64s': expected transparent, tproxy, reverse, sni, proxy, socks, dns or quic", a[1]);
    unsigned given = 0;                 /* the options with a value: each at most once */
    static const char *const valued[] = { "name=", "backlog=", "answer=", "ttl=", "deny_answer=" };
    for (int i = 2; i < n; i++) {
        uint64_t v;
        for (unsigned j = 0; j < sizeof valued / sizeof valued[0]; j++)
            if (!strncmp(a[i], valued[j], strlen(valued[j]))) {
                if (given & (1u << j))
                    return fail(err, errlen, "listen option '%.*s' given twice", (int)strlen(valued[j]) - 1, valued[j]);
                given |= 1u << j;
            }
        if (!strncmp(a[i], "name=", 5)) {
            const char *nm = a[i] + 5;
            if (!*nm || strlen(nm) >= sizeof l->name || strspn(nm, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != strlen(nm))
                return fail(err, errlen, "listen name '%.64s': 1-31 characters of A-Z a-z 0-9 _ -", nm);
            for (uint32_t j = 0; j < c->n_listeners; j++)
                if (!strcmp(c->listeners[j].name, nm))
                    return fail(err, errlen, "listener name '%.64s' used twice", nm);
            str_copy(l->name, nm);
        } else if (!strcmp(a[i], "proxy_protocol")) {
            if (!FEAT_proxyproto)
                return fail(err, errlen, "listen option 'proxy_protocol': %s", FEAT_MISSING("proxyproto"));
            if (l->mode == LM_PROXY || l->mode == LM_SOCKS || l->mode == LM_DNS || l->mode == LM_QUIC)
                return fail(err, errlen, "proxy_protocol is not supported on proxy, socks, dns and quic listeners");
            l->proxy_protocol = true;
        } else if (!strcmp(a[i], "keep_client_ip")) {
            if (l->mode != LM_TPROXY && l->mode != LM_QUIC)
                return fail(err, errlen, "keep_client_ip needs listen mode tproxy or quic");
            l->keep_client_ip = true;
        } else if (!strcmp(a[i], "handover")) {
            if (!FEAT_handover)
                return fail(err, errlen, "listen option 'handover': %s", FEAT_MISSING("handover"));
            if (l->mode != LM_TRANSPARENT && l->mode != LM_TPROXY && l->mode != LM_QUIC)
                return fail(err, errlen, "handover needs listen mode transparent, tproxy or quic");
            l->handover = true;
        } else if (!strcmp(a[i], "elite")) {
            if (l->mode == LM_DNS || l->mode == LM_QUIC)
                return fail(err, errlen, "elite is not supported on dns and quic listeners (no HTTP passes them)");
            l->elite = true;
        } else if (!strncmp(a[i], "backlog=", 8)) {
            if (!parse_uint(a[i] + 8, 65535, &v) || v == 0)
                return fail(err, errlen, "backlog: expected 1-65535");
            l->backlog = (uint32_t)v;
        } else if (!strncmp(a[i], "answer=", 7) || !strncmp(a[i], "ttl=", 4) || !strncmp(a[i], "deny_answer=", 12)) {
            if (l->mode != LM_DNS)
                return fail(err, errlen, "listen option '%.24s' needs listen mode dns", a[i]);
            if (a[i][0] == 'd') {
                if (strcmp(a[i] + 12, "titer") && strcmp(a[i] + 12, "unspecified"))
                    return fail(err, errlen, "deny_answer: expected titer or unspecified");
                l->deny_titer = !strcmp(a[i] + 12, "titer");
            } else if (a[i][0] == 't') {
                if (!parse_uint(a[i] + 4, 86400, &v))
                    return fail(err, errlen, "ttl: expected 0-86400 (seconds)");
                l->ttl = (uint32_t)v;
            } else if (!parse_answer(a[i] + 7, l, err, errlen)) {
                return false;
            }
        } else {
            return fail(err, errlen, "unknown listen option '%.64s'", a[i]);
        }
    }
    c->n_listeners++;
    return true;
}

static void set_port(struct sockaddr_storage *ss, uint16_t port)
{
    if (ss->ss_family == AF_INET)
        ((struct sockaddr_in *)ss)->sin_port = htons(port);
    else
        ((struct sockaddr_in6 *)ss)->sin6_port = htons(port);
}

/* A source as it may be shown in a message: a URL with credentials is not echoed. */
static const char *shown(const char *v)
{
    return strchr(v, '@') ? "(a URL with credentials, not shown)" : v;
}

static bool path_arg(const char *v, char *dst, const char *k, char *err, size_t errlen)
{
    if (strlen(v) >= CFG_PATH_MAX)          /* words are never empty */
        return fail(err, errlen, "%s: path longer than %d bytes", k, CFG_PATH_MAX - 1);
    str_copy(dst, v);
    return true;
}

static bool directive(char **a, int n, config *c, uint64_t seen[2], char *err, size_t errlen)
{
    /* single-value keys: each bit in seen records that it was given */
    static const char *const once[] = { "user", "workers", "max_connections", "max_connections_per_client",
        "hello_timeout", "connect_timeout", "idle_timeout", "hello_max", "admin", "default", "log_level",
        "access_log", "pid_file", "admin_socket", "health_check", "health_interval", "health_timeout",
        "health_rise", "health_fall", "source_interval", "source_timeout", "redis_channel",
        "classifier", "classifier_timeout", "classifier_ttl", "account_max", "account_redis", "account_interval",
        "keepalive", "pages_host",
        "proxy_users", "proxy_user_features", "proxy_users_max",
        "open_proxy", "error_log", "proxy_name", "account_clients", "client_address",
        "upgrade_timeout", "drain_timeout", "seccomp", "landlock", "dns_upstream",
        "dns_access_log", "admin_users", "access_log_format", "events_format", "log_user",
        "deny_page", "error_page", "auth_page", "limit_page", "firewall", "firewall_interfaces", "firewall_ports",
        "firewall_quic_ports", "firewall_mark", "firewall_table", "forwarding", "firewall_forward",
        "firewall_bypass", "firewall_flowtable", "firewall_flowtable_trust" };
    _Static_assert(sizeof once / sizeof once[0] <= 128, "the once mask has 128 bits");
    const char *k = a[0];
    /* keys of features this titer was built without */
    static const struct { const char *key; bool prefix, built; const char *feature; } F[] = {
        { "list", false, FEAT_lists, "lists" }, { "classifier", true, FEAT_classifier, "classifier" },
        { "health_", true, FEAT_balance, "balance" }, { "account_redis", false, FEAT_events, "events" },
        { "account_", true, FEAT_account, "account" }, { "events", false, FEAT_events, "events" },
        { "pages_host", false, FEAT_pages, "pages" },
        { "admin", true, FEAT_admin, "admin" }, { "source_", true, FEAT_netsrc, "netsrc" },
        { "redis_channel", false, FEAT_netsrc, "netsrc" }, { "events_format", false, FEAT_events, "events" }, { "proxy_users", false, FEAT_explicit, "httpproxy and socks" },
        { "proxy_user_features", false, FEAT_explicit, "httpproxy and socks" },
        { "proxy_role", false, FEAT_explicit, "httpproxy and socks" },
        { "proxy_users_max", false, FEAT_explicit, "httpproxy and socks" },
        { "upgrade_timeout", false, FEAT_upgrade, "upgrade" }, { "dns_upstream", false, FEAT_dns, "dns" },
        { "dns_access_log", false, FEAT_dns, "dns" },
        { "firewall_flowtable", true, FEAT_handover, "handover" },
        { "firewall", true, FEAT_firewall, "firewall" }, { "forwarding", false, FEAT_firewall, "firewall" },
    };
    for (size_t i = 0; i < sizeof F / sizeof F[0]; i++)
        if (!F[i].built && (F[i].prefix ? !strncmp(k, F[i].key, strlen(F[i].key)) : !strcmp(k, F[i].key)))
            return fail(err, errlen, "'%.64s': this titer was built without %s (make FEATURES=...)", k, F[i].feature);
    uint64_t v;
    for (size_t i = 0; i < sizeof once / sizeof once[0]; i++)
        if (!strcmp(k, once[i])) {
            if (seen[i / 64] & (1ull << (i % 64)))
                return fail(err, errlen, "'%.64s' given twice", k);
            seen[i / 64] |= 1ull << (i % 64);
        }
    bool one = !strcmp(k, "user") || !strcmp(k, "workers") || !strcmp(k, "max_connections") ||
               !strcmp(k, "max_connections_per_client") || !strcmp(k, "hello_timeout") ||
               !strcmp(k, "connect_timeout") || !strcmp(k, "idle_timeout") || !strcmp(k, "hello_max") ||
               !strcmp(k, "admin") || !strcmp(k, "default") || !strcmp(k, "log_level") ||
               !strcmp(k, "error_log") || !strcmp(k, "pid_file") || !strcmp(k, "rules") || !strcmp(k, "admin_socket") ||
               !strncmp(k, "health_", 7) || !strncmp(k, "source_", 7) || !strcmp(k, "redis_channel") ||
               !strncmp(k, "classifier", 10) || !strncmp(k, "account_", 8) || !strcmp(k, "events") ||
               !strcmp(k, "proxy_users") || !strcmp(k, "proxy_user_features") || !strcmp(k, "proxy_users_max") ||
               !strcmp(k, "open_proxy") || !strcmp(k, "proxy_name") ||
               !strcmp(k, "upgrade_timeout") || !strcmp(k, "drain_timeout") || !strcmp(k, "seccomp") ||
               !strcmp(k, "landlock") || !strcmp(k, "dns_access_log") || !strcmp(k, "admin_users") ||
               !strcmp(k, "log_user") || !strcmp(k, "deny_page") || !strcmp(k, "error_page") ||
               !strcmp(k, "auth_page") || !strcmp(k, "limit_page") ||
               !strcmp(k, "firewall") || !strcmp(k, "firewall_mark") || !strcmp(k, "firewall_table") ||
               !strcmp(k, "forwarding");
    if (one && n != 2)
        return fail(err, errlen, "'%.64s' takes exactly one value", k);
    const char *val = n > 1 ? a[1] : "";

    if (!strcmp(k, "listen")) {
        return parse_listen(a + 1, n - 1, c, err, errlen);
    } else if (!strcmp(k, "firewall")) {
        if (strcmp(val, "yes") && strcmp(val, "no"))
            return fail(err, errlen, "firewall: expected yes or no");
        c->firewall = !strcmp(val, "yes");
    } else if (!strcmp(k, "firewall_interfaces")) {
        if (n < 2 || n - 1 > CFG_MAX_FW_IFACES)
            return fail(err, errlen, "firewall_interfaces: expected any, or 1-%d interface names", CFG_MAX_FW_IFACES);
        for (int i = 1; i < n; i++) {
            size_t l = strlen(a[i]), ok = strspn(a[i], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:@-");
            /* a name of at most 15 bytes (IFNAMSIZ), or a prefix with a final '*' (eth*) */
            if (!strcmp(a[i], "any")) {
                if (n != 2)
                    return fail(err, errlen, "firewall_interfaces: any stands alone");
                c->fw_any_iface = true;
                return true;
            }
            if (l == 0 || l > 15 || a[i][0] == '-' || !(ok == l || (ok == l - 1 && a[i][l - 1] == '*' && l > 1)))
                return fail(err, errlen, "firewall_interfaces '%.64s': expected an interface name (eth1, wlan0, a "
                            "prefix such as eth*) or any alone", a[i]);
            for (uint32_t j = 0; j < c->n_fw_ifaces; j++)
                if (!strcmp(c->fw_ifaces[j], a[i]))
                    return fail(err, errlen, "firewall_interfaces '%.64s' given twice", a[i]);
            str_copy(c->fw_ifaces[c->n_fw_ifaces++], a[i]);
        }
    } else if (!strcmp(k, "firewall_flowtable")) {
        if (n < 2 || n - 1 > CFG_MAX_FW_IFACES)
            return fail(err, errlen, "firewall_flowtable: expected 1-%d interface names (the uplink's)",
                        CFG_MAX_FW_IFACES);
        for (int i = 1; i < n; i++) {
            if (!valid_ifname(a[i]) || a[i][0] == '-')
                return fail(err, errlen, "firewall_flowtable '%.64s': expected an interface name (eth1)", a[i]);
            for (uint32_t j = 0; j < c->n_fw_flow; j++)
                if (!strcmp(c->fw_flow[j], a[i]))
                    return fail(err, errlen, "firewall_flowtable '%.64s' given twice", a[i]);
            str_copy(c->fw_flow[c->n_fw_flow++], a[i]);
        }
    } else if (!strcmp(k, "firewall_flowtable_trust")) {
        if (n < 2 || n - 1 > CFG_MAX_FW_TRUST)
            return fail(err, errlen, "firewall_flowtable_trust: expected 1-%d names of nftables tables", CFG_MAX_FW_TRUST);
        for (int i = 1; i < n; i++) {
            size_t l = strlen(a[i]);
            if (l >= sizeof c->fw_trust[0] || strspn(a[i], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/\\_.") != l)
                return fail(err, errlen, "firewall_flowtable_trust '%.64s': expected a table's name, without its family (at "
                            "most %d characters)", a[i], (int)sizeof c->fw_trust[0] - 1);
            memcpy(c->fw_trust[c->n_fw_trust++], a[i], l + 1);
        }
    } else if (!strcmp(k, "firewall_ports") || !strcmp(k, "firewall_quic_ports")) {
        bool q = k[9] == 'q';
        uint16_t *p = q ? c->fw_quic_ports : c->fw_ports;
        uint32_t *np = q ? &c->n_fw_quic_ports : &c->n_fw_ports;
        bool *all = q ? &c->fw_quic_all : &c->fw_ports_all;
        if (n < 2 || n - 1 > CFG_MAX_FW_PORTS)
            return fail(err, errlen, "%s: expected all, or 1-%d ports", k, CFG_MAX_FW_PORTS);
        *np = 0;
        *all = false;
        if (!strcmp(a[1], "all")) {
            if (n != 2)
                return fail(err, errlen, "%s: all stands alone", k);
            *all = true;
            return true;
        }
        for (int i = 1; i < n; i++) {
            if (!parse_uint(a[i], 65535, &v) || v == 0)
                return fail(err, errlen, "%s '%.64s': expected a port 1-65535", k, a[i]);
            for (uint32_t j = 0; j < *np; j++)
                if (p[j] == v)
                    return fail(err, errlen, "%s: port %s given twice", k, a[i]);
            p[(*np)++] = (uint16_t)v;
        }
    } else if (!strcmp(k, "firewall_mark") || !strcmp(k, "firewall_table")) {
        bool m = k[9] == 'm';
        /* a table of the kernel's own (local 255, main 254, default 253, unspec 0) is never titer's */
        if (!parse_uint(val, 0xffffffffu, &v) || v == 0 || (!m && v >= 253 && v <= 255))
            return fail(err, errlen, m ? "firewall_mark: expected a mark 1-0xffffffff" :
                        "firewall_table: expected a routing table 1-4294967295 other than 253, 254 and 255");
        if (m) c->fw_mark = (uint32_t)v;
        else c->fw_table = (uint32_t)v;
    } else if (!strcmp(k, "firewall_forward")) {
        bool strict = n == 3 && !strcmp(a[1], "deny") && !strcmp(a[2], "strict");
        if (!strict && (n != 2 || (strcmp(val, "allow") && strcmp(val, "deny"))))
            return fail(err, errlen, "firewall_forward: expected allow, deny or deny strict");
        c->fw_forward_deny = strict || !strcmp(val, "deny");
        c->fw_forward_strict = strict;
    } else if (!strcmp(k, "firewall_bypass")) {
        if (n < 2 || n - 1 > CFG_MAX_FW_BYPASS)
            return fail(err, errlen, "firewall_bypass: expected 1-%d of tcp/PORT, udp/PORT (or PORT-PORT), a protocol's "
                        "name or proto/NUMBER", CFG_MAX_FW_BYPASS);
        c->n_fw_bypass = 0;
        for (int i = 1; i < n; i++) {
            fw_bypass_t e = { 0, 0, 0 };
            const char *s = a[i], *sl = strchr(s, '/');
            size_t pl = sl ? (size_t)(sl - s) : strlen(s);
            int pn = -1;                            /* a protocol as a whole: its number */
            if (pl == 3 && !strncmp(s, "tcp", 3)) e.proto = IPPROTO_TCP;
            else if (pl == 3 && !strncmp(s, "udp", 3)) e.proto = IPPROTO_UDP;
            else if (sl && pl == 5 && !strncmp(s, "proto", 5)) pn = parse_uint(sl + 1, 255, &v) ? (int)v : -2;
            else if (!sl) pn = fw_proto_lookup(s);
            if (e.proto == IPPROTO_TCP || e.proto == IPPROTO_UDP) {
                char pr[16] = "", *dash = NULL;
                bool ok = sl && strlen(sl + 1) < sizeof pr;
                if (ok) {
                    memcpy(pr, sl + 1, strlen(sl + 1) + 1);
                    if ((dash = strchr(pr, '-')))
                        *dash++ = 0;
                }
                ok = ok && parse_uint(pr, 65535, &v) && v > 0;
                e.lo = e.hi = (uint16_t)v;
                if (ok && dash) {
                    ok = parse_uint(dash, 65535, &v) && v >= e.lo;
                    e.hi = (uint16_t)v;
                }
                if (!ok)
                    return fail(err, errlen, "firewall_bypass '%.64s': expected %.3s/PORT or %.3s/PORT-PORT (1-65535)",
                                s, s, s);
            } else if (pn == IPPROTO_ICMP || pn == IPPROTO_ICMPV6) {
                return fail(err, errlen, "firewall_bypass '%.64s': ICMP and ICMPv6 always pass (ping, errors, path MTU "
                            "discovery, neighbour discovery), they take no entry", s);
            } else if (pn == IPPROTO_TCP || pn == IPPROTO_UDP) {
                return fail(err, errlen, "firewall_bypass '%.64s': TCP and UDP are bypassed by port: tcp/PORT, udp/PORT",
                            s);
            } else if (pn >= 0) {
                e.proto = (uint8_t)pn;
            } else {
                return fail(err, errlen, "firewall_bypass '%.64s': expected tcp/PORT, udp/PORT (or PORT-PORT), a "
                            "protocol's name (gre, esp, ah, sctp, ipip, ipv6, ...) or proto/NUMBER (0-255)", s);
            }
            for (uint32_t j = 0; j < c->n_fw_bypass; j++) {
                const fw_bypass_t *o = &c->fw_bypass[j];
                if (o->proto == e.proto && e.lo <= o->hi && o->lo <= e.hi)
                    return fail(err, errlen, "firewall_bypass '%.64s' overlaps an earlier entry", s);
            }
            c->fw_bypass[c->n_fw_bypass++] = e;
        }
    } else if (!strcmp(k, "forwarding")) {
        if (!strcmp(val, "no")) c->forwarding = 0;
        else if (!strcmp(val, "ipv4")) c->forwarding = 1;
        else if (!strcmp(val, "ipv6")) c->forwarding = 2;
        else if (!strcmp(val, "yes")) c->forwarding = 3;
        else return fail(err, errlen, "forwarding: expected no, ipv4, ipv6 or yes");
    } else if (!strcmp(k, "dns_access_log")) {
        if (strcmp(val, "yes") && strcmp(val, "no"))
            return fail(err, errlen, "dns_access_log: expected yes or no");
        c->dns_access_log = !strcmp(val, "yes");
    } else if (!strcmp(k, "dns_upstream")) {
        if (n < 2 || n - 1 > CFG_MAX_DNS_UPSTREAMS)
            return fail(err, errlen, "dns_upstream: expected 1-%d servers (IP or IP:PORT)", CFG_MAX_DNS_UPSTREAMS);
        for (int i = 1; i < n; i++) {
            struct sockaddr_storage *u = &c->dns_upstream[c->n_dns_upstream];
            socklen_t sl;
            if (parse_ip(a[i], u, &sl))
                set_port(u, 53);
            else if (!parse_sockaddr(a[i], u, &sl) || a[i][0] == '*')
                return fail(err, errlen, "dns_upstream '%.64s': expected IP, IP:PORT or [IPv6]:PORT", a[i]);
            c->n_dns_upstream++;
        }
        c->dns_upstream_set = true;
    } else if (!strcmp(k, "user")) {
        if (strlen(val) > 32 || strspn(val, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.") != strlen(val) || val[0] == '-')
            return fail(err, errlen, "user '%.64s' is not a valid user name", val);
        str_copy(c->user, val);
    } else if (!strcmp(k, "seccomp")) {
        if (!strcmp(val, "yes")) c->seccomp = SC_YES;
        else if (!strcmp(val, "no")) c->seccomp = SC_NO;
        else if (!strcmp(val, "log")) c->seccomp = SC_LOG;
        else return fail(err, errlen, "seccomp: expected yes, no or log");
    } else if (!strcmp(k, "landlock")) {
        if (!strcmp(val, "yes")) c->landlock = true;
        else if (!strcmp(val, "no")) c->landlock = false;
        else return fail(err, errlen, "landlock: expected yes or no");
    } else if (!strcmp(k, "workers")) {
        if (!strcmp(val, "auto")) c->workers = 0;
        else if (!parse_uint(val, 1024, &v) || v == 0) return fail(err, errlen, "workers: expected auto or 1-1024");
        else c->workers = (uint32_t)v;
    } else if (!strcmp(k, "max_connections")) {
        if (!parse_uint(val, 1000000, &v) || v == 0) return fail(err, errlen, "max_connections: expected 1-1000000");
        c->max_connections = (uint32_t)v;
    } else if (!strcmp(k, "max_connections_per_client")) {
        if (!parse_uint(val, 1000000, &v)) return fail(err, errlen, "max_connections_per_client: expected 0-1000000");
        c->max_connections_per_client = (uint32_t)v;
    } else if (!strcmp(k, "hello_timeout") || !strcmp(k, "connect_timeout") || !strcmp(k, "idle_timeout")) {
        if (!parse_duration_ms(val, &v) || v == 0)
            return fail(err, errlen, "%s: expected a duration such as 500ms, 5s, 2m (at most 30d)", k);
        if (k[0] == 'h') c->hello_timeout_ms = v;
        else if (k[0] == 'c') c->connect_timeout_ms = v;
        else c->idle_timeout_ms = v;
    } else if (!strcmp(k, "keepalive")) {
        /* keepalive off | keepalive IDLE INTERVAL COUNT: whole seconds within the kernel's bounds
         * (TCP_KEEPIDLE and TCP_KEEPINTVL 1-32767 s, TCP_KEEPCNT 1-127) */
        uint64_t idle, intvl, cnt;
        if (n == 2 && !strcmp(a[1], "off")) {
            c->keepalive_idle_s = c->keepalive_intvl_s = c->keepalive_cnt = 0;
        } else if (n != 4 || !parse_duration_ms(a[1], &idle) || !parse_duration_ms(a[2], &intvl) ||
                   !parse_uint(a[3], 127, &cnt) || cnt == 0 || idle % 1000 || intvl % 1000 ||
                   idle < 1000 || idle > 32767000 || intvl < 1000 || intvl > 32767000) {
            return fail(err, errlen, "keepalive: expected off, or IDLE INTERVAL COUNT such as 60s 10s 3 "
                        "(IDLE and INTERVAL whole seconds from 1s to 32767s, COUNT 1-127)");
        } else {
            c->keepalive_idle_s = (uint32_t)(idle / 1000);
            c->keepalive_intvl_s = (uint32_t)(intvl / 1000);
            c->keepalive_cnt = (uint32_t)cnt;
        }
    } else if (!strcmp(k, "upgrade_timeout") || !strcmp(k, "drain_timeout")) {
        bool up = k[0] == 'u';
        if (!parse_duration_ms(val, &v) || (up && v == 0))
            return fail(err, errlen, "%s: expected a duration such as 30s or 5m (at most 30d)%s", k, up ? "" : ", or 0");
        if (up) c->upgrade_timeout_ms = v;
        else {
            c->drain_timeout_ms = v;
            c->drain_timeout_set = true;
        }
    } else if (!strcmp(k, "pages_host")) {
        /* the router's own pages under a name of the network's own (src/pages.c, the owner's rule of names) */
        if (n != 2 || hostname_normalize((const uint8_t *)val, strlen(val), c->pages_host) < 0 ||
            !inthost_name_class(c->pages_host))
            return fail(err, errlen, "pages_host '%.64s': expected a name under home.arpa or internal (or, with a "
                        "warning, lan, home, corp, intranet, localdomain or test), with a label before it and no "
                        "localhost label (pages.example.internal)", shown(val));
    } else if (!strcmp(k, "deny_page")) {
        if (strstr(val, "://"))
            return fail(err, errlen, "deny_page '%.64s': expected a local file", shown(val));
        return path_arg(val, c->deny_page, k, err, errlen);
    } else if (!strcmp(k, "error_page") || !strcmp(k, "auth_page") || !strcmp(k, "limit_page")) {
        if (strstr(val, "://"))
            return fail(err, errlen, "%s '%.64s': expected a local file", k, shown(val));
        return path_arg(val, k[0] == 'e' ? c->error_page : k[0] == 'a' ? c->auth_page : c->limit_page, k, err,
                        errlen);
    } else if (!strcmp(k, "hello_max")) {
        if (!parse_size(val, &v) || v < 1024 || v > 65536)
            return fail(err, errlen, "hello_max: expected a size from 1k to 64k");
        c->hello_max = (uint32_t)v;
    } else if (!strcmp(k, "admin")) {
        if (!parse_sockaddr(val, &c->admin, &c->admin_len))
            return fail(err, errlen, "admin '%.64s': expected IP:PORT", val);
        c->has_admin = true;
    } else if (!strcmp(k, "admin_socket")) {
        if (strlen(val) >= sizeof(struct sockaddr_un){ 0 }.sun_path)
            return fail(err, errlen, "admin_socket: a unix socket path has at most %zu bytes",
                        sizeof(struct sockaddr_un){ 0 }.sun_path - 1);
        return path_arg(val, c->admin_unix, k, err, errlen);
    } else if (!strcmp(k, "admin_users")) {
        c->admin_no_login = !strcmp(val, "none");   /* said so: every local user may read the statistics */
        if (c->admin_no_login) {
            c->admin_users[0] = 0;
            return true;
        }
        return path_arg(val, c->admin_users, k, err, errlen);
    } else if (!strcmp(k, "rules")) {
        if (c->n_rule_files == CFG_MAX_RULE_FILES)
            return fail(err, errlen, "more than %d rules files", CFG_MAX_RULE_FILES);
        src_url u;
        char e[160];
        if (!src_url_parse(val, &u, e, sizeof e))
            return fail(err, errlen, "rules '%.64s': %s", shown(val), e);
        return path_arg(val, c->rule_files[c->n_rule_files++], k, err, errlen);
    } else if (!strcmp(k, "default")) {
        if (!strcmp(val, "allow")) c->default_verdict = V_ALLOW;
        else if (!strcmp(val, "deny")) c->default_verdict = V_DENY;
        else return fail(err, errlen, "default: expected allow or deny");
    } else if (!strcmp(k, "log_level")) {
        if (!strcmp(val, "error")) c->log_level = LOG_ERROR;
        else if (!strcmp(val, "warn")) c->log_level = LOG_WARN;
        else if (!strcmp(val, "info")) c->log_level = LOG_INFO;
        else if (!strcmp(val, "debug")) c->log_level = LOG_DEBUG;
        else return fail(err, errlen, "log_level: expected error, warn, info or debug");
    } else if (!strcmp(k, "error_log")) {
        if (!strcmp(val, "stderr")) c->error_syslog = false;
        else if (!strcmp(val, "syslog")) c->error_syslog = true;
        else return fail(err, errlen, "error_log: expected stderr or syslog");
    } else if (!strcmp(k, "access_log")) {
        if (n < 2 || n > 3)
            return fail(err, errlen, "access_log: expected PATH|syslog|off [json]");
        if (n == 3) {
            if (strcmp(a[2], "json"))
                return fail(err, errlen, "access_log: unknown option '%.64s'", a[2]);
            c->access_log_json = true;
        }
        if (!strcmp(val, "off"))
            c->access_log[0] = '\0';
        else if (!path_arg(val, c->access_log, k, err, errlen))
            return false;
    } else if (!strcmp(k, "pid_file")) {
        return path_arg(val, c->pid_file, k, err, errlen);
    } else if (!strcmp(k, "list")) {
        if (n != 3 && !(n == 5 && !strcmp(a[3], "format"))) {
            return fail(err, errlen, "list: expected NAME PATH [format auto|hosts|plain|filter]");
        }
        if (c->n_lists == CFG_MAX_LISTS)
            return fail(err, errlen, "more than %d lists", CFG_MAX_LISTS);
        list_cfg *l = &c->lists[c->n_lists];
        memset(l, 0, sizeof *l);
        if (strlen(a[1]) >= sizeof l->name ||
            strspn(a[1], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-") != strlen(a[1]))
            return fail(err, errlen, "list name '%.64s': 1-31 characters of A-Z a-z 0-9 _ -", a[1]);
        for (uint32_t i = 0; i < c->n_lists; i++)
            if (!strcmp(c->lists[i].name, a[1]))
                return fail(err, errlen, "list '%.64s' defined twice", a[1]);
        enum hs_format f = HSF_AUTO;
        if (n == 5 && !hostset_parse_format(a[4], &f)) {
            return fail(err, errlen, "list format '%.64s': expected auto, hosts, plain or filter", a[4]);
        }
        src_url u;
        char e[160];
        if (!src_url_parse(a[2], &u, e, sizeof e))
            return fail(err, errlen, "list %.31s '%.64s': %s", a[1], shown(a[2]), e);
        str_copy(l->name, a[1]);
        l->format = (uint8_t)f;
        if (!path_arg(a[2], l->path, k, err, errlen))
            return false;
        c->n_lists++;
    } else if (!strcmp(k, "source_interval") || !strcmp(k, "source_timeout")) {
        bool iv = k[7] == 'i';
        if (!parse_duration_ms(val, &v) || v < (iv ? 1000 : 100) || v > (iv ? 86400000 : 60000))
            return fail(err, errlen, "%s: expected a duration from %s", k, iv ? "1s to 1d" : "100ms to 60s");
        if (iv) c->source_interval_ms = v;
        else c->source_timeout_ms = v;
    } else if (!strcmp(k, "classifier")) {
        /* bounded by the system's sun_path (104 bytes on FreeBSD and OpenBSD, 108 on Linux), not by the field */
        if (val[0] != '/' || strlen(val) >= sizeof(struct sockaddr_un){ 0 }.sun_path)
            return fail(err, errlen, "classifier: expected the absolute path of a unix socket (at most %zu bytes)",
                        sizeof(struct sockaddr_un){ 0 }.sun_path - 1);
        str_copy(c->classifier, val);
    } else if (!strcmp(k, "classifier_timeout") || !strcmp(k, "classifier_ttl")) {
        bool to = k[11] == 't' && k[12] == 'i';
        if (!parse_duration_ms(val, &v) || (to ? (v < 10 || v > 10000) : v > 86400000))
            return fail(err, errlen, "%s: expected a duration from %s", k, to ? "10ms to 10s" : "0 to 1d");
        if (to) c->classifier_timeout_ms = v;
        else c->classifier_ttl_ms = v;
    } else if (!strcmp(k, "proxy_users") || !strcmp(k, "proxy_user_features")) {
        src_url u;
        char e[160];
        if (!src_url_parse(val, &u, e, sizeof e))
            return fail(err, errlen, "%s '%.64s': %s", k, shown(val), e);
        if (u.kind != SRC_FILE && !FEAT_netsrc)
            return fail(err, errlen, "%s '%.64s': this titer was built without netsrc (make FEATURES=...)", k, shown(val));
        return path_arg(val, strcmp(k, "proxy_users") ? c->proxy_user_features : c->proxy_users, k, err, errlen);
    } else if (!strcmp(k, "proxy_role")) {
        if (n != 3 || strlen(val) >= PX_ROLE_NAME_MAX || !http_via_name_ok(val))
            return fail(err, errlen, "proxy_role: expected a 1-31 character name and a feature list");
        if (c->n_proxy_roles == CFG_MAX_PROXY_ROLES)
            return fail(err, errlen, "proxy_role: at most %d roles", CFG_MAX_PROXY_ROLES);
        for (uint32_t i = 0; i < c->n_proxy_roles; i++)
            if (!strcmp(c->proxy_roles[i].name, val))
                return fail(err, errlen, "proxy_role: a role name is given twice");
        unsigned mask, word;
        bool empty;
        if (!px_features_parse(a[2], &mask, &word, &empty))
            return fail(err, errlen, "proxy_role: unknown feature, word %u%s", word, empty ? " (empty)" : "");
        if (word > 6)
            return fail(err, errlen, "proxy_role: expected at most six features");
        px_role *role = &c->proxy_roles[c->n_proxy_roles++];
        str_copy(role->name, val);
        role->features = mask;
    } else if (!strcmp(k, "open_proxy")) {
        if (strcmp(val, "yes") && strcmp(val, "no"))
            return fail(err, errlen, "open_proxy: expected yes or no");
        c->open_proxy = !strcmp(val, "yes");
    } else if (!strcmp(k, "proxy_name")) {
        if (!http_via_name_ok(val))
            return fail(err, errlen, "proxy_name '%.64s': expected 1-63 letters, digits, '.', '_' or '-'", val);
        str_copy(c->proxy_name, val);
    } else if (!strcmp(k, "proxy_users_max")) {
        if (!parse_uint(val, PX_USERS_LIMIT, &v) || v < 1)
            return fail(err, errlen, "proxy_users_max: expected 1-%d", PX_USERS_LIMIT);
        c->proxy_users_max = (uint32_t)v;
    } else if (!strcmp(k, "account_max")) {
        if (!parse_uint(val, 1000000, &v))
            return fail(err, errlen, "account_max: expected 0-1000000");
        c->account_max = (uint32_t)v;
    } else if (!strcmp(k, "account_interval")) {
        if (!parse_duration_ms(val, &v) || v < 1000 || v > 86400000)
            return fail(err, errlen, "account_interval: expected a duration from 1s to 1d");
        c->account_interval_ms = v;
    } else if (!strcmp(k, "account_clients")) {
        if (strcmp(val, "yes") && strcmp(val, "no"))
            return fail(err, errlen, "account_clients: expected yes or no");
        c->account_clients = !strcmp(val, "yes");
    } else if (!strcmp(k, "access_log_format") || !strcmp(k, "events_format")) {
        char e[256];
        if (!logfmt_parse(a + 1, (size_t)(n - 1), k[0] == 'a' ? &c->access_fmt : &c->events_fmt, e, sizeof e))
            return fail(err, errlen, "%s: %s", k, e);
    } else if (!strcmp(k, "log_user")) {
        if (!strcmp(val, "full"))
            c->log_user = LU_FULL;
        else if (!strcmp(val, "hash"))
            c->log_user = LU_HASH;
        else if (!strcmp(val, "none"))
            c->log_user = LU_NONE;
        else
            return fail(err, errlen, "log_user: expected full, hash or none");
    } else if (!strcmp(k, "client_address")) {
        if (n >= 2 && !strcmp(a[1], "full") && n == 2) {
            c->client_address = CA_FULL;
        } else if (n >= 2 && !strcmp(a[1], "truncate") && n <= 4) {
            uint64_t v6 = 48;
            if ((n > 2 && (!parse_uint(a[2], 32, &v) || v == 0)) || (n > 3 && (!parse_uint(a[3], 128, &v6) || v6 == 0)))
                return fail(err, errlen, "client_address truncate: expected IPv4 bits 1-32 and IPv6 bits 1-128");
            c->client_address = CA_TRUNCATE;
            c->client_v4_bits = n > 2 ? (uint8_t)v : 24;
            c->client_v6_bits = (uint8_t)v6;
        } else if (n >= 2 && !strcmp(a[1], "hash") && n <= 3) {
            c->client_address = CA_HASH;
            c->client_key[0] = '\0';
            if (n == 3)
                return path_arg(a[2], c->client_key, k, err, errlen);
        } else {
            return fail(err, errlen, "client_address: expected full, truncate [V4BITS [V6BITS]] or hash [KEYFILE]");
        }
    } else if (!strcmp(k, "account_redis")) {
        src_url u;
        char e[160];
        if (!src_url_parse(val, &u, e, sizeof e) || u.kind != SRC_REDIS)
            return fail(err, errlen, "account_redis '%.64s': %s", shown(val),
                        u.kind == SRC_REDIS ? e : "expected redis://[[USER]:PASSWORD@]HOST[:PORT][/DB]/PREFIX");
        return path_arg(val, c->account_redis, k, err, errlen);
    } else if (!strcmp(k, "events")) {
        src_url u;
        char e[160] = "expected redis://.../CHANNEL, unix:/PATH or http://HOST[:PORT]/PATH";
        bool ok = false;
        if (!strncmp(val, "redis://", 8))
            ok = src_url_parse(val, &u, e, sizeof e);
        else if (!strncmp(val, "http://", 7))
            ok = http_url_parse(val, &u, e, sizeof e);
        else if (!strncmp(val, "unix:/", 6) && !(ok = strlen(val + 5) < sizeof(struct sockaddr_un){ 0 }.sun_path))
            snprintf(e, sizeof e, "unix socket path longer than %zu bytes", sizeof(struct sockaddr_un){ 0 }.sun_path - 1);
        if (!ok)
            return fail(err, errlen, "events '%.64s': %s", shown(val), e);
        if (c->n_events == CFG_MAX_EVENTS)
            return fail(err, errlen, "more than %d events lines", CFG_MAX_EVENTS);
        return path_arg(val, c->events[c->n_events++], k, err, errlen);
    } else if (!strcmp(k, "redis_channel")) {
        if (!strcmp(val, "off"))
            c->redis_channel[0] = '\0';
        else if (strlen(val) >= sizeof c->redis_channel)
            return fail(err, errlen, "redis_channel: at most %zu characters", sizeof c->redis_channel - 1);
        else
            str_copy(c->redis_channel, val);
    } else if (!strcmp(k, "health_check")) {
        if (!strcmp(val, "off")) c->health_check = HC_OFF;
        else if (!strcmp(val, "tcp")) c->health_check = HC_TCP;
        else if (!strcmp(val, "tls")) c->health_check = HC_TLS;
        else return fail(err, errlen, "health_check: expected off, tcp or tls");
    } else if (!strcmp(k, "health_interval") || !strcmp(k, "health_timeout")) {
        if (!parse_duration_ms(val, &v) || v < 100 || v > 3600000)
            return fail(err, errlen, "%s: expected a duration from 100ms to 1h", k);
        if (k[7] == 'i') c->health_interval_ms = v;
        else c->health_timeout_ms = v;
    } else if (!strcmp(k, "health_rise") || !strcmp(k, "health_fall")) {
        if (!parse_uint(val, 100, &v) || v == 0)
            return fail(err, errlen, "%s: expected 1-100", k);
        if (k[7] == 'r') c->health_rise = (uint32_t)v;
        else c->health_fall = (uint32_t)v;
    } else {
        return fail(err, errlen, "unknown directive '%.64s'", k);
    }
    return true;
}

/* the next word of the line [q, e) as config_parse splits it ('#' at a word's start ends the line); NULL at its end */
static const char *line_word(const char *q, const char *e, const char **w, size_t *wl)
{
    while (q < e && (*q == ' ' || *q == '\t' || *q == '\r'))
        q++;
    if (q == e || *q == '#')
        return NULL;
    *w = q;
    while (q < e && *q != ' ' && *q != '\t' && *q != '\r')
        q++;
    *wl = (size_t)(q - *w);
    return q;
}

static bool system_word(const char *w, size_t n)
{
    return (n == 8 && !memcmp(w, "firewall", 8)) || (n > 9 && !memcmp(w, "firewall_", 9)) ||
           (n == 10 && !memcmp(w, "forwarding", 10));
}

/* the next line from *pp on whose first word is a directive of titer system apply: [*ls, *le); false at the end */
static bool next_line_of(const char **pp, const char **ls, const char **le, bool (*word)(const char *, size_t));

static bool next_system_line(const char **pp, const char **ls, const char **le)
{
    return next_line_of(pp, ls, le, system_word);
}

static bool next_line_of(const char **pp, const char **ls, const char **le, bool (*word)(const char *, size_t))
{
    for (const char *p = *pp; *p;) {
        const char *nl = strchr(p, '\n');
        const char *e = nl ? nl : p + strlen(p);
        const char *w;
        size_t wl;
        const char *s = p;
        p = nl ? nl + 1 : e;
        if (line_word(s, e, &w, &wl) && word(w, wl)) {
            *pp = p;
            *ls = s;
            *le = e;
            return true;
        }
    }
    return false;
}

bool config_has_system_directive(const char *text)
{
    const char *p = text, *ls, *le;
    return next_system_line(&p, &ls, &le);
}

static bool no_system_changes;

void config_disable_system_changes(void)
{
    no_system_changes = true;
}

bool config_parse(const char *text, const char *origin, config *c, char *err, size_t errlen)
{
    char line[CFG_LINE_MAX];
    uint32_t lineno = 0;
    uint64_t seen[2] = { 0, 0 };
    config_defaults(c);
    for (const char *p = text; *p;) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        lineno++;
        if (len >= sizeof line)
            return fail(err, errlen, "%s:%u: line longer than %zu bytes", origin, lineno, sizeof line - 1);
        memcpy(line, p, len);
        line[len] = '\0';
        p = nl ? nl + 1 : p + len;
        char *a[CFG_WORDS_MAX];
        int n = 0;
        for (char *q = line;;) {
            while (*q == ' ' || *q == '\t' || *q == '\r')
                q++;
            if (!*q || *q == '#')
                break;
            if (n == CFG_WORDS_MAX)
                return fail(err, errlen, "%s:%u: too many words", origin, lineno);
            a[n++] = q;
            while (*q && *q != ' ' && *q != '\t' && *q != '\r')
                q++;
            if (*q)
                *q++ = '\0';
        }
        if (n == 0)
            continue;
        int utf8_from = n;              /* the first word that may hold UTF-8 (none: n) */
        for (int i = 0; i < n; i++)
            for (const char *ch = a[i]; *ch; ch++)
                if ((unsigned char)*ch < 0x21 || ((unsigned char)*ch > 0x7e && !(i >= utf8_from && (unsigned char)*ch >= 0x80)))
                    return fail(err, errlen, "%s:%u: non-printable or non-ASCII byte", origin, lineno);
        char msg[300];
        if (!directive(a, n, c, seen, msg, sizeof msg))
            return fail(err, errlen, "%s:%u: %s", origin, lineno, msg);
        for (int i = 1; i < n; i++) {               /* the password files, read once the whole file is read */
            char pf[CFG_PATH_MAX];
            uint32_t k = 0;
            if (!src_url_pwfile(a[i], pf))
                continue;
            while (k < c->n_pwfiles && strcmp(c->pwfiles[k], pf))
                k++;
            if (k == c->n_pwfiles && c->n_pwfiles == CFG_MAX_PWFILES)
                return fail(err, errlen, "%s:%u: more than %d password files", origin, lineno, CFG_MAX_PWFILES);
            if (k == c->n_pwfiles)
                str_copy(c->pwfiles[c->n_pwfiles++], pf);
            char key[CFG_PWKEY_MAX];
            unsigned kf;
            int kr = src_url_pwkey(a[i], key, &kf);
            if (kr < 0)
                return fail(err, errlen, "%s:%u: a Redis URL with password_file whose server, user and file are not "
                            "read whole: refused", origin, lineno);
            if (kr == 0)
                continue;
            c->pw_tls |= (kf & FETCH_PWKEY_TLS) != 0;
            c->pw_names |= (kf & FETCH_PWKEY_NAME) != 0;
            for (k = 0; k < c->n_pwkeys && strcmp(c->pwkeys[k], key);)
                k++;
            if (k == c->n_pwkeys && c->n_pwkeys == CFG_MAX_PWKEYS)
                return fail(err, errlen, "%s:%u: more than %d Redis URLs with password_file that differ in server, "
                            "user or file", origin, lineno, CFG_MAX_PWKEYS);
            if (k == c->n_pwkeys)
                str_copy(c->pwkeys[c->n_pwkeys++], key);
        }
        if (no_system_changes && (c->firewall || c->forwarding))
            return fail(err, errlen, "%s:%u: firewall and forwarding cannot be enabled with --no-system-changes",
                        origin, lineno);
    }
    if (c->n_listeners == 0)
        return fail(err, errlen, "%s: no 'listen' directive", origin);
    if (c->health_timeout_ms > c->health_interval_ms)
        return fail(err, errlen, "%s: health_timeout is longer than health_interval", origin);
    /* a protocol bypassed as a whole (firewall_bypass gre, proto/N) only means something under deny strict, which
     * refuses it: deny and allow pass it without an entry (checked with or without firewall yes) */
    for (uint32_t i = 0; i < c->n_fw_bypass; i++) {
        uint8_t pr = c->fw_bypass[i].proto;
        if (pr != IPPROTO_TCP && pr != IPPROTO_UDP && !(c->fw_forward_deny && c->fw_forward_strict)) {
            const char *nm = fw_proto_name(pr);
            char num[16];
            snprintf(num, sizeof num, "proto/%u", pr);
            return fail(err, errlen, "%s: firewall_bypass %s: only firewall_forward deny strict refuses protocols "
                        "other than TCP and UDP (deny and allow pass them without an entry)", origin, nm ? nm : num);
        }
    }
    /* an explicit proxy that anyone on the internet could use without a login is almost always a
     * mistake: only on loopback or a private network, unless asked for */
    for (uint32_t i = 0; i < c->n_listeners && !c->proxy_users[0] && !c->open_proxy; i++)
        if ((c->listeners[i].mode == LM_PROXY || c->listeners[i].mode == LM_SOCKS) && !addr_is_private(&c->listeners[i].addr))
            return fail(err, errlen, "%s: a proxy or socks listener on a public address (or all addresses) without "
                        "proxy_users would be an open proxy; set proxy_users, or 'open_proxy yes'", origin);
    /* the same for an sni listener, which connects to any name a client sends (it has no login) */
    for (uint32_t i = 0; i < c->n_listeners && !c->open_proxy; i++)
        if (c->listeners[i].mode == LM_SNI && !addr_is_private(&c->listeners[i].addr))
            return fail(err, errlen, "%s: an sni listener on a public address (or all addresses) would be an open "
                        "proxy to any host; listen on a private address, or set 'open_proxy yes'", origin);
    /* and for a dns listener: an open resolver answers anyone, and is used to flood others with answers */
    for (uint32_t i = 0; i < c->n_listeners && !c->open_proxy; i++)
        if (c->listeners[i].mode == LM_DNS && !addr_is_private(&c->listeners[i].addr))
            return fail(err, errlen, "%s: a dns listener on a public address (or all addresses) would be an open "
                        "resolver; listen on a private address, or set 'open_proxy yes'", origin);
    return true;
}

/* titer's own dns listener at u: one at its address and port, or at all addresses and one of this machine's */
static bool own_dns(const config *c, const struct sockaddr_storage *u)
{
    for (uint32_t i = 0; i < c->n_listeners; i++) {
        const listener_cfg *l = &c->listeners[i];
        if (l->mode != LM_DNS)
            continue;
        if (sockaddr_same(&l->addr, u))
            return true;
        uint8_t a[16];
        sockaddr_to16(&l->addr, a);
        static const uint8_t zero6[16], zero4[16] = { [10] = 0xff, [11] = 0xff };
        bool wild = !memcmp(a, zero6, 16) || !memcmp(a, zero4, 16);
        /* sin_port and sin6_port are at the same offset */
        bool same_port = ((const struct sockaddr_in *)&l->addr)->sin_port == ((const struct sockaddr_in *)u)->sin_port;
        if (wild && same_port && addr_is_local(u))
            return true;
    }
    return false;
}

static bool on_port_here(const struct sockaddr_storage *own, const struct sockaddr_storage *dst)
{
    /* sin_port and sin6_port are at the same offset */
    return own->ss_family && ((const struct sockaddr_in *)own)->sin_port == ((const struct sockaddr_in *)dst)->sin_port &&
           addr_is_local(dst);
}

void config_keepalive(int fd, int fam, const config *c)
{
    if ((fam != AF_INET && fam != AF_INET6) || !c->keepalive_cnt)
        return;                                 /* off: the kernel's defaults, as before keepalive existed */
    int on = 1, idle = (int)c->keepalive_idle_s, intvl = (int)c->keepalive_intvl_s, cnt = (int)c->keepalive_cnt;
    /* no TCP_USER_TIMEOUT: since Linux 5.11 it also ends a connection whose receiver keeps its window closed
     * (a client that stopped reading) although it answers the window probes, so a paused download was cut
     *. A peer that is gone while data waits for it is noticed by the relay (ka_check in
     * src/proxy.c) from the socket's TCP_INFO. */
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
#ifdef TCP_KEEPIDLE
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof intvl);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof cnt);
#else
    /* OpenBSD: no per-socket times; the system's sysctl net.inet.tcp.keepidle and keepintvl hold */
    (void)idle, (void)intvl, (void)cnt;
#endif
}

const char *config_own_socket(const config *c, const struct sockaddr_storage *dst, bool udp)
{
    if (!c || (dst->ss_family != AF_INET && dst->ss_family != AF_INET6))
        return NULL;
    struct sockaddr_storage d = *dst;   /* IPv4-mapped as IPv4: the same socket answers both spellings */
    const struct sockaddr_in6 *d6 = (const struct sockaddr_in6 *)dst;
    if (dst->ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&d6->sin6_addr)) {
        struct sockaddr_in *d4 = (struct sockaddr_in *)&d;
        memset(&d, 0, sizeof d);
        d4->sin_family = AF_INET;
        d4->sin_port = d6->sin6_port;
        memcpy(&d4->sin_addr, d6->sin6_addr.s6_addr + 12, 4);
    }
    for (uint32_t i = 0; i < c->n_listeners; i++) {
        const listener_cfg *l = &c->listeners[i];
        /* quic listeners have a UDP socket only, dns listeners both, the others a TCP socket */
        bool has = udp ? l->mode == LM_DNS || l->mode == LM_QUIC : l->mode != LM_QUIC;
        if (has && on_port_here(&l->addr, &d))
            return "listener";
    }
    if (!udp && c->has_admin && on_port_here(&c->admin, &d))
        return "admin endpoint";
    return NULL;
}

bool config_dns_upstreams(config *c, const char *origin, const char *resolv_conf, char *err, size_t errlen)
{
    bool dns = false;
    for (uint32_t i = 0; i < c->n_listeners; i++)
        dns |= c->listeners[i].mode == LM_DNS;
    if (!dns)
        return true;
    char a[64];
    if (c->dns_upstream_set) {
        for (uint32_t i = 0; i < c->n_dns_upstream; i++)
            if (own_dns(c, &c->dns_upstream[i])) {
                sockaddr_format(&c->dns_upstream[i], a, sizeof a);
                return fail(err, errlen, "%s: dns_upstream %s is titer's own dns listener: queries would loop", origin, a);
            }
        return true;
    }
    /* the servers of resolv.conf, but not titer itself (a machine whose resolv.conf names titer); read
     * anew when called again with other listeners */
    c->n_dns_upstream = 0;
    char why[300];
    char *text = read_text_file(resolv_conf, 1u << 20, why, sizeof why);
    if (!text)
        return fail(err, errlen, "%s: dns listener without dns_upstream: %s", origin, why);
    for (char *save = NULL, *line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char *w[3] = { NULL, NULL, NULL }, *s2 = NULL;
        int n = 0;
        for (char *t = strtok_r(line, " \t\r", &s2); t && n < 3; t = strtok_r(NULL, " \t\r", &s2))
            w[n++] = t;
        if (n < 2 || strcmp(w[0], "nameserver") || c->n_dns_upstream == CFG_MAX_DNS_UPSTREAMS)
            continue;
        char *pct = strchr(w[1], '%');         /* fe80::1%eth0: a link-local address on that interface */
        if (pct)
            *pct++ = '\0';
        struct sockaddr_storage *u = &c->dns_upstream[c->n_dns_upstream];
        socklen_t sl;
        if (!parse_ip(w[1], u, &sl) || (pct && (u->ss_family != AF_INET6 ||
                                                !(((struct sockaddr_in6 *)u)->sin6_scope_id = if_nametoindex(pct)))))
            continue;
        set_port(u, 53);
        if (!own_dns(c, u))
            c->n_dns_upstream++;
    }
    free(text);
    if (!c->n_dns_upstream)
        return fail(err, errlen, "%s: dns listener without dns_upstream, and %s names no DNS server other than "
                    "titer itself; set dns_upstream", origin, resolv_conf);
    return true;
}

bool config_load(const char *path, config *c, char *err, size_t errlen)
{
    char *text = read_text_file(path, 1u << 20, err, errlen);
    if (!text)
        return false;
    bool ok = config_load_text(text, path, c, err, errlen);
    free(text);
    return ok;
}

bool config_load_text(const char *text, const char *path, config *c, char *err, size_t errlen)
{
    if (!config_parse(text, path, c, err, errlen))
        return false;
    /* every relative file path is relative to the directory of the configuration file */
    const char *slash = strrchr(path, '/');
    if (slash) {
        size_t dl = (size_t)(slash - path) + 1;
        char *other[] = { c->proxy_users, c->proxy_user_features, c->access_log, c->pid_file, c->admin_unix,
                          c->client_key, c->admin_users, c->deny_page, c->error_page, c->auth_page,
                          c->limit_page };
        size_t n_other = sizeof other / sizeof other[0];
        for (uint32_t i = 0; i < c->n_rule_files + c->n_lists + n_other; i++) {
            char *rf = i < c->n_rule_files ? c->rule_files[i] : i < c->n_rule_files + c->n_lists ?
                       c->lists[i - c->n_rule_files].path : other[i - c->n_rule_files - c->n_lists];
            bool log = rf == c->access_log;
            if (!rf[0] || rf[0] == '/' || strstr(rf, "://") || (log && (!strcmp(rf, "syslog") || !strncmp(rf, "unix:", 5))))
                continue;                       /* unset, absolute, a URL, syslog or a unix socket */
            if (dl + strlen(rf) >= CFG_PATH_MAX)
                return fail(err, errlen, "%s: path '%.64s' too long after joining", path, rf);
            memmove(rf + dl, rf, strlen(rf) + 1);
            memcpy(rf, path, dl);
        }
    }
    /* a unix socket path, joined or not: what -t accepts is the socket titer opens */
    if (strlen(c->admin_unix) >= sizeof(struct sockaddr_un){ 0 }.sun_path)
        return fail(err, errlen, "%s: admin_socket: a unix socket path has at most %zu bytes, %zu after joining the "
                    "directory of the configuration file", path, sizeof(struct sockaddr_un){ 0 }.sun_path - 1,
                    strlen(c->admin_unix));
    if (FEAT_dns && !config_dns_upstreams(c, path, "/etc/resolv.conf", err, errlen))
        return false;
    /* the passwords of the redis URLs: read at every reading (the start, -t, a reload), as the other files */
    if (c->n_pwfiles && !fetch_pwfiles_load((const char (*)[CFG_PATH_MAX])c->pwfiles, c->n_pwfiles, priv_uid(c), err,
                                            errlen))
        return false;
    /* how their host names are looked up: not through titer's own dns listener (dns_upstream as read from disk) */
    fetch_resolver_plan(c, true);
    if (FEAT_explicit && c->proxy_user_features[0] && !c->proxy_users[0])
        return fail(err, errlen, "%s: proxy_user_features without proxy_users", path);
    if (FEAT_explicit && c->n_proxy_roles && !c->proxy_user_features[0])
        return fail(err, errlen, "%s: proxy_role without proxy_user_features", path);
    /* files read now, so that titer -t finds their mistakes; a network source is fetched by
     * sources_users (titer -t, the start, every reload) */
    if (FEAT_explicit && c->proxy_users[0] && !strstr(c->proxy_users, "://")) {
        px_users *u = px_users_load(c->proxy_users, c->proxy_users_max, err, errlen);
        if (!u)
            return false;
        char *t = c->proxy_user_features[0] && !strstr(c->proxy_user_features, "://") ?
                  read_text_file(c->proxy_user_features, (size_t)1 << 20, err, errlen) : NULL;
        bool ok = !c->proxy_user_features[0] || strstr(c->proxy_user_features, "://") ||
                  (t && px_users_features(u, t, c->proxy_user_features, c->proxy_roles, c->n_proxy_roles, err, errlen));
        free(t);
        px_users_free(u);
        if (!ok)
            return false;
    }
    if (FEAT_admin && c->admin_users[0]) {
        if (!c->has_admin)
            return fail(err, errlen, "%s: admin_users without admin: no HTTP endpoint to log in to", path);
        px_users *u = px_users_load(c->admin_users, PX_USERS_MAX, err, errlen);
        if (!u)
            return false;
        px_users_free(u);
    }
    if (c->deny_page[0]) {                          /* read now, so that titer -t finds its mistakes */
        denypage *dp = dp_load(c->deny_page, priv_uid(c), err, errlen);
        if (!dp)
            return false;
        dp_free(dp);
    }
    const char *const pk[] = { "error_page", "auth_page", "limit_page" };
    const char *const pv[] = { c->error_page, c->auth_page, c->limit_page };
    for (size_t i = 0; i < sizeof pk / sizeof pk[0]; i++) {     /* the same */
        if (!pv[i][0])
            continue;
        denypage *dp = dp_load_as(pk[i], pv[i], priv_uid(c), err, errlen);
        if (!dp)
            return false;
        dp_free(dp);
    }
    /* the firewall titer system apply would load: its mistakes found by titer -t already */
    if (FEAT_firewall && !sys_config_check(c, path, err, errlen))
        return false;
    return true;
}

bool listener_v4_twin(const listener_cfg *l, listener_cfg *v4)
{
#ifdef __OpenBSD__
    return listener_v4_split(l, v4);
#else
    (void)l;
    (void)v4;
    return false;
#endif
}

bool config_divert_warning(const config *c, uint32_t i, char *out, size_t outlen)
{
#ifdef __OpenBSD__
    /* pf's divert-to delivers a connection to the socket bound to the address the rule names; one bound to any
     * address does not get it, and pf answers the client with a reset (pf.conf(5) divert-to) */
    const listener_cfg *l = &c->listeners[i];
    if (l->mode != LM_TRANSPARENT && l->mode != LM_TPROXY)
        return false;
    bool any = l->addr.ss_family == AF_INET
        ? ((const struct sockaddr_in *)&l->addr)->sin_addr.s_addr == htonl(INADDR_ANY)
        : IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *)&l->addr)->sin6_addr);
    if (!any)
        return false;
    char a[64];
    sockaddr_format(&l->addr, a, sizeof a);
    snprintf(out, outlen, "listener %s (%s %s) is on any address: pf's divert-to reaches only a socket bound to the "
             "address the rule names, so no connection diverted to it arrives; listen on that address (127.0.0.1, ::1 "
             "or an address of this machine)", l->name[0] ? l->name : a, l->mode == LM_TPROXY ? "tproxy" : "transparent",
             a);
    return true;
#else
    (void)c, (void)i, (void)out, (void)outlen;
    return false;
#endif
}

bool config_inthost_warning(const config *c, unsigned k, char *out, size_t outlen)
{
    unsigned n = 0;
    if (inthost_name_warning("pages_host", c->pages_host, out, outlen) && n++ == k)
        return true;
    bool named = c->pages_host[0] != 0;
    if (!named)
        return false;
    bool dns = false, port80 = false;
    for (uint32_t i = 0; i < c->n_listeners; i++) {
        const listener_cfg *l = &c->listeners[i];
        unsigned port = l->addr.ss_family == AF_INET ? ntohs(((const struct sockaddr_in *)&l->addr)->sin_port)
                                                     : ntohs(((const struct sockaddr_in6 *)&l->addr)->sin6_port);
        if ((l->mode == LM_SNI || l->mode == LM_TRANSPARENT || l->mode == LM_TPROXY) && port == 80)
            port80 = true;
        if (l->mode != LM_DNS)
            continue;
        dns = true;
        if (!l->n_answer4 && !l->n_answer6 && !inthost_addr_ok(&l->addr) && (l->addr.ss_family == AF_INET
            ? ((const struct sockaddr_in *)&l->addr)->sin_addr.s_addr != htonl(INADDR_ANY)
            : !IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *)&l->addr)->sin6_addr)) && n++ == k) {
            char a[64];
            sockaddr_format(&l->addr, a, sizeof a);
            snprintf(out, outlen, "dns listener %s is on a loopback or link-local address without answer=: its answers for "
                     "the router's own names are empty (answer= gives the address clients reach titer on)",
                     l->name[0] ? l->name : a);
            return true;
        }
    }
    if (dns && !port80 && n++ == k) {
        snprintf(out, outlen, "the dns listeners answer the router's own names with titer's address, but no sni, "
                 "transparent or tproxy listener takes port 80 there: the pages would not open (listen ADDRESS:80 sni)");
        return true;
    }
    return false;
}

bool listener_v4_split(const listener_cfg *l, listener_cfg *v4)
{
#if defined(__OpenBSD__) || defined(__FreeBSD__)
    if (!l->dual_stack || l->addr.ss_family != AF_INET6)
        return false;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = ((const struct sockaddr_in6 *)&l->addr)->sin6_port,
                             .sin_addr.s_addr = htonl(INADDR_ANY) };
    *v4 = *l;
    memset(&v4->addr, 0, sizeof v4->addr);
    memcpy(&v4->addr, &a, sizeof a);
    v4->addr_len = sizeof a;
    v4->dual_stack = false;
    return true;
#else
    (void)l;
    (void)v4;
    return false;
#endif
}
