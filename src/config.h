/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Main configuration file (titer.conf(5)): one directive per line, "key value...",
 * '#' starts a comment. Unknown keys, repeated single-value keys and bad values are
 * errors reported with file and line.
 */
#ifndef TITER_CONFIG_H
#define TITER_CONFIG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "logfmt.h"
#include "users.h"

#define CFG_MAX_LISTENERS 32
#define CFG_MAX_RULE_FILES 16
#define CFG_MAX_LISTS 64
#define CFG_MAX_PROXY_ROLES 64
#define CFG_MAX_EVENTS 4
#define CFG_MAX_DNS_UPSTREAMS 4
#define CFG_MAX_ANSWERS 4           /* addresses of each family in a dns listener's answer= */
#define CFG_PATH_MAX 256
#define CFG_MAX_PWFILES 16         /* the files of password_file= of the redis URLs */
#define CFG_MAX_PWKEYS 64          /* the servers, users and files of the redis URLs with password_file= */
#define CFG_PWKEY_MAX 640          /* "redis[s]://USER@HOST:PORT?password_file=PATH" */
#define CFG_FILE_MAX (256u << 20)      /* largest file read: 256 MiB */
#define CFG_MAX_FW_IFACES 16           /* firewall_interfaces */
#define CFG_MAX_FW_TRUST 8
#define DRAIN_TIMEOUT_DEFAULT 30000u   /* drain_timeout when titer.conf has none (ms): an old process after an upgrade exits */
#define CFG_MAX_FW_PORTS 32            /* firewall_ports, firewall_quic_ports */
#define CFG_MAX_FW_BYPASS 32           /* firewall_bypass */
#define FW_NFLOG_GROUP 29801           /* the NFLOG group of the drops of firewall_forward deny */

/* an entry of firewall_bypass: IPPROTO_TCP or IPPROTO_UDP with the ports lo-hi, or another IP protocol (any but ICMP
 * and ICMPv6, which always pass) as a whole, lo and hi 0: what firewall_forward deny strict refuses */
typedef struct { uint8_t proto; uint16_t lo, hi; } fw_bypass_t;
/* the name of IP protocol p (tcp, gre, ipv6-icmp, ...) or NULL; the number of a name (6in4: 41, icmpv6: 58) or -1 */
const char *fw_proto_name(uint8_t p);
int fw_proto_lookup(const char *name);

enum listen_mode { LM_TRANSPARENT, LM_TPROXY, LM_REVERSE, LM_PROXY, LM_SOCKS, LM_SNI, LM_DNS, LM_QUIC };
enum log_level { LOG_ERROR, LOG_WARN, LOG_INFO, LOG_DEBUG };
enum health_mode { HC_OFF, HC_TCP, HC_TLS };
enum client_mode { CA_FULL, CA_TRUNCATE, CA_HASH };
enum log_user_mode { LU_FULL, LU_HASH, LU_NONE };
enum seccomp_mode { SC_YES, SC_NO, SC_LOG };

typedef struct {
    struct sockaddr_storage addr;
    socklen_t addr_len;
    uint8_t   mode;                 /* enum listen_mode */
    char      name[32];             /* "" if not given */
    bool      proxy_protocol;       /* expect a PROXY v1/v2 header from the client side */
    uint32_t  backlog;
    bool      dual_stack;           /* "*:PORT": IPv4 and IPv6 on one socket */
    bool      keep_client_ip;       /* tproxy, quic: connect from the client's own address */
    bool      handover;             /* transparent, tproxy: the kernel carries what titer approved (src/handover.h) */
    bool      elite;                /* rewritten HTTP request heads carry no Via and no client trace */
    uint8_t   n_answer4, n_answer6; /* dns: answer=IP,...; none = the address the query came to */
    struct in_addr  answer4[CFG_MAX_ANSWERS];
    struct in6_addr answer6[CFG_MAX_ANSWERS];
    uint32_t  ttl;                  /* dns: the TTL of titer's own answers, in seconds */
    bool      deny_titer;           /* dns: deny_answer=titer: denied names get titer's address, not 0.0.0.0 and :: */
} listener_cfg;

typedef struct {
    char      name[32];
    char      path[CFG_PATH_MAX];   /* a file, or a directory: every regular file in it */
    uint8_t   format;               /* enum hs_format */
} list_cfg;

typedef struct {
    char      user[33];             /* "" = keep the starting user */
    uint8_t   seccomp;              /* enum seccomp_mode */
    bool      landlock;             /* file system rules (landlock yes, the default) */
    uint32_t  workers;              /* 0 = one per CPU */
    uint32_t  max_connections;
    uint32_t  max_connections_per_client;   /* 0 = unlimited */
    uint64_t  hello_timeout_ms, connect_timeout_ms, idle_timeout_ms;
    /* TCP keepalive of client and upstream TCP sockets (keepalive): seconds idle, between probes, probes;
     * keepalive_cnt 0 = off */
    uint32_t  keepalive_idle_s, keepalive_intvl_s, keepalive_cnt;
    uint64_t  upgrade_timeout_ms;   /* a binary upgrade: how long the new process may take to start */
    uint64_t  drain_timeout_ms;     /* a drain (also the old process after an upgrade); 0 = no limit */
    bool      drain_timeout_set;    /* drain_timeout written in titer.conf, not the default */
    uint32_t  hello_max;            /* bytes buffered while waiting for the hello */
    char      deny_page[CFG_PATH_MAX]; /* the template of the page denied HTTP requests get ("" the built-in) */
    char      error_page[CFG_PATH_MAX];   /* the template of the page of failed HTTP requests ("" the built-in) */
    char      auth_page[CFG_PATH_MAX];    /* the template of the 407 of a proxy login asked for ("" the built-in) */
    char      limit_page[CFG_PATH_MAX];   /* the template of the 429/503 of a connection over a limit ("" built-in) */
    char      pages_host[254];      /* pages_host NAME: the router's own pages (src/pages.c) under this name ("" none) */
    listener_cfg listeners[CFG_MAX_LISTENERS];
    uint32_t  n_listeners;
    bool      has_admin;
    struct sockaddr_storage admin;
    socklen_t admin_len;
    char      admin_unix[CFG_PATH_MAX];      /* admin socket path for titerctl */
    char      admin_users[CFG_PATH_MAX];     /* "user:password" lines for the admin endpoint; "" = no login */
    bool      admin_no_login;                /* 'admin_users none': no login, and no warning about it */
    char      rule_files[CFG_MAX_RULE_FILES][CFG_PATH_MAX];
    uint32_t  n_rule_files;
    list_cfg  lists[CFG_MAX_LISTS];
    uint32_t  n_lists;
    uint8_t   default_verdict;      /* enum verdict */
    uint8_t   log_level;
    bool      error_syslog;                  /* error_log syslog: titer's own messages to syslog */
    char      access_log[CFG_PATH_MAX];      /* path, "syslog" or "" (off) */
    bool      access_log_json;
    logfmt    access_fmt;           /* access_log_format: the fields of the access log, in order */
    logfmt    events_fmt;           /* events_format: the fields of deny events */
    uint8_t   log_user;             /* enum log_user_mode: how the records name a proxy login */
    char      pid_file[CFG_PATH_MAX];
    uint8_t   health_check;         /* enum health_mode, for upstream lists */
    uint64_t  health_interval_ms, health_timeout_ms;
    uint32_t  health_rise, health_fall;
    uint64_t  source_interval_ms;   /* polling Redis and Riak sources */
    uint64_t  source_timeout_ms;    /* connecting to them, and each read and write */
    char      redis_channel[64];    /* SUBSCRIBE channel that asks for a reload; "" = none */
    char      classifier[108];      /* unix socket of the classifier ('bind classifier'); "" = none */
    uint64_t  classifier_timeout_ms, classifier_ttl_ms;
    uint32_t  account_max;          /* rows per accounting table; 0 = accounting off */
    char      account_redis[CFG_PATH_MAX];   /* redis URL whose key is the prefix of the counters; "" = none */
    uint64_t  account_interval_ms;  /* pushing the counters to account_redis */
    bool      account_clients;      /* the per-client table (account_clients yes, the default) */
    uint8_t   client_address;       /* enum client_mode: how the records name a client */
    uint8_t   client_v4_bits, client_v6_bits;  /* truncate: the prefix kept */
    char      client_key[CFG_PATH_MAX];        /* hash: the key file; "" = a random key per start */
    char      proxy_users[CFG_PATH_MAX];  /* "user:password" lines for proxy listeners (a file, redis:// or
                                             riak://); "" = no login */
    uint32_t  proxy_users_max;      /* the most logins of proxy_users (PX_USERS_MAX by default) */
    char      proxy_user_features[CFG_PATH_MAX];  /* "user:feature,..." lines (a file, redis:// or riak://);
                                                   "" = every login has every feature */
    px_role   proxy_roles[CFG_MAX_PROXY_ROLES];
    uint32_t  n_proxy_roles;
    bool      open_proxy;           /* a proxy listener without login on a public address is allowed */
    char      proxy_name[64];       /* titer's name in Via; "" = a random one per process */
    char      events[CFG_MAX_EVENTS][CFG_PATH_MAX];   /* redis://, unix:/path or http:// */
    uint32_t  n_events;
    struct sockaddr_storage dns_upstream[CFG_MAX_DNS_UPSTREAMS];  /* dns listeners forward to these */
    uint32_t  n_dns_upstream;       /* 0 after reading: the servers of /etc/resolv.conf (config_load) */
    bool      dns_upstream_set;     /* dns_upstream given (not taken from resolv.conf) */
    bool      dns_access_log;       /* a line per query of the dns listeners (dns_access_log yes, the default) */
    /* feature firewall: what titer system apply sets up for the transparent, tproxy and quic listeners (the
     * nftables table inet titer, policy routing, forwarding), recorded in the change journal */
    bool      firewall;             /* firewall yes */
    bool      fw_any_iface;         /* firewall_interfaces any */
    char      fw_ifaces[CFG_MAX_FW_IFACES][16];
    uint32_t  n_fw_ifaces;
    uint16_t  fw_ports[CFG_MAX_FW_PORTS];       /* TCP ports taken (default 80 443) */
    uint32_t  n_fw_ports;
    uint16_t  fw_quic_ports[CFG_MAX_FW_PORTS];  /* UDP ports taken for quic listeners (default 443) */
    uint32_t  n_fw_quic_ports;
    bool      fw_ports_all;         /* firewall_ports all: every TCP port */
    bool      fw_quic_all;          /* firewall_quic_ports all: every UDP port */
    bool      fw_forward_deny;      /* firewall_forward deny: forwarded traffic of the LAN titer did not take dropped */
    bool      fw_forward_strict;    /* firewall_forward deny strict: every IP protocol but ICMP, ICMPv6 dropped too */
    fw_bypass_t fw_bypass[CFG_MAX_FW_BYPASS];   /* firewall_bypass: forwarded past titer, never taken nor dropped */
    uint32_t  n_fw_bypass;
    char      fw_flow[CFG_MAX_FW_IFACES][16];   /* firewall_flowtable: the uplink's interfaces, whose packets of released
                                                * connections go through the kernel's flowtable */
    uint32_t  n_fw_flow;
    char      fw_trust[CFG_MAX_FW_TRUST][32];   /* firewall_flowtable_trust: tables whose flowtables leave titer's alone */
    uint32_t  n_fw_trust;
    uint32_t  fw_mark;              /* the packet mark of TPROXY (default 0x7469) */
    uint32_t  fw_table;             /* the policy routing table of TPROXY (default 29801) */
    uint8_t   forwarding;           /* bit 0: net.ipv4.ip_forward=1, bit 1: net.ipv6.conf.all.forwarding=1 */
    /* the password_file= of every Redis URL, once each; read by config_load (fetch_pwfiles_load) */
    char      pwfiles[CFG_MAX_PWFILES][CFG_PATH_MAX];
    uint32_t  n_pwfiles;
    /* where each password goes: src_url_pwkey of every Redis URL with a password_file, once each (a write of
     * titer.conf from outside names only those the configuration in use or the titer.conf in place has) */
    char      pwkeys[CFG_MAX_PWKEYS][CFG_PWKEY_MAX];
    uint32_t  n_pwkeys;
    bool      pw_tls;               /* one of them over TLS: its password trusts the CAs of the TLS settings */
    bool      pw_names;             /* one of them names its host (resolved when connecting): dns_upstream may answer */
} config;

void config_defaults(config *c);

/* Only configurations without a system network plan are accepted after this is set at startup. */
void config_disable_system_changes(void);

/* Parse configuration text. origin names it in errors ("file:line: ..."). */
bool config_parse(const char *text, const char *origin, config *c, char *err, size_t errlen);

/* Read and parse a file. Relative file paths are resolved against the config file's directory. */
bool config_load(const char *path, config *c, char *err, size_t errlen);
/* The same with the file's text already read. */
bool config_load_text(const char *text, const char *path, config *c, char *err, size_t errlen);

/* The directives titer system apply acts on as root (firewall, firewall_*, forwarding): text sets
 * one (a line whose first word, split as config_parse splits it, is one of them, whatever its
 * value). */
bool config_has_system_directive(const char *text);

/* One of titer's own listening sockets would answer a connection (udp: a datagram) to dst: a
 * listener or the admin endpoint on dst's port, with dst an address of this machine (any
 * spelling: loopback, an interface's address, IPv4-mapped). Returns what it is, or NULL. Proxy,
 * socks, transparent and quic destinations are refused with it: a client would reach titer's own
 * endpoints from titer's address, or make titer connect to itself. */
const char *config_own_socket(const config *c, const struct sockaddr_storage *dst, bool udp);
/* keepalive of c on the TCP socket fd of address family fam (AF_INET or AF_INET6; anything else is left
 * alone): SO_KEEPALIVE with TCP_KEEPIDLE, TCP_KEEPINTVL and TCP_KEEPCNT, so a peer that is gone while the
 * connection is idle ends it with ETIMEDOUT (with data waiting, the relay's ka_check notices it); keepalive off
 * sets nothing. No TCP_USER_TIMEOUT (it would end a receiver that keeps its window closed). A failed
 * setsockopt changes nothing else: the connection goes on without it. */
void config_keepalive(int fd, int fam, const config *c);

/* A dns listener without dns_upstream forwards to the nameserver lines of resolv_conf (at most
 * CFG_MAX_DNS_UPSTREAMS), leaving out titer's own dns listeners; dns_upstream naming one of them
 * is an error. Called by config_load, and again by a reload once it has put back the listeners in
 * use (live_fixed_keep); nothing to do without a dns listener. */
bool config_dns_upstreams(config *c, const char *origin, const char *resolv_conf, char *err, size_t errlen);

/* A "*:PORT" listener on a system whose IPv6 sockets never take IPv4 (OpenBSD has no IPv4-mapped
 * addresses): true, with the listener for its second socket, 0.0.0.0:PORT, in *v4. Elsewhere false: one
 * socket takes both. */
bool listener_v4_twin(const listener_cfg *l, listener_cfg *twin);

/* The same on FreeBSD too, for the dns listeners: their answers go to the client's address unmapped, and FreeBSD
 * sends to no AF_INET address from an IPv6 socket (EAFNOSUPPORT), so an IPv4 client of a dual-stack socket got no
 * answer. The IPv6 socket is then IPv6-only (dns.c). */
bool listener_v4_split(const listener_cfg *l, listener_cfg *twin);
/* OpenBSD: a transparent or tproxy listener on any address (0.0.0.0, ::, *:PORT), which pf's divert-to never
 * reaches; true with the warning in out. False elsewhere. */
bool config_divert_warning(const config *c, uint32_t i, char *out, size_t outlen);
/* firewall yes: a transparent, tproxy or quic listener on a port of 1024 or above, which any local user may bind
 * while titer is down and so receive the connections the firewall redirects; true with the warning in out. */
/* The warnings of the router's own names (titer -t and the start), the k-th of them into out (false: no k-th): a
 * name of the router's own hosts under a suffix reserved by nothing (src/inthost.c), a dns listener bound to a loopback
 * or link-local address without answer= (its answers for those names are empty), and no sni, transparent or tproxy
 * listener on port 80 while a dns listener answers those names (they would lead nowhere). */
bool config_inthost_warning(const config *c, unsigned k, char *out, size_t outlen);

/* Read a whole text file, at most max bytes; NUL bytes are an error. Caller frees. */
char *read_text_file(const char *path, size_t max, char *err, size_t errlen);
/* The same from an open descriptor of a regular file (path only names it in err); fd is closed. */
char *read_text_fd(int fd, const char *path, size_t max, char *err, size_t errlen);

#endif
