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

#define CFG_MAX_LISTENERS 32
#define CFG_MAX_RULE_FILES 16
#define CFG_MAX_LISTS 64
#define CFG_MAX_EVENTS 4
#define CFG_MAX_DNS_UPSTREAMS 4
#define CFG_MAX_ANSWERS 4           /* addresses of each family in a dns listener's answer= */
#define CFG_PATH_MAX 256
#define CFG_FILE_MAX (256u << 20)      /* largest file read: 256 MiB */
#define CFG_MAX_FW_IFACES 16           /* firewall_interfaces */
#define CFG_MAX_FW_PORTS 32            /* firewall_ports, firewall_quic_ports */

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
    uint64_t  upgrade_timeout_ms;   /* a binary upgrade: how long the new process may take to start */
    uint64_t  drain_timeout_ms;     /* a drain (also the old process after an upgrade); 0 = no limit */
    uint32_t  hello_max;            /* bytes buffered while waiting for the hello */
    char      deny_page[CFG_PATH_MAX]; /* the template of the page denied HTTP requests get ("" the built-in) */
    char      error_page[CFG_PATH_MAX];   /* the template of the page of failed HTTP requests ("" the built-in) */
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
    uint32_t  fw_mark;              /* the packet mark of TPROXY (default 0x7469) */
    uint32_t  fw_table;             /* the policy routing table of TPROXY (default 29801) */
    uint8_t   forwarding;           /* bit 0: net.ipv4.ip_forward=1, bit 1: net.ipv6.conf.all.forwarding=1 */
} config;

void config_defaults(config *c);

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

/* A dns listener without dns_upstream forwards to the nameserver lines of resolv_conf (at most
 * CFG_MAX_DNS_UPSTREAMS), leaving out titer's own dns listeners; dns_upstream naming one of them
 * is an error. Called by config_load, and again by a reload once it has put back the listeners in
 * use (live_fixed_keep); nothing to do without a dns listener. */
bool config_dns_upstreams(config *c, const char *origin, const char *resolv_conf, char *err, size_t errlen);

/* Read a whole text file, at most max bytes; NUL bytes are an error. Caller frees. */
char *read_text_file(const char *path, size_t max, char *err, size_t errlen);
/* The same from an open descriptor of a regular file (path only names it in err); fd is closed. */
char *read_text_fd(int fd, const char *path, size_t max, char *err, size_t errlen);

#endif
