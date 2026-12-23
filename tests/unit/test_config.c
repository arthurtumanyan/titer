/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * titer.conf parsing: defaults, every directive, every documented error.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <net/if.h>
#include <unistd.h>
#include <stdlib.h>
#include "t.h"
#include "config.h"
#include "feature.h"

/* the longest unix socket path of the system (sun_path less its terminating NUL): 107 on Linux, 103 on the BSDs */
#ifdef __linux__
#define LOIF "lo"
#else
#define LOIF "lo0"
#endif
#define SUNMAX ((int)sizeof(struct sockaddr_un){ 0 }.sun_path - 1)
#include "syschange.h"
#include "hostset.h"
#include "rules.h"

/* the per-socket keepalive options are Linux's; OpenBSD has system-wide ones only (sysctl net.inet.tcp) */
#if defined(TCP_KEEPIDLE) && defined(TCP_USER_TIMEOUT)
#define CHECK_TCPOPT(fd, opt, v) CHECK_EQ(sockopt(fd, IPPROTO_TCP, opt), v)
#else
#define CHECK_TCPOPT(fd, opt, v) ((void)(fd))
#endif

static config c;
static char err[512];

static bool OK(const char *text)
{
    bool ok = config_parse(text, "c", &c, err, sizeof err);
    if (!ok)
        fprintf(stderr, "  unexpected error: %s\n", err);
    return ok;
}

static void BAD(const char *text, const char *want)
{
    bool ok = config_parse(text, "c", &c, err, sizeof err);
    t_total++;
    if (ok || !strstr(err, want)) {
        t_fail++;
        fprintf(stderr, "  config '%s': got %s '%s', want error containing '%s'\n", text,
                ok ? "success" : "error", ok ? "" : err, want);
    }
}

/* the checks across directives (a page in TLS needs a CA, ...) run when the whole text is loaded */
static void BAD_LOADED(const char *text, const char *want)
{
    bool ok = config_load_text(text, "c", &c, err, sizeof err);
    t_total++;
    if (ok || !strstr(err, want)) {
        t_fail++;
        fprintf(stderr, "  config '%s' (loaded): got %s '%s', want error containing '%s'\n", text,
                ok ? "success" : "error", ok ? "" : err, want);
    }
}

#define L "listen 127.0.0.1:8443 transparent\n"

static void defaults(void)
{
    /* proves: F-CFG-DEFAULTS */
    CHECK(OK(L));
    CHECK_EQ(c.n_listeners, 1);
    CHECK_EQ(c.workers, 0);
    CHECK_EQ(c.max_connections, 65536);
    CHECK_EQ(c.max_connections_per_client, 0);
    CHECK_EQ(c.hello_timeout_ms, 5000);
    CHECK_EQ(c.connect_timeout_ms, 5000);
    CHECK_EQ(c.idle_timeout_ms, 300000);
    CHECK_EQ(c.keepalive_idle_s, 60);
    CHECK_EQ(c.keepalive_intvl_s, 10);
    CHECK_EQ(c.keepalive_cnt, 3);
    CHECK_EQ(c.upgrade_timeout_ms, 60000);
    CHECK_EQ(c.drain_timeout_ms, 30000);         /* a drain ends (until revision 49: 0, an old process could stay) */
    CHECK(!c.drain_timeout_set);
    CHECK_EQ(c.seccomp, SC_YES);
    CHECK(c.landlock);
    CHECK_EQ(c.default_verdict, V_ALLOW);
    CHECK_EQ(c.log_level, LOG_INFO);
    CHECK_STR(c.access_log, "");
    CHECK(!c.has_admin);
    CHECK_EQ(c.listeners[0].mode, LM_TRANSPARENT);
    CHECK_EQ(c.listeners[0].backlog, 4096);
    CHECK(!c.listeners[0].proxy_protocol);
    CHECK_EQ(c.health_check, HC_TCP);
    CHECK_EQ(c.health_interval_ms, 5000);
    CHECK_EQ(c.health_timeout_ms, 2000);
    CHECK_EQ(c.health_rise, 2);
    CHECK_EQ(c.health_fall, 3);
}

static void directives(void)
{
    /* proves: F-CFG-DIRECTIVES */
    CHECK(OK("# titer\n"
             "user titer\n"
             "workers 4\n"
             "max_connections 1000\n"
             "max_connections_per_client 50\n"
             "hello_timeout 750ms\n"
             "connect_timeout 3s\n"
             "idle_timeout 10m\n"
             "upgrade_timeout 2m\n"
             "drain_timeout 30s\n"
             "hello_max 32k\n"
             "listen 0.0.0.0:8443 transparent name=lan\n"
             "listen [::]:8443 tproxy name=lan6 backlog=128\n"
             "listen *:443 reverse name=pub proxy_protocol\n"
             "admin 127.0.0.1:9180\n"
             "admin_socket /run/titer/ctl.sock\n"
             "rules /etc/titer/rules.conf\n"
             "rules extra.rules\n"
             "default deny\n"
             "log_level debug\n"
             "error_log syslog\n"
             "access_log /var/log/titer/access.log json\n"
             "pid_file /run/titer.pid\n"));
    CHECK_STR(c.user, "titer");
    CHECK_EQ(c.workers, 4);
    CHECK_EQ(c.max_connections, 1000);
    CHECK_EQ(c.max_connections_per_client, 50);
    CHECK_EQ(c.hello_timeout_ms, 750);
    CHECK_EQ(c.connect_timeout_ms, 3000);
    CHECK_EQ(c.idle_timeout_ms, 600000);
    CHECK_EQ(c.upgrade_timeout_ms, 120000);
    CHECK_EQ(c.drain_timeout_ms, 30000);
    CHECK(c.drain_timeout_set);
    CHECK_EQ(c.hello_max, 32768);
    CHECK_EQ(c.n_listeners, 3);
    CHECK_STR(c.listeners[0].name, "lan");
    CHECK_EQ(c.listeners[1].mode, LM_TPROXY);
    CHECK_EQ(c.listeners[1].backlog, 128);
    CHECK_EQ(c.listeners[1].addr.ss_family, AF_INET6);
    CHECK_EQ(c.listeners[2].mode, LM_REVERSE);
    CHECK(!c.listeners[0].dual_stack);              /* 0.0.0.0:P  */
    CHECK(!c.listeners[1].dual_stack);              /* [::]:P: IPv6 only */
    CHECK(c.listeners[2].dual_stack);               /* *:P: IPv4 and IPv6 */
    CHECK(c.listeners[2].proxy_protocol);
    CHECK(c.has_admin);
    CHECK_STR(c.admin_unix, "/run/titer/ctl.sock");
    CHECK_EQ(c.n_rule_files, 2);
    CHECK_STR(c.rule_files[1], "extra.rules");
    CHECK_EQ(c.default_verdict, V_DENY);
    CHECK_EQ(c.log_level, LOG_DEBUG);
    CHECK(c.error_syslog);
    CHECK_STR(c.access_log, "/var/log/titer/access.log");
    CHECK(c.access_log_json);
    CHECK_STR(c.pid_file, "/run/titer.pid");
    CHECK(OK(L "workers auto\naccess_log syslog\n"));
    CHECK_EQ(c.workers, 0);
    CHECK_STR(c.access_log, "syslog");
    CHECK(OK(L "access_log off\n"));
    CHECK_STR(c.access_log, "");
    CHECK(!c.error_syslog);
    CHECK(OK(L "error_log syslog\n"));
    CHECK(c.error_syslog);
    CHECK(OK(L "error_log stderr\n"));
    CHECK(!c.error_syslog);
    CHECK(OK(L "max_connections_per_client 0\n"));
    CHECK(OK(L "hello_max 1k\n"));
    CHECK(OK(L "hello_max 64k\n"));
    CHECK(OK("\n\n  " L "   # comment\r\n"));
    /* tabs and CR separate words; '#' inside a word is not a comment */
    CHECK(OK("listen\t127.0.0.1:1\treverse\r\nworkers\t\t3\r\n\r\n"));
    CHECK_EQ(c.workers, 3);
    CHECK(OK(L "\rworkers 2\n"));
    CHECK_EQ(c.workers, 2);
    CHECK(OK(L "pid_file /run/a#b\n"));
    CHECK_STR(c.pid_file, "/run/a#b");
    /* printable ASCII bounds: '!' and '~' are fine (and then fail as values), DEL is not */
    BAD(L "pid_file /run/!~\x7f\n", "non-printable");
    CHECK(OK(L "pid_file /run/!~\n"));
    CHECK_STR(c.pid_file, "/run/!~");
    /* path length: 255 bytes accepted, 256 refused */
    char lp[400];
    memset(lp, 'p', sizeof lp);
    lp[0] = '/';
    int n = snprintf(lp + 260, 120, "%s", "");
    (void)n;
    char line[600];
    lp[255] = '\0';
    snprintf(line, sizeof line, L "pid_file %s\n", lp);
    CHECK(OK(line));
    CHECK_EQ(strlen(c.pid_file), 255);
    lp[255] = 'p'; lp[256] = '\0';
    snprintf(line, sizeof line, L "pid_file %s\n", lp);
    BAD(line, "longer than 255 bytes");
    snprintf(line, sizeof line, L "access_log %s json\n", lp);
    BAD(line, "access_log: path longer than 255 bytes");
    snprintf(line, sizeof line, L "rules %s\n", lp);
    BAD(line, "rules: path longer than 255 bytes");
    char sunmsg[80];
    snprintf(sunmsg, sizeof sunmsg, "admin_socket: a unix socket path has at most %d bytes", SUNMAX);
    snprintf(line, sizeof line, L "admin_socket %s\n", lp);
    BAD(line, sunmsg);
    lp[255] = '\0';
    char sp[120];                                     /* a unix socket path: SUNMAX bytes, not one more */
    memset(sp, 's', sizeof sp);
    sp[0] = '/';
    sp[SUNMAX] = '\0';
    snprintf(line, sizeof line, L "admin_socket %s\n", sp);
    CHECK(OK(line)); CHECK_EQ(strlen(c.admin_unix), (size_t)SUNMAX);
    sp[SUNMAX] = 's'; sp[SUNMAX + 1] = '\0';
    snprintf(line, sizeof line, L "admin_socket %s\n", sp);
    BAD(line, sunmsg);
    snprintf(line, sizeof line, L "access_log %s\n", lp);
    CHECK(OK(line)); CHECK_EQ(strlen(c.access_log), 255); CHECK(!c.access_log_json);
    /* an option with a value given twice in one listen line: an error, never the last one silently */
    BAD("listen 127.0.0.1:1 reverse name=a name=b\n", "listen option 'name' given twice");
    BAD("listen 127.0.0.1:1 reverse backlog=10 backlog=20\n", "listen option 'backlog' given twice");
    BAD("listen 127.0.0.1:53 dns answer=10.0.0.1 answer=10.0.0.2\n", "listen option 'answer' given twice");
    BAD("listen 127.0.0.1:53 dns ttl=5 ttl=6\n", "listen option 'ttl' given twice");
    CHECK(OK("listen 127.0.0.1:53 dns name=a answer=10.0.0.1,fd00::1 ttl=5 backlog=10\nlisten 127.0.0.1:54 dns name=b\n") &&
          c.listeners[0].ttl == 5 && c.listeners[0].backlog == 10 && c.listeners[0].n_answer4 == 1);
    /* 24 words accepted, 25 refused */
    CHECK(OK("listen 127.0.0.1:1 reverse name=a proxy_protocol backlog=1 proxy_protocol proxy_protocol "
             "proxy_protocol proxy_protocol proxy_protocol proxy_protocol proxy_protocol proxy_protocol "
             "proxy_protocol proxy_protocol proxy_protocol proxy_protocol proxy_protocol proxy_protocol "
             "proxy_protocol proxy_protocol proxy_protocol proxy_protocol\n"));
    BAD("listen 127.0.0.1:1 reverse name=a proxy_protocol backlog=1 proxy_protocol proxy_protocol "
        "proxy_protocol proxy_protocol proxy_protocol proxy_protocol proxy_protocol proxy_protocol "
        "proxy_protocol proxy_protocol proxy_protocol proxy_protocol proxy_protocol proxy_protocol "
        "proxy_protocol proxy_protocol proxy_protocol proxy_protocol proxy_protocol\n", "too many words");
    CHECK(OK("listen 127.0.0.1:1 reverse\naccess_log_format time conn listener client client_ip client_port dst host "
         "proto rule result up down ms user alpn ja4 tls ech socks\n"));
    /* line length: 1023 bytes accepted, 1024 refused */
    char ll[1100];
    memset(ll, ' ', sizeof ll);
    memcpy(ll, "listen 127.0.0.1:1 reverse", 26);
    ll[1023] = '\0';
    CHECK(OK(ll));
    ll[1023] = ' '; ll[1024] = '\0';
    BAD(ll, "longer than 1023 bytes");
    CHECK(OK(L "health_check tls\nhealth_interval 750ms\nhealth_timeout 750ms\nhealth_rise 1\nhealth_fall 100\n"));
    CHECK_EQ(c.health_check, HC_TLS);
    CHECK_EQ(c.health_interval_ms, 750);
    CHECK_EQ(c.health_timeout_ms, 750);
    CHECK_EQ(c.health_rise, 1);
    CHECK_EQ(c.health_fall, 100);
    CHECK(OK(L "health_check off\nhealth_interval 1h\nhealth_timeout 100ms\n"));
    CHECK_EQ(c.health_check, HC_OFF);
    CHECK_EQ(c.health_interval_ms, 3600000);
    CHECK_EQ(c.health_timeout_ms, 100);
    CHECK(OK(L "health_check tcp\n"));
    CHECK_EQ(c.health_check, HC_TCP);
    CHECK(OK(L "list ads /etc/titer/ads.txt\nlist mal-ware_2 lists/mal format filter\nlist h h.txt format hosts\n"
             "list p p.txt format plain\nlist a a.txt format auto\nlist old old.txt format adblock\n"));
    CHECK_EQ(c.n_lists, 6);
    CHECK_STR(c.lists[0].name, "ads");
    CHECK_STR(c.lists[0].path, "/etc/titer/ads.txt");
    CHECK_EQ(c.lists[0].format, HSF_AUTO);
    CHECK_STR(c.lists[1].name, "mal-ware_2");
    CHECK_EQ(c.lists[1].format, HSF_FILTER);
    CHECK_EQ(c.lists[2].format, HSF_HOSTS);
    CHECK_EQ(c.lists[3].format, HSF_PLAIN);
    CHECK_EQ(c.lists[4].format, HSF_AUTO);
    CHECK_EQ(c.lists[5].format, HSF_FILTER);       /* adblock: the former name of filter, still read */
    CHECK(OK(L));
    CHECK_EQ(c.n_lists, 0);
    CHECK_EQ(c.source_interval_ms, 60000);
    CHECK_EQ(c.source_timeout_ms, 3000);
    CHECK_STR(c.redis_channel, "titer:reload");
    CHECK(OK(L "rules redis://:pw@10.0.0.5/2/titer:rules\nrules riak://riak.lan/titer/rules\n"
             "list a redis://10.0.0.5/titer:ads format plain\nsource_interval 1s\nsource_timeout 100ms\n"
             "redis_channel fleet:reload\n"));
    CHECK_STR(c.rule_files[0], "redis://:pw@10.0.0.5/2/titer:rules");
    CHECK_STR(c.lists[0].path, "redis://10.0.0.5/titer:ads");
    CHECK_EQ(c.source_interval_ms, 1000);
    CHECK_EQ(c.source_timeout_ms, 100);
    CHECK_STR(c.redis_channel, "fleet:reload");
    CHECK_STR(c.classifier, "");
    CHECK(OK(L "classifier /run/classifier.sock\nclassifier_timeout 10ms\nclassifier_ttl 0\n"));
    CHECK_STR(c.classifier, "/run/classifier.sock");
    CHECK_EQ(c.classifier_timeout_ms, 10);
    CHECK_EQ(c.classifier_ttl_ms, 0);
    {   /* the path is bounded by the system's sun_path (104 bytes on FreeBSD and OpenBSD, 108 on Linux): a longer one
         * would be copied past it when titer connects */
        size_t max = sizeof(struct sockaddr_un){ 0 }.sun_path - 1;
        char cl[256], path[200];
        memset(path, 'c', sizeof path);
        path[0] = '/';
        path[max] = '\0';
        snprintf(cl, sizeof cl, L "classifier %s\n", path);
        CHECK(OK(cl));
        path[max] = 'c';
        path[max + 1] = '\0';
        snprintf(cl, sizeof cl, L "classifier %s\n", path);
        CHECK(!OK(cl));
    }
    CHECK(OK(L "classifier_timeout 10s\nclassifier_ttl 1d\n"));
    CHECK_EQ(c.classifier_timeout_ms, 10000);
    CHECK_EQ(c.classifier_ttl_ms, 86400000);
    CHECK(OK(L));
    CHECK_EQ(c.classifier_timeout_ms, 500);
    CHECK_EQ(c.classifier_ttl_ms, 60000);
    CHECK(OK(L "redis_channel off\nsource_interval 1d\nsource_timeout 60s\n"));
    CHECK_STR(c.redis_channel, "");
    CHECK_EQ(c.source_interval_ms, 86400000);
    CHECK_EQ(c.source_timeout_ms, 60000);
}

static void proxy_listeners(void)
{
    /* proves: F-HTTPPROXY */
    CHECK(OK("listen 127.0.0.1:3910 proxy name=px\n") && c.listeners[0].mode == LM_PROXY && !c.open_proxy);
    CHECK(OK("listen 10.0.0.1:3910 proxy\nlisten [fd00::1]:3910 proxy\nlisten 192.168.1.1:3910 proxy\n"));
    BAD("listen 0.0.0.0:3910 proxy\n", "would be an open proxy");
    BAD("listen 8.8.8.8:3910 proxy\n", "would be an open proxy");
    BAD("listen *:3910 proxy\n", "would be an open proxy");
    CHECK(OK("listen 0.0.0.0:3910 proxy\nopen_proxy yes\n") && c.open_proxy);
    CHECK(OK("listen 0.0.0.0:3910 proxy\nproxy_users /etc/titer/users\n") && !strcmp(c.proxy_users, "/etc/titer/users"));
    CHECK(OK("listen 0.0.0.0:8443 transparent\n"));          /* only proxy listeners count */
    BAD("listen 0.0.0.0:3910 proxy\nopen_proxy 1\n", "open_proxy: expected yes or no");
    BAD("listen 127.0.0.1:3910 proxy\nopen_proxy yes\nopen_proxy no\n", "'open_proxy' given twice");
    BAD("listen 127.0.0.1:3910 bogus\n", "expected transparent, tproxy, reverse, sni, proxy, socks, dns or quic");
    BAD("listen 127.0.0.1:3910 proxy proxy_protocol\n", "proxy_protocol is not supported on proxy, socks, dns and quic listeners");
    /* proves: F-SNI */
    CHECK(OK("listen 10.0.0.1:443 sni name=edge\n") && c.listeners[0].mode == LM_SNI && !c.open_proxy);
    CHECK(OK("listen 127.0.0.1:443 sni\nlisten [fd00::1]:443 sni\nlisten 192.168.1.1:80 sni\n") && c.n_listeners == 3);
    BAD("listen 0.0.0.0:443 sni\n", "an sni listener on a public address (or all addresses) would be an open proxy");
    BAD("listen *:443 sni\n", "an sni listener on a public address");
    BAD("listen 8.8.8.8:443 sni\nproxy_users /etc/titer/users\n", "an sni listener on a public address");  /* no login */
    CHECK(OK("listen 0.0.0.0:443 sni\nopen_proxy yes\n") && c.open_proxy);
    CHECK(OK("listen 0.0.0.0:443 reverse\n"));               /* the rules choose a reverse listener's upstreams */
    /* proves: F-SOCKS */
    CHECK(OK("listen 127.0.0.1:1080 socks name=sk\n") && c.listeners[0].mode == LM_SOCKS);
    CHECK(OK("listen 10.0.0.1:1080 socks\nlisten [fd00::1]:1080 socks\n") && c.n_listeners == 2);
    BAD("listen 0.0.0.0:1080 socks\n", "a proxy or socks listener on a public address");
    BAD("listen [2001:db8::1]:1080 socks\n", "would be an open proxy");
    CHECK(OK("listen 0.0.0.0:1080 socks\nopen_proxy yes\n"));
    CHECK(OK("listen 0.0.0.0:1080 socks\nproxy_users /etc/titer/users\n"));
    BAD("listen 127.0.0.1:1080 socks proxy_protocol\n", "proxy_protocol is not supported on proxy, socks, dns and quic listeners");
    BAD("listen 127.0.0.1:1080 socks keep_client_ip\n", "keep_client_ip needs listen mode tproxy or quic");    /* proves: F-SELF-VIA */
    CHECK(OK("listen 127.0.0.1:3910 proxy\n") && !c.proxy_name[0]);
    CHECK(OK("listen 127.0.0.1:3910 proxy\nproxy_name edge-1.lan_a\n") && !strcmp(c.proxy_name, "edge-1.lan_a"));
    CHECK(OK("listen 127.0.0.1:8443 transparent\nproxy_name nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn\n"));
    BAD("listen 127.0.0.1:8443 transparent\nproxy_name nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn\n",
        "proxy_name 'nnnn");
    BAD("listen 127.0.0.1:3910 proxy\nproxy_name a,b\n", "expected 1-63 letters, digits");
    BAD("listen 127.0.0.1:3910 proxy\nproxy_name a:1\n", "expected 1-63 letters, digits");
    BAD("listen 127.0.0.1:3910 proxy\nproxy_name\n", "'proxy_name' takes exactly one value");
    BAD("listen 127.0.0.1:3910 proxy\nproxy_name a b\n", "'proxy_name' takes exactly one value");
    BAD("listen 127.0.0.1:3910 proxy\nproxy_name a\nproxy_name b\n", "'proxy_name' given twice");
}

static void privacy(void)
{
    /* proves: F-PRIV-CLIENT F-PRIV-ACCOUNT */
    CHECK(OK(L) && c.client_address == CA_FULL && c.client_v4_bits == 24 && c.client_v6_bits == 48 &&
          !c.client_key[0] && c.account_clients);
    CHECK(OK(L "client_address truncate\n") && c.client_address == CA_TRUNCATE && c.client_v4_bits == 24 &&
          c.client_v6_bits == 48);
    CHECK(OK(L "client_address truncate 16\n") && c.client_v4_bits == 16 && c.client_v6_bits == 48);
    CHECK(OK(L "client_address truncate 32 128\n") && c.client_v4_bits == 32 && c.client_v6_bits == 128);
    CHECK(OK(L "client_address truncate 1 1\n") && c.client_v4_bits == 1 && c.client_v6_bits == 1);
    CHECK(OK(L "client_address hash\n") && c.client_address == CA_HASH && !c.client_key[0]);
    CHECK(OK(L "client_address hash /etc/titer/client.key\n") && c.client_address == CA_HASH &&
          !strcmp(c.client_key, "/etc/titer/client.key"));
    CHECK(OK(L "client_address full\n") && c.client_address == CA_FULL);
    CHECK(OK(L "account_clients no\n") && !c.account_clients);
    CHECK(OK(L "account_clients yes\n") && c.account_clients);
    BAD(L "client_address truncate 0\n", "client_address truncate: expected IPv4 bits 1-32 and IPv6 bits 1-128");
    BAD(L "client_address truncate 33\n", "expected IPv4 bits 1-32");
    BAD(L "client_address truncate 24 0\n", "expected IPv4 bits 1-32");
    BAD(L "client_address truncate 24 129\n", "expected IPv4 bits 1-32");
    BAD(L "client_address truncate 24 48 1\n", "client_address: expected full, truncate [V4BITS [V6BITS]] or hash [KEYFILE]");
    BAD(L "client_address hash a b\n", "client_address: expected full");
    BAD(L "client_address full x\n", "client_address: expected full");
    BAD(L "client_address\n", "client_address: expected full");
    BAD(L "client_address mask\n", "client_address: expected full");
    BAD(L "client_address hash\nclient_address full\n", "'client_address' given twice");
    BAD(L "account_clients 0\n", "account_clients: expected yes or no");
    BAD(L "account_clients\n", "'account_clients' takes exactly one value");
    BAD(L "account_clients no\naccount_clients no\n", "'account_clients' given twice");
}

static void accounting(void)
{
    /* proves: F-ACCOUNT F-ACCOUNT-REDIS F-EVENTS */
    CHECK(OK(L) && c.account_max == 1024 && c.account_interval_ms == 60000 && !c.account_redis[0] && !c.n_events);
    CHECK(OK(L "account_max 0\n") && c.account_max == 0);
    CHECK(OK(L "account_max 1000000\n") && c.account_max == 1000000);
    BAD(L "account_max 1000001\n", "account_max: expected 0-1000000");
    BAD(L "account_max -1\n", "account_max: expected 0-1000000");
    /* proves: F-USERS-LIMIT */
    CHECK(OK(L) && c.proxy_users_max == 1024);
    CHECK(OK(L "proxy_users_max 1\n") && c.proxy_users_max == 1);
    CHECK(OK(L "proxy_users_max 1000000\n") && c.proxy_users_max == 1000000);
    BAD(L "proxy_users_max 0\n", "proxy_users_max: expected 1-1000000");
    BAD(L "proxy_users_max 1000001\n", "proxy_users_max: expected 1-1000000");
    BAD(L "proxy_users_max 5\nproxy_users_max 6\n", "'proxy_users_max' given twice");
    CHECK(OK(L "account_interval 1s\n") && c.account_interval_ms == 1000);
    CHECK(OK(L "account_interval 1d\n") && c.account_interval_ms == 86400000);
    BAD(L "account_interval 999ms\n", "account_interval: expected a duration from 1s to 1d");
    BAD(L "account_interval 86400001ms\n", "account_interval: expected a duration from 1s to 1d");
    BAD(L "account_interval soon\n", "account_interval: expected a duration from 1s to 1d");
    CHECK(OK(L "account_redis redis://:pw@10.0.0.1:6380/3/titer:acct\n") &&
          !strcmp(c.account_redis, "redis://:pw@10.0.0.1:6380/3/titer:acct"));
    BAD(L "account_redis riak://h/b/k\n", "account_redis 'riak://h/b/k': expected redis://");
    BAD(L "account_redis /var/lib/x\n", "expected redis://");
    BAD(L "account_redis redis://:pw@h/\n", "account_redis '(a URL with credentials, not shown)': redis URL: key");
    BAD(L "account_redis redis://h/1/a\naccount_redis redis://h/1/b\n", "'account_redis' given twice");
    CHECK(OK(L "events redis://:pw@h/2/titer:ev\nevents unix:/run/x.sock\nevents http://h:8080/ev\n"
               "events http://[fd00::1]/x\n") && c.n_events == 4 && !strcmp(c.events[1], "unix:/run/x.sock"));
    BAD(L "events unix:/a\nevents unix:/b\nevents unix:/c\nevents unix:/d\nevents unix:/e\n", "more than 4 events lines");
    BAD(L "events https://h/x\n", "events 'https://h/x': expected redis://.../CHANNEL, unix:/PATH or http://");
    BAD(L "events unix:relative\n", "expected redis://");
    BAD(L "events redis://h\n", "events 'redis://h': expected a path");
    BAD(L "events http://h\n", "events 'http://h': expected a path");
    BAD(L "events\n", "'events' takes exactly one value");
    char line[300], up[200] = "unix:/";
    memset(up + 6, 'u', SUNMAX - 1);                    /* a socket path of SUNMAX: accepted, one more: refused */
    up[SUNMAX + 5] = '\0';
    snprintf(line, sizeof line, L "events %s\n", up);
    CHECK(OK(line) && strlen(c.events[0]) == (size_t)SUNMAX + 5);
    up[SUNMAX + 5] = 'u';
    up[SUNMAX + 6] = '\0';
    snprintf(line, sizeof line, L "events %s\n", up);
    char evmsg[64];
    snprintf(evmsg, sizeof evmsg, "unix socket path longer than %d bytes", SUNMAX);
    BAD(line, evmsg);
}

static void errors(void)
{
    /* proves: F-CFG-ERRORS */
    BAD("", "no 'listen'");
    BAD("# only a comment\n", "no 'listen'");
    BAD(L "foo bar\n", "c:2: unknown directive 'foo'");
    BAD(L "workers 2\nworkers 3\n", "c:3: 'workers' given twice");
    BAD(L "workers\n", "takes exactly one value");
    BAD(L "workers 1 2\n", "takes exactly one value");
    BAD(L "workers 0\n", "expected auto or 1-1024");
    BAD(L "workers 1025\n", "expected auto or 1-1024");
    BAD(L "max_connections 0\n", "1-1000000");
    BAD(L "max_connections 1000001\n", "1-1000000");
    BAD(L "hello_timeout 0s\n", "expected a duration");
    BAD(L "hello_timeout 5x\n", "expected a duration");
    BAD(L "idle_timeout 31d\n", "expected a duration");
    CHECK(OK(L "drain_timeout 0\nupgrade_timeout 500ms\n"));       /* 0 is "no limit" for a drain only */
    CHECK_EQ(c.drain_timeout_ms, 0);
    CHECK(c.drain_timeout_set);
    CHECK_EQ(c.upgrade_timeout_ms, 500);
    BAD(L "upgrade_timeout 0\n", "upgrade_timeout: expected a duration such as 30s or 5m (at most 30d)");
    BAD(L "upgrade_timeout 5x\n", "upgrade_timeout: expected a duration such as 30s or 5m (at most 30d)");
    BAD(L "drain_timeout x\n", "drain_timeout: expected a duration such as 30s or 5m (at most 30d), or 0");
    BAD(L "drain_timeout 1s\ndrain_timeout 2s\n", "'drain_timeout' given twice");
    BAD(L "upgrade_timeout\n", "'upgrade_timeout' takes exactly one value");
    CHECK(OK(L "seccomp no\n") && c.seccomp == SC_NO);
    CHECK(OK(L "seccomp log\n") && c.seccomp == SC_LOG);
    CHECK(OK(L "seccomp yes\n") && c.seccomp == SC_YES);
    BAD(L "seccomp on\n", "seccomp: expected yes, no or log");
    BAD(L "seccomp\n", "'seccomp' takes exactly one value");
    BAD(L "seccomp yes log\n", "'seccomp' takes exactly one value");
    BAD(L "seccomp no\nseccomp no\n", "'seccomp' given twice");
    CHECK(OK(L "landlock no\n") && !c.landlock);
    CHECK(OK(L "landlock yes\n") && c.landlock);
    BAD(L "landlock on\n", "landlock: expected yes or no");
    BAD(L "landlock\n", "'landlock' takes exactly one value");
    BAD(L "landlock yes no\n", "'landlock' takes exactly one value");
    BAD(L "landlock no\nlandlock no\n", "'landlock' given twice");
    BAD(L "hello_max 1023\n", "1k to 64k");
    BAD(L "health_check http\n", "expected off, tcp or tls");
    BAD(L "rules redis://h\n", "expected a path after the host");
    BAD(L "classifier run/c.sock\n", "absolute path");
    {   /* "/" and then the most the system's sun_path holds: 107 on Linux, 103 on FreeBSD and OpenBSD */
        size_t most = sizeof(struct sockaddr_un){ 0 }.sun_path - 1;
        char cl[300] = L "classifier /", path[200], want[64];
        memset(path, 'c', most - 1);
        path[most - 1] = '\0';
        strcat(cl, path);
        strcat(cl, "\n");
        CHECK(OK(cl));
        CHECK_EQ(strlen(c.classifier), most);
        char cl2[300] = L "classifier /";
        path[most - 1] = 'c';
        path[most] = '\0';
        strcat(cl2, path);
        strcat(cl2, "\n");
        snprintf(want, sizeof want, "at most %zu bytes", most);
        BAD(cl2, want);
        char lp[700] = L "list a /";
        char long_path[300];
        memset(long_path, 'p', 255);                  /* "/" + 255 = 256: one too many */
        long_path[255] = '\0';
        strcat(lp, long_path);
        strcat(lp, "\n");
        BAD(lp, "path longer than 255 bytes");
    }
    BAD(L "classifier_timeout 9ms\n", "10ms to 10s");
    BAD(L "classifier_timeout 11s\n", "10ms to 10s");
    BAD(L "classifier_ttl 2d\n", "0 to 1d");
    BAD(L "list a riak://h/b\n", "expected /BUCKET/KEY");
    BAD(L "source_interval 999ms\n", "1s to 1d");
    BAD(L "source_interval 2d\n", "1s to 1d");
    BAD(L "source_timeout 99ms\n", "100ms to 60s");
    BAD(L "source_timeout 61s\n", "100ms to 60s");
    BAD(L "redis_channel 0123456789012345678901234567890123456789012345678901234567890123\n", "at most 63");
    BAD(L "source_interval 2s\nsource_interval 3s\n", "given twice");
    /* a malformed URL with credentials is not echoed */
    CHECK(!config_parse(L "rules redis://:topsecret@h:99999/k\n", "c", &c, err, sizeof err));
    CHECK(strstr(err, "port") && !strstr(err, "topsecret") && strstr(err, "not shown"));
    /* a riak URL takes no credentials (a login goes over riaks://, where it is built); an http URL of events neither: the text after the first ':' is
     * read as the port, and is not shown */
    CHECK(!config_parse(L "rules riak://admin:topsecret@h/b/k\n", "c", &c, err, sizeof err));
    CHECK(strstr(err, "port") && !strstr(err, "topsecret") && strstr(err, "not shown"));
    CHECK(!config_parse(L "events http://sinkuser:topsecret@h/p\n", "c", &c, err, sizeof err));
    CHECK(strstr(err, "port") && !strstr(err, "topsecret") && strstr(err, "not shown"));
    BAD(L "list ads\n", "list: expected NAME PATH");
    BAD(L "list ads a.txt hosts\n", "list: expected NAME PATH");
    BAD(L "list ads a.txt format csv\n", 0 ? "expected auto, hosts, plain, filter or channels" :
                                                        "expected auto, hosts, plain or filter");
    BAD(L "list a.b x\n", "1-31 characters");
    BAD(L "list abcdefghijklmnopqrstuvwxyz012345 x\n", "1-31 characters");
    BAD(L "list a x\nlist a y\n", "defined twice");
    BAD(L "list a x format filter extra\n", "list: expected NAME PATH");
    BAD(L "health_check tcp\nhealth_check tls\n", "given twice");
    BAD(L "health_interval 99ms\n", "100ms to 1h");
    BAD(L "health_interval 3601s\n", "100ms to 1h");
    BAD(L "health_timeout 99ms\n", "100ms to 1h");
    BAD(L "health_rise 0\n", "1-100");
    BAD(L "health_fall 101\n", "1-100");
    BAD(L "health_fall\n", "takes exactly one value");
    BAD(L "health_interval 1s\nhealth_timeout 2s\n", "health_timeout is longer than health_interval");
    BAD(L "health_timeout 6s\n", "health_timeout is longer than health_interval");   /* default interval 5s */
    BAD(L "hello_max 65537\n", "1k to 64k");
    BAD("listen 127.0.0.1:8443\n", "needs ADDRESS:PORT and a mode");
    BAD("listen 127.0.0.1 transparent\n", "expected IP:PORT");
    BAD("listen host.example:443 transparent\n", "expected IP:PORT");
    BAD("listen 127.0.0.1:443 magic\n", "expected transparent, tproxy, reverse, sni, proxy, socks, dns or quic");
    BAD("listen 127.0.0.1:443 reverse name=\n", "1-31 characters");
    BAD("listen 127.0.0.1:443 reverse name=a.b\n", "1-31 characters");
    BAD("listen 127.0.0.1:443 reverse name=a\nlisten 127.0.0.1:444 reverse name=a\n", "used twice");
    BAD("listen 127.0.0.1:443 reverse backlog=0\n", "1-65535");
    BAD("listen 127.0.0.1:443 reverse fast\n", "unknown listen option 'fast'");
    BAD("listen 127.0.0.1:443 reverse name=abcdefghijklmnopqrstuvwxyz012345\n", "1-31 characters");   /* 32 */
    CHECK(OK("listen 127.0.0.1:443 reverse name=abcdefghijklmnopqrstuvwxyz01234\n"));               /* 31 */
    BAD("listen 127.0.0.1:443 reverse backlog=65536\n", "1-65535");
    BAD("listen 127.0.0.1:443 transparent keep_client_ip\n", "keep_client_ip needs listen mode tproxy or quic");
    BAD("listen 127.0.0.1:443 reverse keep_client_ip\n", "keep_client_ip needs listen mode tproxy or quic");
    CHECK(OK("listen 127.0.0.1:443 tproxy keep_client_ip\n"));
    CHECK(c.listeners[0].keep_client_ip && c.listeners[0].mode == LM_TPROXY);
    /* proves: F-ELITE */
    CHECK(OK("listen 127.0.0.1:3910 proxy elite\n") && c.listeners[0].elite);
    CHECK(OK("listen 127.0.0.1:1080 socks\n") && !c.listeners[0].elite);
    CHECK(OK("listen 127.0.0.1:80 transparent elite\n") && c.listeners[0].elite);
    BAD("listen 127.0.0.1:53 dns elite\n", "elite is not supported on dns and quic listeners");
    CHECK(OK("listen 127.0.0.1:443 tproxy\n"));
    CHECK(!c.listeners[0].keep_client_ip);
    CHECK(OK("listen 127.0.0.1:443 reverse backlog=65535\n"));
    BAD(L "admin localhost:9180\n", "expected IP:PORT");
    BAD(L "default maybe\n", "expected allow or deny");
    BAD(L "log_level verbose\n", "expected error, warn, info or debug");
    BAD(L "access_log /x csv\n", "unknown option 'csv'");
    BAD(L "access_log\n", "expected PATH");
    BAD(L "error_log journal\n", "error_log: expected stderr or syslog");
    BAD(L "error_log syslog extra\n", "'error_log' takes exactly one value");
    BAD(L "error_log syslog\nerror_log stderr\n", "c:3: 'error_log' given twice");
    BAD(L "user -root\n", "not a valid user name");
    BAD(L "user r@@t\n", "not a valid user name");
    BAD(L "user caf\xc3\xa9\n", "non-ASCII");
    BAD(L "pid_file /run/\x01\n", "non-printable");
    char big[1100];
    memset(big, 'a', sizeof big - 1);
    big[sizeof big - 1] = '\0';
    BAD(big, "c:1: line longer than");
    char many[600] = L "rules a\n";
    for (int i = 0; i < 16; i++) strcat(many, "rules b\n");
    BAD(many, "more than 16 rules files");
    char lst[2000] = "";
    for (int i = 0; i < 33; i++) {
        char l[64];
        snprintf(l, sizeof l, "listen 127.0.0.1:%d reverse\n", 1000 + i);
        strcat(lst, l);
    }
    BAD(lst, "more than 32 listen");
    char ls[3000] = L;
    for (int i = 0; i < 65; i++) {
        char l[32];
        snprintf(l, sizeof l, "list l%d x\n", i);
        strcat(ls, l);
    }
    BAD(ls, "more than 64 lists");
}

static const char *tmpfile_with(const char *text)
{
    static char path[64];
    snprintf(path, sizeof path, "/tmp/titer-test-resolv-%d", (int)getpid());
    FILE *f = fopen(path, "w");
    fputs(text, f);
    fclose(f);
    return path;
}

static void quic_listeners(void)
{
    /* proves: F-QUIC-RELAY */
    CHECK(OK("listen 0.0.0.0:4433 quic name=q\n") && c.listeners[0].mode == LM_QUIC && !strcmp(c.listeners[0].name, "q"));
    CHECK(OK("listen [::]:4433 quic\nlisten 0.0.0.0:4433 quic\n") && c.n_listeners == 2 &&
          c.listeners[0].mode == LM_QUIC && c.listeners[1].mode == LM_QUIC);
    /* the same port for TCP and for QUIC: one is TCP, the other UDP */
    CHECK(OK("listen 0.0.0.0:443 tproxy\nlisten 0.0.0.0:443 quic\n") && c.n_listeners == 2);
    /* on a public address: QUIC flows go to the destination they were sent to, not an open proxy */
    CHECK(OK("listen *:4433 quic\n") && c.listeners[0].dual_stack);
    BAD("listen 0.0.0.0:4433 quic proxy_protocol\n", "proxy_protocol is not supported on proxy, socks, dns and quic listeners");
    CHECK(OK("listen 0.0.0.0:4433 quic keep_client_ip\n") && c.listeners[0].keep_client_ip);   /* as on tproxy */
    BAD("listen 0.0.0.0:4433 quic answer=1.2.3.4\n", "needs listen mode dns");
    BAD("listen 0.0.0.0:4433 quik\n", "listen mode 'quik': expected transparent, tproxy, reverse, sni, proxy, socks, dns or quic");
    BAD("listen 0.0.0.0:4433\n", "listen needs ADDRESS:PORT and a mode (transparent, tproxy, reverse, sni, proxy, socks, dns or quic)");
}

static void dns_listeners(void)
{
    /* proves: F-DNS */
    CHECK(OK("listen 127.0.0.1:53 dns name=d\n") && c.listeners[0].mode == LM_DNS && c.listeners[0].ttl == 60 &&
          !c.listeners[0].n_answer4 && !c.listeners[0].n_answer6 && !c.n_dns_upstream);
    CHECK(OK("listen 10.0.0.1:5353 dns ttl=0 answer=10.0.0.9,fd00::9,10.0.0.8\n") && c.listeners[0].ttl == 0 &&
          c.listeners[0].n_answer4 == 2 && c.listeners[0].n_answer6 == 1 &&
          c.listeners[0].answer4[1].s_addr == inet_addr("10.0.0.8") && c.listeners[0].answer6[0].s6_addr[15] == 9);
    CHECK(OK("listen 127.0.0.1:53 dns ttl=86400 answer=1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4\n") && c.listeners[0].ttl == 86400);
    BAD("listen 127.0.0.1:53 dns answer=1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5\n", "answer: more than 4 IPv4 addresses");
    BAD("listen 127.0.0.1:53 dns answer=::1,::2,::3,::4,::5\n", "answer: more than 4 IPv6 addresses");
    BAD("listen 127.0.0.1:53 dns answer=\n", "answer: expected IP,IP,...");
    {
        char line[700] = "listen 127.0.0.1:53 dns answer=";
        for (int i = 0; i < 64; i++)                        /* 512 bytes: longer than titer reads */
            strcat(line, "1.1.1.1,");
        strcat(line, "\n");
        BAD(line, "answer: expected IP,IP,...");
    }
    BAD("listen 127.0.0.1:53 dns answer=,\n", "answer: expected IP,IP,...");
    BAD("listen 127.0.0.1:53 dns answer=1.2.3.4:53\n", "answer '1.2.3.4:53': not an IP address");
    BAD("listen 127.0.0.1:53 dns answer=example.com\n", "not an IP address");
    BAD("listen 127.0.0.1:53 dns ttl=86401\n", "ttl: expected 0-86400");
    BAD("listen 127.0.0.1:53 dns ttl=x\n", "ttl: expected 0-86400");
    BAD("listen 127.0.0.1:443 sni answer=1.2.3.4\n", "listen option 'answer=1.2.3.4' needs listen mode dns");
    BAD("listen 127.0.0.1:443 sni ttl=5\n", "needs listen mode dns");
    /* deny_answer=: titer's address or the unspecified addresses (the default) for denied names */
    CHECK(OK("listen 127.0.0.1:53 dns\n") && !c.listeners[0].deny_titer);
    CHECK(OK("listen 127.0.0.1:53 dns deny_answer=titer\n") && c.listeners[0].deny_titer);
    CHECK(OK("listen 127.0.0.1:53 dns deny_answer=unspecified\n") && !c.listeners[0].deny_titer);
    CHECK(OK("listen 127.0.0.1:53 dns name=a deny_answer=titer answer=10.0.0.1 ttl=5\nlisten 127.0.0.1:54 dns name=b\n") &&
          c.listeners[0].deny_titer && c.listeners[0].n_answer4 == 1 && !c.listeners[1].deny_titer);
    BAD("listen 127.0.0.1:53 dns deny_answer=page\n", "deny_answer: expected titer or unspecified");
    BAD("listen 127.0.0.1:53 dns deny_answer=\n", "deny_answer: expected titer or unspecified");
    BAD("listen 127.0.0.1:53 dns deny_answer=Titer\n", "deny_answer: expected titer or unspecified");
    BAD("listen 127.0.0.1:53 dns deny_answer=titer deny_answer=titer\n", "listen option 'deny_answer' given twice");
    BAD("listen 127.0.0.1:443 sni deny_answer=titer\n", "listen option 'deny_answer=titer' needs listen mode dns");
    BAD("listen 127.0.0.1:53 dns proxy_protocol\n", "proxy_protocol is not supported on proxy, socks, dns and quic listeners");
    BAD("listen 127.0.0.1:53 dns keep_client_ip\n", "keep_client_ip needs listen mode tproxy or quic");
    /* an open resolver */
    BAD("listen 0.0.0.0:53 dns\n", "a dns listener on a public address (or all addresses) would be an open resolver");
    BAD("listen *:53 dns\n", "would be an open resolver");
    BAD("listen 8.8.8.8:53 dns\nproxy_users /etc/titer/users\n", "would be an open resolver");
    CHECK(OK("listen 0.0.0.0:53 dns\nopen_proxy yes\n"));
    CHECK(OK("listen 192.168.1.1:53 dns\nlisten [fd00::1]:53 dns\n"));
    /* dns_upstream */
    CHECK(OK(L "dns_upstream 10.0.0.53 [fd00::53]:5353 10.0.0.54:1053\n") && c.n_dns_upstream == 3 &&
          c.dns_upstream[0].ss_family == AF_INET && ntohs(((struct sockaddr_in *)&c.dns_upstream[0])->sin_port) == 53 &&
          ntohs(((struct sockaddr_in6 *)&c.dns_upstream[1])->sin6_port) == 5353 &&
          ntohs(((struct sockaddr_in *)&c.dns_upstream[2])->sin_port) == 1053);
    CHECK(OK(L "dns_upstream ::1\n") && c.n_dns_upstream == 1 && ntohs(((struct sockaddr_in6 *)&c.dns_upstream[0])->sin6_port) == 53);
    CHECK(OK(L "dns_upstream 10.0.0.1 10.0.0.2 10.0.0.3 10.0.0.4\n") && c.n_dns_upstream == 4);
    BAD(L "dns_upstream\n", "dns_upstream: expected 1-4 servers");
    BAD(L "dns_upstream 1.1.1.1 1.1.1.2 1.1.1.3 1.1.1.4 1.1.1.5\n", "dns_upstream: expected 1-4 servers");
    BAD(L "dns_upstream 1.1.1.1\ndns_upstream 1.1.1.2\n", "'dns_upstream' given twice");
    BAD(L "dns_upstream dns.example\n", "dns_upstream 'dns.example': expected IP, IP:PORT or [IPv6]:PORT");
    BAD(L "dns_upstream *:53\n", "expected IP, IP:PORT");
    BAD(L "dns_upstream 1.1.1.1:0\n", "expected IP, IP:PORT");
    /* dns_access_log */
    CHECK(OK(L) && c.dns_access_log);
    CHECK(OK(L "dns_access_log no\n") && !c.dns_access_log);
    CHECK(OK(L "dns_access_log yes\n") && c.dns_access_log);
    BAD(L "dns_access_log off\n", "dns_access_log: expected yes or no");
    BAD(L "dns_access_log\n", "'dns_access_log' takes exactly one value");
    BAD(L "dns_access_log no\ndns_access_log yes\n", "'dns_access_log' given twice");
    /* the servers of resolv.conf, without titer itself */
    const char *rc = tmpfile_with("# comment\nsearch lan\nnameserver 127.0.0.1\nnameserver 10.9.9.9\n"
                                  "nameserver fe80::1%" LOIF "\nnameserver fe80::2%nosuchif0\nnameserver bogus\noptions edns0\nnameserver 10.9.9.8\n"
                                  "nameserver 10.9.9.7\nnameserver 10.9.9.6\n");
    CHECK(OK("listen 127.0.0.1:53 dns\n") && config_dns_upstreams(&c, "c", rc, err, sizeof err) &&
          c.n_dns_upstream == 4 && ((struct sockaddr_in *)&c.dns_upstream[0])->sin_addr.s_addr == inet_addr("10.9.9.9") &&
          c.dns_upstream[1].ss_family == AF_INET6 && ((struct sockaddr_in6 *)&c.dns_upstream[1])->sin6_scope_id == if_nametoindex(LOIF) &&
          ((struct sockaddr_in *)&c.dns_upstream[3])->sin_addr.s_addr == inet_addr("10.9.9.7"));
    /* another port, or another address of this machine with a dns listener on one address: not titer */
    CHECK(OK("listen 127.0.0.1:5353 dns\n") && config_dns_upstreams(&c, "c", rc, err, sizeof err) &&
          c.n_dns_upstream == 4 && ((struct sockaddr_in *)&c.dns_upstream[0])->sin_addr.s_addr == inet_addr("127.0.0.1"));
    CHECK(OK("listen 127.0.0.2:53 dns\n") && config_dns_upstreams(&c, "c", rc, err, sizeof err) &&
          ((struct sockaddr_in *)&c.dns_upstream[0])->sin_addr.s_addr == inet_addr("127.0.0.1"));
    /* all addresses: every address of this machine is titer */
    CHECK(OK("listen 0.0.0.0:53 dns\nopen_proxy yes\n") && config_dns_upstreams(&c, "c", rc, err, sizeof err) &&
          ((struct sockaddr_in *)&c.dns_upstream[0])->sin_addr.s_addr == inet_addr("10.9.9.9"));
    CHECK(OK("listen *:53 dns\nopen_proxy yes\n") && config_dns_upstreams(&c, "c", rc, err, sizeof err) &&
          ((struct sockaddr_in *)&c.dns_upstream[0])->sin_addr.s_addr == inet_addr("10.9.9.9"));
    CHECK(OK(L) && config_dns_upstreams(&c, "c", "/nonexistent", err, sizeof err) && !c.n_dns_upstream);  /* no dns listener */
    rc = tmpfile_with("nameserver 127.0.0.1\n");
    CHECK(OK("listen 127.0.0.1:53 dns\n") && !config_dns_upstreams(&c, "c", rc, err, sizeof err) &&
          strstr(err, "c: dns listener without dns_upstream, and ") && strstr(err, "names no DNS server other than titer itself"));
    CHECK(OK("listen 127.0.0.1:53 dns\n") && !config_dns_upstreams(&c, "c", "/nonexistent", err, sizeof err) &&
          strstr(err, "c: dns listener without dns_upstream: /nonexistent: No such file"));
    CHECK(OK("listen 127.0.0.1:53 dns\ndns_upstream 127.0.0.1\n") && !config_dns_upstreams(&c, "c", rc, err, sizeof err) &&
          strstr(err, "c: dns_upstream 127.0.0.1:53 is titer's own dns listener: queries would loop"));
    CHECK(OK("listen [::]:53 dns\nopen_proxy yes\ndns_upstream [::1]:53\n") && !config_dns_upstreams(&c, "c", rc, err, sizeof err));
    CHECK(OK("listen 127.0.0.1:53 dns\ndns_upstream 127.0.0.1:54\n") && config_dns_upstreams(&c, "c", rc, err, sizeof err) &&
          c.n_dns_upstream == 1);
    unlink(rc);
    /* called again with other listeners (a reload puts back those in use): resolv.conf read anew for
     * them, dns_upstream checked against them */
    rc = tmpfile_with("nameserver 127.0.0.1\nnameserver 10.9.9.9\n");
    CHECK(OK("listen 127.0.0.1:5353 dns\n") && config_dns_upstreams(&c, "c", rc, err, sizeof err) && c.n_dns_upstream == 2);
    ((struct sockaddr_in *)&c.listeners[0].addr)->sin_port = htons(53);
    CHECK(config_dns_upstreams(&c, "c", rc, err, sizeof err) && c.n_dns_upstream == 1 &&
          ((struct sockaddr_in *)&c.dns_upstream[0])->sin_addr.s_addr == inet_addr("10.9.9.9"));
    CHECK(OK("listen 127.0.0.1:5353 dns\ndns_upstream 127.0.0.1\n") && config_dns_upstreams(&c, "c", rc, err, sizeof err));
    ((struct sockaddr_in *)&c.listeners[0].addr)->sin_port = htons(53);
    CHECK(!config_dns_upstreams(&c, "c", rc, err, sizeof err) && strstr(err, "is titer's own dns listener"));
    unlink(rc);
}

/* the logins files are read by config_load (titer -t finds their mistakes): a broken one fails it */
static void logins_files(void)
{
    /* proves: F-ADMIN-LOGIN F-HTTPPROXY */
    char dir[] = "/tmp/titer-test-logins-XXXXXX", conf[96], users[96], e[256];
    CHECK(mkdtemp(dir) != NULL);
    snprintf(users, sizeof users, "%s/users", dir);
    snprintf(conf, sizeof conf, "%s/titer.conf", dir);
    FILE *f = fopen(users, "w");
    fputs("no colon here\n", f);
    fclose(f);
    static const char *const T[] = { "listen 127.0.0.1:3910 proxy\nproxy_users users\n",
                                     "listen 127.0.0.1:443 sni\nadmin 127.0.0.1:9100\nadmin_users users\n" };
    for (int i = 0; i < 2; i++) {
        f = fopen(conf, "w");
        fputs(T[i], f);
        fclose(f);
        e[0] = '\0';
        CHECK((!config_load(conf, &c, e, sizeof e) && strstr(e, "users:1: expected user:password")) ||
              (fprintf(stderr, "  %s: %s\n", T[i], e), 0));
    }
    unlink(users);
    unlink(conf);
    rmdir(dir);
}

static struct sockaddr_storage at(const char *ip, int port)
{
    struct sockaddr_storage ss = { 0 };
    struct sockaddr_in *a4 = (struct sockaddr_in *)&ss;
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;
    if (inet_pton(AF_INET, ip, &a4->sin_addr) == 1) {
        a4->sin_family = AF_INET;
        a4->sin_port = htons((uint16_t)port);
    } else if (inet_pton(AF_INET6, ip, &a6->sin6_addr) == 1) {
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons((uint16_t)port);
    }
    return ss;
}

/* titer's own sockets as destinations: every listener, the admin endpoint,
 * every spelling of a local address; UDP only for dns and quic listeners */
static void own_sockets(void)
{
    struct sockaddr_storage d;
    CHECK(OK("listen 127.0.0.1:3910 proxy\nlisten 127.0.0.1:5353 dns\nlisten 127.0.0.1:4433 quic\n"
             "admin 127.0.0.1:9180\n"));
#define OWN(ip, port, udp) (d = at(ip, port), config_own_socket(&c, &d, udp))
    CHECK(OWN("127.0.0.1", 9180, false) && !strcmp(OWN("127.0.0.1", 9180, false), "admin endpoint"));
    {   /* another loopback address: local where it is one of the machine's (Linux: all of 127/8; FreeBSD and
         * OpenBSD: only the addresses configured on lo0, 127.0.0.1 unless an alias is added) */
        struct sockaddr_storage a = at("127.0.0.2", 0);
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        bool here = fd >= 0 && bind(fd, (struct sockaddr *)&a, sizeof(struct sockaddr_in)) == 0;
        if (fd >= 0)
            close(fd);
        CHECK(!!OWN("127.0.0.2", 9180, false) == here);
    }
    CHECK(OWN("::ffff:127.0.0.1", 9180, false));            /* IPv4-mapped */
    CHECK(OWN("127.0.0.1", 3910, false) && !strcmp(OWN("127.0.0.1", 3910, false), "listener"));
    CHECK(!OWN("127.0.0.1", 3910, true));                  /* the proxy listener has no UDP socket */
    CHECK(OWN("127.0.0.1", 5353, false) && OWN("127.0.0.1", 5353, true));   /* dns: TCP and UDP */
    CHECK(OWN("127.0.0.1", 4433, true) && !OWN("127.0.0.1", 4433, false)); /* quic: UDP only */
    CHECK(!OWN("127.0.0.1", 9181, false));                 /* another port */
    CHECK(!OWN("192.0.2.1", 9180, false));                 /* not this machine's */
    CHECK(!OWN("127.0.0.1", 9180, true));                  /* the admin endpoint is TCP */
    CHECK(!OWN("::1", 1, false));
#undef OWN
}

/* the pages of failures and of TLS answers; the keys past the 64th of the once mask */

static void answers(void)
{
    /* proves: F-ERROR-PAGE */
    char page[64];
    snprintf(page, sizeof page, "/tmp/titer-test-epage-%d", (int)getpid());
    FILE *f = fopen(page, "w");
    fputs("<p>{{status}} {{reason}} {{detail}} {{host}}</p>", f);
    fclose(f);
    chmod(page, 0644);
    char t[256];
    snprintf(t, sizeof t, L "error_page %s\n", page);
    CHECK(OK(t) && !strcmp(c.error_page, page));
    snprintf(t, sizeof t, L "error_page %s\nerror_page %s\n", page, page);
    BAD(t, "'error_page' given twice");                 /* past bit 63 of the once mask */
    BAD(L "error_page http://x/page\n", "error_page 'http://x/page': expected a local file");
    BAD(L "error_page a b\n", "'error_page' takes exactly one value");
    /* proves: F-AUTH-PAGE */
    /* proves: F-LIMIT-PAGE */
    snprintf(t, sizeof t, L "auth_page %s\nlimit_page %s\n", page, page);
    CHECK(OK(t) && !strcmp(c.auth_page, page) && !strcmp(c.limit_page, page));
    snprintf(t, sizeof t, L "auth_page %s\nauth_page %s\n", page, page);
    BAD(t, "'auth_page' given twice");
    BAD(L "limit_page http://x/page\n", "limit_page 'http://x/page': expected a local file");
    BAD_LOADED(L "auth_page /nonexistent/titer-auth.html\n", "auth_page");
    unlink(page);
    CHECK(OK(L) && !c.error_page[0] && !c.auth_page[0] && !c.limit_page[0]);    /* the defaults */
}

/* the directives titer system apply acts on as root, as titer system apply finds them */
static void system_directives(void)
{
    CHECK(!config_has_system_directive(""));
    CHECK(!config_has_system_directive("listen 0.0.0.0:443 sni\n# firewall yes\nuser titer\n"));
    CHECK(!config_has_system_directive("listen x\n  #firewall yes\nfirewalls yes\nfirewall_ x\nmy_forwarding yes\n"));
    CHECK(!config_has_system_directive("listen x\nuser firewall\n"));
    CHECK(config_has_system_directive("firewall no"));
    CHECK(config_has_system_directive("listen x\n\t firewall yes\n"));
    CHECK(config_has_system_directive("listen x\r\n\rforwarding ipv4\r\n"));
    CHECK(config_has_system_directive("listen x\nfirewall_mark 7\n"));
    CHECK(config_has_system_directive("listen x\nfirewall_interfaces eth1 # lan\n"));
}

/* password_file= of the redis URLs: gathered once each from every directive, read when the whole file is loaded */
static void pwfiles(void)
{
    /* proves: F-REDIS-PWFILE */
    if (!FEAT_netsrc || !FEAT_lists || !FEAT_events || !FEAT_account || !FEAT_explicit)
        return;
    CHECK(OK(L "rules redis://titer@h/0/r?password_file=/etc/titer/redis.pw\n"
               "list ads redis://titer@h/0/ads?password_file=/etc/titer/redis.pw\n"
               "events redis://h/ev?password_file=/etc/titer/other.pw\n"
               "account_redis redis://h/acct\n") &&
          c.n_pwfiles == 2 && !strcmp(c.pwfiles[0], "/etc/titer/redis.pw") && !strcmp(c.pwfiles[1], "/etc/titer/other.pw"));
    CHECK(OK(L "proxy_users redis://u@h/users?password_file=/p.pw\n") && c.n_pwfiles == 1 &&
          !strcmp(c.proxy_users, "redis://u@h/users?password_file=/p.pw"));
    CHECK(OK(L "rules redis://:inline@h/r\n") && c.n_pwfiles == 0);
    BAD(L "rules redis://:inline@h/r?password_file=/p.pw\n", "credentials, not shown");
    BAD(L "rules redis://h/r?password_file=relative.pw\n", "absolute path");
    BAD(L "account_redis redis://titer@h/acct\n", "credentials, not shown");
    BAD(L "proxy_users redis://h/u?pw=1\n", "unknown parameter");
    char t[8192];
    int n = snprintf(t, sizeof t, L);
    for (int i = 0; i < 17; i++)
        n += snprintf(t + n, sizeof t - (size_t)n, "list l%d redis://h/k%d?password_file=/p%d.pw\n", i, i, i);
    BAD(t, "more than 16 password files");
    /* where the passwords go: once per scheme, user, host, port and file; 64 at most */
    n = snprintf(t, sizeof t, L "rules redis://titer@H/0/r?password_file=/p.pw\n");
    n += snprintf(t + n, sizeof t - (size_t)n, "rules redis://titer@h:6379/2/other?password_file=/p.pw\n");
    n += snprintf(t + n, sizeof t - (size_t)n, "list a redis://titer@h:6380/0/a?password_file=/p.pw\n");
    CHECK(OK(t) && c.n_pwfiles == 1 && c.n_pwkeys == 2 && !strcmp(c.pwkeys[0], "redis://titer@h:6379?password_file=/p.pw") &&
          !strcmp(c.pwkeys[1], "redis://titer@h:6380?password_file=/p.pw"));
    n = snprintf(t, sizeof t, L);
    for (int i = 0; i < 60; i++)
        n += snprintf(t + n, sizeof t - (size_t)n, "list l%d redis://h:%d/k?password_file=/p.pw\n", i, 7000 + i);
    for (int i = 0; i < 5; i++)
        n += snprintf(t + n, sizeof t - (size_t)n, "rules redis://h:%d/r?password_file=/p.pw\n", 8000 + i);
    BAD(t, "more than 64 Redis URLs with password_file");
    /* loaded: the file is read and checked; a missing or open file stops the reading */
    char dir[] = "/tmp/titer-cfgpw-XXXXXX", pw[64], text[512];
    CHECK(mkdtemp(dir) != NULL);
    snprintf(pw, sizeof pw, "%s/redis.pw", dir);
    snprintf(text, sizeof text, L "rules redis://titer@127.0.0.1:1/r?password_file=%s\n", pw);
    bool ok = config_load_text(text, "c", &c, err, sizeof err);
    CHECK(!ok && strstr(err, "password_file") && strstr(err, "No such file"));
    FILE *f = fopen(pw, "w");
    CHECK(f != NULL);
    if (f) {
        fputs("pw-from-the-file\n", f);
        fclose(f);
    }
    chmod(pw, 0644);
    ok = config_load_text(text, "c", &c, err, sizeof err);
    CHECK(!ok && strstr(err, "chmod 600") && !strstr(err, "pw-from-the-file"));
    chmod(pw, 0600);
    ok = config_load_text(text, "c", &c, err, sizeof err);
    CHECK(ok || (fprintf(stderr, "  loaded: %s\n", err), 0));
    unlink(pw);
    rmdir(dir);
}

static int sockopt(int fd, int level, int name)
{
    int v = -1;
    socklen_t l = sizeof v;
    return getsockopt(fd, level, name, &v, &l) == 0 ? v : -1;
}

/* keepalive: its values, bounds and off, and what config_keepalive sets on a TCP socket */
static void keepalive(void)
{
    /* proves: F-KEEPALIVE */
    CHECK(OK(L "keepalive 2s 1s 2\n"));
    CHECK_EQ(c.keepalive_idle_s, 2);
    CHECK_EQ(c.keepalive_intvl_s, 1);
    CHECK_EQ(c.keepalive_cnt, 2);
    CHECK(OK(L "keepalive 2m 30s 127\n"));
    CHECK_EQ(c.keepalive_idle_s, 120);
    CHECK_EQ(c.keepalive_intvl_s, 30);
    CHECK_EQ(c.keepalive_cnt, 127);
    CHECK(OK(L "keepalive 32767s 32767s 1\n"));
    CHECK_EQ(c.keepalive_idle_s, 32767);
    CHECK(OK(L "keepalive off\n"));
    CHECK_EQ(c.keepalive_cnt, 0);
    const char *want = "keepalive: expected off, or IDLE INTERVAL COUNT";
    BAD(L "keepalive 0s 1s 2\n", want);
    BAD(L "keepalive 1s 0s 2\n", want);
    BAD(L "keepalive 1s 1s 0\n", want);
    BAD(L "keepalive 1s 1s 128\n", want);
    BAD(L "keepalive 1500ms 1s 2\n", want);          /* the kernel counts whole seconds */
    BAD(L "keepalive 1s 2500ms 2\n", want);
    BAD(L "keepalive 32768s 1s 1\n", want);
    BAD(L "keepalive 1s 32768s 1\n", want);
    BAD(L "keepalive 1s 1s\n", want);
    BAD(L "keepalive 1s 1s 2 3\n", want);
    BAD(L "keepalive on\n", want);
    BAD(L "keepalive\n", want);
    BAD(L "keepalive 1s 1s 2\nkeepalive off\n", "'keepalive' given twice");

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    CHECK(OK(L "keepalive 2s 1s 3\n"));
    config_keepalive(fd, AF_INET, &c);
    CHECK(sockopt(fd, SOL_SOCKET, SO_KEEPALIVE) > 0);  /* on: 1 on Linux, the option's bit on the BSDs */
    CHECK_TCPOPT(fd, TCP_KEEPIDLE, 2);
    CHECK_TCPOPT(fd, TCP_KEEPINTVL, 1);
    CHECK_TCPOPT(fd, TCP_KEEPCNT, 3);
    /* no TCP_USER_TIMEOUT: it would end a receiver that keeps its window closed and answers the window probes
     *; the relay's keepalive check covers a peer gone with data waiting */
    CHECK_TCPOPT(fd, TCP_USER_TIMEOUT, 0);
    close(fd);
    fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd >= 0) {                                   /* a kernel without IPv6 has no such socket */
        CHECK(OK(L "keepalive 32767s 32767s 127\n"));
        config_keepalive(fd, AF_INET6, &c);
        CHECK(sockopt(fd, SOL_SOCKET, SO_KEEPALIVE) > 0);  /* on: 1 on Linux, the option's bit on the BSDs */
        CHECK_TCPOPT(fd, TCP_KEEPCNT, 127);
        CHECK_TCPOPT(fd, TCP_USER_TIMEOUT, 0);
        close(fd);
    }
    fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(OK(L "keepalive off\n"));
    config_keepalive(fd, AF_INET, &c);
    CHECK_EQ(sockopt(fd, SOL_SOCKET, SO_KEEPALIVE), 0);             /* off: nothing set */
    CHECK_TCPOPT(fd, TCP_USER_TIMEOUT, 0);
    close(fd);
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(OK(L "keepalive 2s 1s 3\n"));
    config_keepalive(fd, AF_UNIX, &c);                               /* not TCP: left alone */
    CHECK_EQ(sockopt(fd, SOL_SOCKET, SO_KEEPALIVE), 0);
    close(fd);
}

/* firewall_forward, firewall_bypass and firewall_ports all (feature firewall): parsed, refused, part of the plan */
static void forward_directives(void)
{
    if (!FEAT_firewall)
        return;
    /* proves: F-SYSCHANGE-FORWARD */
    CHECK(OK(L));
    CHECK(!c.fw_forward_deny && !c.fw_ports_all && !c.fw_quic_all && c.n_fw_bypass == 0);
    CHECK(OK(L "firewall_forward deny\nfirewall_ports all\nfirewall_quic_ports all\n"
               "firewall_bypass tcp/22 udp/51820 udp/60000-60010\n"));
    CHECK(c.fw_forward_deny && c.fw_ports_all && c.fw_quic_all && c.n_fw_ports == 0 && c.n_fw_bypass == 3);
    CHECK(c.fw_bypass[0].proto == 6 && c.fw_bypass[0].lo == 22 && c.fw_bypass[0].hi == 22);
    CHECK(c.fw_bypass[2].proto == 17 && c.fw_bypass[2].lo == 60000 && c.fw_bypass[2].hi == 60010);
    CHECK(sys_bypassed(&c, 17, 60005) && !sys_bypassed(&c, 17, 60011) && !sys_bypassed(&c, 6, 23) &&
          sys_bypassed_any(&c, 6) && sys_bypassed_any(&c, 17) && !sys_bypassed_any(&c, 1));
    CHECK(OK(L "firewall_forward allow\n") && !c.fw_forward_deny);
    CHECK(!c.fw_forward_strict);
    BAD(L "firewall_forward yes\n", "firewall_forward: expected allow, deny or deny strict");
    BAD(L "firewall_forward allow strict\n", "firewall_forward: expected allow, deny or deny strict");
    BAD(L "firewall_forward deny strict x\n", "firewall_forward: expected allow, deny or deny strict");
    BAD(L "firewall_forward strict\n", "firewall_forward: expected allow, deny or deny strict");
    CHECK(OK(L "firewall_forward deny strict\n") && c.fw_forward_deny && c.fw_forward_strict);
    CHECK(OK(L "firewall_forward deny\n") && c.fw_forward_deny && !c.fw_forward_strict);
    BAD(L "firewall_forward deny\nfirewall_forward allow\n", "given twice");
    BAD(L "firewall_ports all 443\n", "firewall_ports: all stands alone");
    BAD(L "firewall_quic_ports 443 all\n", "expected a port 1-65535");
    BAD(L "firewall_bypass\n", "firewall_bypass: expected 1-32");
    BAD(L "firewall_bypass tcp\n", "expected tcp/PORT or tcp/PORT-PORT");
    BAD(L "firewall_bypass tcp/\n", "expected tcp/PORT or tcp/PORT-PORT");
    BAD(L "firewall_bypass udp/65536\n", "expected udp/PORT or udp/PORT-PORT");
    BAD(L "firewall_bypass udp/10-9\n", "expected udp/PORT or udp/PORT-PORT");
    BAD(L "firewall_bypass udp/1-2-3\n", "expected udp/PORT or udp/PORT-PORT");
    BAD(L "firewall_bypass icmp/8\n", "expected tcp/PORT, udp/PORT (or PORT-PORT), a protocol's name");
    BAD(L "firewall_bypass sctp/9\n", "expected tcp/PORT, udp/PORT (or PORT-PORT), a protocol's name");
    BAD(L "firewall_bypass proto/256\n", "or proto/NUMBER (0-255)");
    BAD(L "firewall_bypass proto/\n", "or proto/NUMBER (0-255)");
    BAD(L "firewall_bypass GRE\n", "or proto/NUMBER (0-255)");
    BAD(L "firewall_bypass foo\n", "or proto/NUMBER (0-255)");
    /* ICMP of both families always passes; TCP and UDP are bypassed by port */
    BAD(L "firewall_bypass tcp/22 icmp\n", "firewall_bypass 'icmp': ICMP and ICMPv6 always pass");
    BAD(L "firewall_bypass icmpv6\n", "ICMP and ICMPv6 always pass");
    BAD(L "firewall_bypass ipv6-icmp\n", "ICMP and ICMPv6 always pass");
    BAD(L "firewall_bypass proto/1\n", "ICMP and ICMPv6 always pass");
    BAD(L "firewall_bypass proto/58\n", "ICMP and ICMPv6 always pass");
    BAD(L "firewall_bypass proto/6\n", "TCP and UDP are bypassed by port: tcp/PORT, udp/PORT");
    BAD(L "firewall_bypass udp\n", "expected udp/PORT or udp/PORT-PORT");
    /* a protocol as a whole: by name or number, only with deny strict (deny and allow pass every other protocol) */
    CHECK(OK(L "firewall_forward deny strict\nfirewall_bypass gre esp ah sctp ipip 6in4 udplite proto/253 tcp/22\n"));
    CHECK(c.n_fw_bypass == 9 && c.fw_bypass[0].proto == 47 && c.fw_bypass[4].proto == 4 &&
          c.fw_bypass[5].proto == 41 && c.fw_bypass[6].proto == 136 && c.fw_bypass[7].proto == 253 &&
          c.fw_bypass[7].lo == 0 && c.fw_bypass[7].hi == 0);
    CHECK(sys_bypassed(&c, 47, 0) && sys_bypassed(&c, 132, 0) && !sys_bypassed(&c, 33, 0) &&
          sys_bypassed_any(&c, 41) && !sys_bypassed_any(&c, 17));
    /* a protocol entry without deny strict is refused by the parse (titer -t, a load): without firewall yes too */
    BAD(L "firewall_forward deny\nfirewall_bypass gre\n",
        "firewall_bypass gre: only firewall_forward deny strict refuses protocols other than TCP and UDP");
    BAD(L "firewall_bypass proto/200\n", "firewall_bypass proto/200: only firewall_forward deny strict");
    CHECK(OK(L "firewall_forward deny strict\nfirewall_bypass proto/200\n") && sys_config_check(&c, "c", err, sizeof err));
    BAD(L "firewall_forward deny strict\nfirewall_bypass ipv6 6in4\n", "'6in4' overlaps an earlier entry");
    CHECK(fw_proto_lookup("ipv6") == 41 && fw_proto_lookup("6in4") == 41 && fw_proto_lookup("icmpv6") == 58 &&
          fw_proto_lookup("x") == -1 && !strcmp(fw_proto_name(132), "sctp") && fw_proto_name(200) == NULL);
    BAD(L "firewall_bypass tcp/100-200 tcp/200\n", "overlaps an earlier entry");
    CHECK(OK(L "firewall_bypass tcp/53 udp/53\n"));        /* the same port of two protocols */
    CHECK(config_has_system_directive("listen x\nfirewall_forward deny\n"));
    CHECK(config_has_system_directive("listen x\nfirewall_bypass tcp/22\n"));
}

int main(void)
{
    forward_directives();
    pwfiles();
    system_directives();
    answers();
    own_sockets();
    quic_listeners();
    dns_listeners();
    privacy();
    proxy_listeners();
    accounting();
    defaults();
    keepalive();
    directives();
    errors();
    logins_files();
    return T_DONE();
}
