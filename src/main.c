/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <getopt.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <errno.h>
#include <signal.h>
#include <sys/resource.h>
#include <unistd.h>

#include <libgen.h>

#include "pfnat.h"
#include "account.h"
#include "admin.h"
#include "clientaddr.h"
#include "config.h"
#include "inthost.h"
#include "ctl.h"
#include "dns.h"
#include "quicrelay.h"
#include "egress.h"
#include "events.h"
#include "feature.h"
#if FEAT_firewall
#include "fwlog.h"
#endif
#include "live.h"
#include "log.h"
#include "priv.h"
#include "proxy.h"
#include "rules.h"
#include "landlock.h"
#include "seccomp.h"
#include "fetch.h"
#include "sources.h"
#include "sysd.h"
#include "titer.h"
#include "licences.h"
#include "syschange.h"
#include "upgrade.h"

#define DEFAULT_CONFIG TITER_CONF_DEFAULT

static void usage(FILE *f, const char *argv0)
{
    fprintf(f,
        "usage: %s [-c FILE] [--no-system-changes] [-t] [-m FACTS] [-V] [--licences] [-h]\n"
        "       %s ctl [-s SOCKET | -c CONFIG] COMMAND [ARGS...]   (the same as titerctl)\n"
        "       %s system show|apply|undo|status [OPTIONS]   (the system changes; titer system --help)\n"
        "  -c, --config FILE   configuration file (default " DEFAULT_CONFIG ")\n"
        "      --no-system-changes  require a non-root user and refuse firewall or forwarding changes\n"
        "  -t, --test          check the configuration and rules, then exit\n"
        "  -m, --match FACTS   print the rule that decides a connection with these facts,\n"
        "                      e.g. \"host www.example.com client 10.0.0.5 time wed 10:00\"\n"
        "  -V, --version       print the version and exit\n"
        "      --licences      print the licence and the third-party notices and exit\n"
        "  -h, --help          print this help and exit\n", argv0, argv0, argv0);
}

static void on_stop(int sig, siginfo_t *si, void *uc)
{
    (void)uc;
    proxy_signal_from(sig, si ? si->si_code : 1, si ? (int)si->si_pid : 0, si ? (unsigned)si->si_uid : 0);
    sysd_notify("STOPPING=1");
    if (sig == SIGTERM && proxy_term())         /* during a drain: it ends the drain's way, bounded */
        return;
    proxy_stop();
}

static void on_reload(int sig)
{
    (void)sig;
    sources_reload();
}

static void on_upgrade(int sig)
{
    (void)sig;
    proxy_upgrade();
}

/* Each connection needs up to 6 descriptors (2 sockets, 2 pipes), each quic flow 2 (max_connections
 * of them besides the connections), dns listeners one per forwarded query and TCP client; each worker
 * keeps up to PROXY_PIPE_POOL empty pipes (2 descriptors each) for its next connections. */
/* OpenBSD: pledge(2) is in effect (titer.conf(5) seccomp). setrlimit(2) needs the "proc" promise, which titer
 * does not keep: a reload leaves the open-file limit as the start set it and only warns. */
static bool g_pledged;

static void raise_fd_limit(const config *c)
{
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0)
        return;
    bool quic = false, dns = false;
    for (uint32_t i = 0; i < c->n_listeners; i++) {
        quic |= c->listeners[i].mode == LM_QUIC;
        dns |= c->listeners[i].mode == LM_DNS;
    }
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    rlim_t workers = c->workers ? c->workers : cpus > 0 ? (rlim_t)cpus : 1;
    rlim_t need = (rlim_t)c->max_connections * (quic ? 8 : 6) + (dns ? DNS_PENDING + DNS_TCP_CLIENTS : 0) +
                  workers * PROXY_PIPE_POOL * 2 + 64;
    rlim_t want = need + 960;
    if (g_pledged)
        want = rl.rlim_cur;
    if (want > rl.rlim_max) {
        /* started as root (OpenWrt's procd, a container's titer as root): the hard limit raised too, before the user
         * switch; otherwise (EPERM) up to the hard limit the service manager set (LimitNOFILE= of titer.service) */
        struct rlimit up = { want, want };
        if (setrlimit(RLIMIT_NOFILE, &up) == 0)
            rl = up;
        else
            want = rl.rlim_max;
    }
    if (rl.rlim_cur < want) {
        rl.rlim_cur = want;
        setrlimit(RLIMIT_NOFILE, &rl);
    }
#if defined(__FreeBSD__)
    const char *cap = "; the system caps a process at sysctl kern.maxfilesperproc";
#elif defined(__OpenBSD__)
    const char *cap = "; the system caps it at sysctl kern.maxfiles, and the login class titer starts in (openfiles "
                      "in login.conf(5)) at its own";
#else
    const char *cap = "";
#endif
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < need)
        log_warn("open-file limit %llu is low for max_connections %u%s (needs about %llu)%s",
                 (unsigned long long)rl.rlim_cur, c->max_connections,
                 quic && dns ? " with quic and dns listeners" : quic ? " with quic listeners" : dns ? " with dns listeners" : "",
                 (unsigned long long)need, cap);
}

/* A reload: what is shared outside the versions of live.h (the connections take the rest from
 * their own). A failure keeps that part as it was; the reload goes on. */
static void on_config(const config *c)
{
    char err[512];
    log_set_level(c->log_level);
    raise_fd_limit(c);
    if (!proxy_reconfigure(c, err, sizeof err))
        log_warn("%s", err);
    if (!access_log_reopen(c->access_log, err, sizeof err)) {
        landlock_explain(err, sizeof err);
        log_warn("%s; the access log stays in the file open until now", err);
    }
}

static bool bundle_sandbox(const config *c)
{
    (void)c;
    return true;
}

int main(int argc, char **argv)
{
    enum { OPT_NO_SYSTEM_CHANGES = 256 };
    static const struct option longopts[] = {
        { "config",  required_argument, NULL, 'c' },
        { "no-system-changes", no_argument, NULL, OPT_NO_SYSTEM_CHANGES },
        { "test",    no_argument,       NULL, 't' },
        { "match",   required_argument, NULL, 'm' },
        { "version", no_argument,       NULL, 'V' },
        { "licences", no_argument,      NULL, 'L' },
        { "licenses", no_argument,      NULL, 'L' },
        { "help",    no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 } };
    if (argc > 0 && !strcmp(basename(argv[0]), "titerctl"))
        return ctl_main(argc, argv);
    if (argc > 1 && !strcmp(argv[1], "ctl"))     /* titer ctl ...: titerctl without the link (a static binary) */
        return ctl_main(argc - 1, argv + 1);
    if (argc > 2 && !strcmp(argv[1], "system") && !strcmp(argv[2], "needs-root"))   /* as the service's user */
        return priv_needs_root_main(argc - 1, argv + 1);
    if (argc > 2 && !strcmp(argv[1], "system") && !strcmp(argv[2], "run-as"))   /* root's scripts, as the user */
        return priv_run_as_main("titer system run-as", argc - 2, argv + 2);
    if (argc > 1 && !strcmp(argv[1], "system"))        /* the system changes and their journal, as root */
        return sys_main(argc - 1, argv + 1);
    const char *conf_path = DEFAULT_CONFIG;
    bool no_system_changes = false;
    bool test_only = false;
    const char *match = NULL;
    int o;
    while ((o = getopt_long(argc, argv, "c:tm:Vh", longopts, NULL)) != -1) {
        switch (o) {
        case 'c': conf_path = optarg; break;
        case OPT_NO_SYSTEM_CHANGES: no_system_changes = true; break;
        case 't': test_only = true; break;
        case 'm': match = optarg; break;
        case 'V':
            printf("%s %s\nfeatures: %s\n", TITER_NAME, TITER_VERSION, TITER_FEATURES);
            if (*titer_build_note())
                printf("build: %s\n", titer_build_note());
#ifdef TITER_PF_ANCHOR
            printf("pf anchor: %s (a test build: titer system apply loads this anchor, not titer)\n", TITER_PF_ANCHOR);
#endif
            return 0;
        case 'L':
            if (licences_print(stdout) != 0) {
                perror("titer: --licences");
                return 1;
            }
            return 0;
        case 'h': usage(stdout, argv[0]); return 0;
        default:  usage(stderr, argv[0]); return 2;
        }
    }
    if (optind != argc) {
        fprintf(stderr, "%s: unexpected argument '%s'\n", argv[0], argv[optind]);
        usage(stderr, argv[0]);
        return 2;
    }
    if (no_system_changes) {
        if (geteuid() == 0) {
            fprintf(stderr, "titer: --no-system-changes requires a non-root user\n");
            return 1;
        }
        config_disable_system_changes();
    }

    static config cfg;
    char err[1536];
    if (!priv_service_start(err, sizeof err)) {   /* before anything is read: root binds ports and nothing else */
        fprintf(stderr, "titer: %s\n", err);
        return 1;
    }
    if (!upgrade_init(argv, err, sizeof err)) {
        fprintf(stderr, "titer: %s\n", err);
        return 1;
    }
    (void)proxy_started();                      /* the service's start: now, unless the titer before handed it over */
    if (!config_load(conf_path, &cfg, err, sizeof err)) {
        fprintf(stderr, "titer: %s\n", err);
        return 1;
    }
    if (!clientaddr_init(&cfg, err, sizeof err) || !priv_check(&cfg, err, sizeof err)) {   /* before -t */
        fprintf(stderr, "titer: %s\n", err);
        return 1;
    }
    ruleset *rs = sources_build(&cfg, err, sizeof err);
    if (!rs) {
        fprintf(stderr, "titer: %s\n", err);
        return 1;
    }
    if (match) {
        static facts_buf fb;
        if (!facts_parse(match, minute_of_week_now(), &fb, err, sizeof err)) {
            fprintf(stderr, "titer: --match: %s\n", err);
            rules_free(rs);
            return 2;
        }
        bool dns = false;                               /* a query to a dns listener: only its own rules */
        for (uint32_t i = 0; i < cfg.n_listeners && fb.f.listener; i++)
            dns |= cfg.listeners[i].mode == LM_DNS && !strcmp(cfg.listeners[i].name, fb.f.listener);
        sbuf out;
        sbuf_init(&out, 1 << 16);
        unsigned ik = fb.f.host ? inthost_kind(&cfg, fb.f.host) : 0;
        if (ik)                                         /* the router's own names: no rule ever sees them */
            sbuf_printf(&out, "%s is the router's own name (%s): answered by titer before any rule, never relayed%s\n",
                        fb.f.host, ik == IH_PAGES ? "pages_host" : inthost_label(ik), dns ? "; a dns listener answers it with titer's address" : "");
        else
            rules_explain(rs, &fb, dns, cfg.default_verdict, &out);
        fwrite(out.p ? out.p : "", 1, out.len, stdout);
        sbuf_free(&out);
        rules_free(rs);
        return 0;
    }
    if (test_only) {
        if (FEAT_explicit && cfg.proxy_users[0] &&
            (strstr(cfg.proxy_users, "://") || strstr(cfg.proxy_user_features, "://"))) {
            px_users *u = sources_users(&cfg, err, sizeof err);     /* files were read by config_load */
            if (!u) {
                fprintf(stderr, "titer: %s\n", err);
                rules_free(rs);
                return 1;
            }
            px_users_free(u);
        }
#ifdef __OpenBSD__
        for (size_t i = 0; i < rules_count(rs); i++)    /* a mark: the routing table must exist (proxy.c) */
            if (rules_get(rs, i)->has_mark && !proxy_rtable_ok(rules_get(rs, i)->mark, err, sizeof err)) {
                fprintf(stderr, "titer: %s: %s\n", rules_origin(rs, rules_get(rs, i)), err);
                rules_free(rs);
                return 1;
            }
#endif
        printf("titer: configuration %s is valid: %u listener(s), %zu rule(s) from %u file(s)", conf_path,
               cfg.n_listeners, rules_count(rs), cfg.n_rule_files);
        if (rules_list_count(rs))
            printf(", %zu list(s) with %zu name(s)", rules_list_count(rs), rules_list_names(rs));
        printf("\n");
        for (uint32_t i = 0; i < cfg.n_listeners; i++) {
            char dw[512];
            if (config_divert_warning(&cfg, i, dw, sizeof dw))
                fprintf(stderr, "titer: warning: %s\n", dw);
            if (config_lowport_warning(&cfg, i, dw, sizeof dw))
                fprintf(stderr, "titer: warning: %s\n", dw);
        }
        for (unsigned k = 0;; k++) {
            char iw[512];
            if (!config_inthost_warning(&cfg, k, iw, sizeof iw))
                break;
            fprintf(stderr, "titer: warning: %s\n", iw);
        }
        char warn[512];
        if (admin_no_login_warning(&cfg, warn, sizeof warn))
            fprintf(stderr, "titer: warning: %s\n", warn);
        rules_free(rs);
        return 0;
    }
    rules_publish(rs);
    const config *lc = live_new(&cfg, err, sizeof err);     /* the version the workers and reloads start with */
    if (!lc) {
        fprintf(stderr, "titer: %s\n", err);
        rules_shutdown();
        return 1;
    }
    live_publish(lc);
    sys_start_check(&cfg);          /* a firewall asked for, but not loaded by titer system apply */
    if (!proxy_check_supported(&cfg, err, sizeof err)) {
        fprintf(stderr, "titer: %s\n", err);
        rules_shutdown();
        return 1;
    }
    if (!log_init(cfg.log_level, !getenv("JOURNAL_STREAM") && !getenv("INVOCATION_ID"), cfg.error_syslog,
                  err, sizeof err)) {
        fprintf(stderr, "titer: %s\n", err);
        rules_shutdown();
        return 1;
    }
    raise_fd_limit(&cfg);
    priv_warn_files(&cfg, priv_uid(&cfg));
    log_file_owner(priv_uid(&cfg));                     /* logs and pid_file made as root: for that user */
    if (!access_log_open(cfg.access_log, err, sizeof err)) {
        fprintf(stderr, "titer: %s\n", err);
        rules_shutdown();
        return 1;
    }
    sysd_init();                                        /* before the user switch */
    sysd_sock *handed;
    size_t n_handed;
    bool listening = sysd_listen_fds(&cfg, &handed, &n_handed, err, sizeof err) &&
                     proxy_listen(&cfg, handed, n_handed, err, sizeof err) && dns_open(&cfg, err, sizeof err) &&
                     quic_open(&cfg, err, sizeof err);
    free(handed);
    if (!listening) {
        fprintf(stderr, "titer: %s\n", err);
        rules_shutdown();
        return 1;
    }
    if (!account_init(cfg.account_max, cfg.account_clients)) {
        fprintf(stderr, "titer: account_max %u: out of memory\n", cfg.account_max);
        rules_shutdown();
        return 1;
    }
    if (cfg.pid_file[0] && !upgrade_pid_file(cfg.pid_file, err, sizeof err)) {
        fprintf(stderr, "titer: %s\n", err);
        rules_shutdown();
        return 1;
    }
    /* everything that may need root is open: switch the user, restrict the file system access and
     * install the system call filter before any thread starts */
    ruleset *now = rules_acquire();
#if FEAT_firewall
    fwlog_open(&cfg);                                   /* NFLOG needs CAP_NET_ADMIN: before the user switch */
#endif
    for (uint32_t i = 0; i < cfg.n_listeners; i++) {
        char dw[512];
        if (config_divert_warning(&cfg, i, dw, sizeof dw))
            log_warn("%s", dw);
        if (config_lowport_warning(&cfg, i, dw, sizeof dw))
            log_warn("%s", dw);
    }
    for (unsigned k = 0;; k++) {
        char iw[512];
        if (!config_inthost_warning(&cfg, k, iw, sizeof iw))
            break;
        log_warn("%s", iw);
    }
#ifdef __FreeBSD__
    pfnat_open();                                       /* /dev/pf belongs to root: before the user switch */
    for (uint32_t i = 0; i < cfg.n_listeners; i++)
        if ((cfg.listeners[i].mode == LM_TRANSPARENT || cfg.listeners[i].mode == LM_TPROXY ||
             cfg.listeners[i].mode == LM_QUIC) && pfnat_why())
            log_warn("listener %s: the original destinations of pf rdr-to are not readable: %s", cfg.listeners[i].name[0] ?
                     cfg.listeners[i].name : "(transparent)", pfnat_why());
#endif
    bool dropped = admin_open(&cfg, err, sizeof err);
    upgrade_close_rest();
    bool marks = false, devs = false;                   /* OpenBSD: the pledge keeps "wroute" (and "route" for a dev)
                                                         * for them (pledge.c) */
    for (size_t i = 0; now && i < rules_count(now); i++) {
        marks |= rules_get(now, i)->has_mark;
        devs |= rules_get(now, i)->dev[0] != 0;
    }
    seccomp_route(marks);                               /* what the previous titer handed over and is not used */
    seccomp_route_dev(devs);
    bool quic = false;                                  /* OpenBSD: "recvfd" for titer-opener's sockets */
    for (uint32_t i = 0; i < cfg.n_listeners; i++)
        quic |= cfg.listeners[i].mode == LM_QUIC;
    seccomp_recvfd(quic);
#ifdef __OpenBSD__
    egress_prepare(devs);
#endif
    dropped = dropped && priv_drop(&cfg, now, err, sizeof err) && bundle_sandbox(&cfg) &&
              landlock_apply(cfg.landlock, &cfg, conf_path, upgrade_inherited(), err, sizeof err) &&
              seccomp_apply(cfg.seccomp, upgrade_inherited(), err, sizeof err);
#ifdef __OpenBSD__
    g_pledged = dropped && cfg.seccomp != SC_NO;
#endif
    rules_release(now);
    if (!dropped || !events_start(&cfg, err, sizeof err) || !dns_start(err, sizeof err) ||
        !quic_start(err, sizeof err)) {
        landlock_explain(err, sizeof err);              /* the new titer of an upgrade: the old one's rules */
        fprintf(stderr, "titer: %s\n", err);
        dns_stop();
        quic_stop();
        events_stop();
        admin_stop();
        rules_shutdown();
        return 1;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = on_stop;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sa.sa_flags = 0;
    sa.sa_handler = SIG_IGN;
    sigaction(SIGPIPE, &sa, NULL);
    lc = live_acquire();
    bool started = sources_start(lc, conf_path, proxy_check_rules, on_config);
    live_release(lc);
    if (!started) {
        fprintf(stderr, "titer: cannot start the rule-reload thread\n");
        admin_stop();
        dns_stop();
        quic_stop();
        events_stop();
        rules_shutdown();
        return 1;
    }
    if (!admin_start(err, sizeof err)) {
        fprintf(stderr, "titer: %s\n", err);
        sources_stop();
        dns_stop();
        quic_stop();
        events_stop();
        rules_shutdown();
        return 1;
    }
    sa.sa_handler = on_reload;
    sigaction(SIGHUP, &sa, NULL);
    sa.sa_handler = on_upgrade;
    sigaction(SIGUSR2, &sa, NULL);
    int rc = proxy_run(&cfg);
    sources_stopping();                         /* a titerctl reload in a slow fetch would hold admin_stop */
    admin_stop();
    dns_stop();
    quic_stop();
    sources_stop();
    proxy_free();                               /* after the last reload could reconfigure the limits */
    events_stop();
    account_free();
    upgrade_pid_file_end(cfg.pid_file);
    access_log_close();
    rules_shutdown();
    live_shutdown();
    return rc;
}
