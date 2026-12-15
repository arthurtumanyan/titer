/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The configuration in use (live.c): which changed settings a reload keeps (each fixed
 * directive alone, and every other directive not), that keeping them leaves the others
 * as read, and the versions: numbering, references, the users file read with each.
 */
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include "t.h"
#include "config.h"
#include "live.h"

static config a, b;
static char err[512];

#define L "listen 127.0.0.1:8443 transparent\nlisten 0.0.0.0:3910 proxy\nproxy_users %s\n"

static char users[64] = "/tmp/titer-test-live-XXXXXX";

static bool parse(config *c, const char *extra)
{
    char text[4096];
    snprintf(text, sizeof text, L "%s", users, extra);
    bool ok = config_parse(text, "c", c, err, sizeof err);
    if (!ok)
        fprintf(stderr, "  unexpected error: %s\n", err);
    return ok;
}

/* base and changed differ in one directive; want: the diff ("" = a reload applies it) */
static void one(const char *base, const char *changed, const char *want)
{
    char d[512];
    t_total++;
    if (!parse(&a, base) || !parse(&b, changed)) {
        t_fail++;
        return;
    }
    live_fixed_diff(&a, &b, d, sizeof d);
    if (strcmp(d, want)) {
        t_fail++;
        fprintf(stderr, "  '%s' -> '%s': got '%s', want '%s'\n", base, changed, d, want);
    }
    /* kept: no difference is left, and the setting has its old value again */
    live_fixed_keep(&a, &b);
    live_fixed_diff(&a, &b, d, sizeof d);
    CHECK_STR(d, "");
    if (want[0])
        CHECK(!memcmp(&a, &b, sizeof a));     /* only that directive differed */
}

int main(void)
{
    /* proves: F-RELOAD-CONF */
    int fd = mkstemp(users);
    CHECK(fd >= 0);
    CHECK(write(fd, "alice:secret\n", 13) == 13);
    close(fd);

    /* the settings only a new process applies */
    one("user nobody\n", "user daemon\n", "user");
    one("", "seccomp log\n", "seccomp");
    one("seccomp no\n", "seccomp yes\n", "seccomp");
    one("", "landlock no\n", "landlock");
    one("landlock no\n", "landlock yes\n", "landlock");
    one("", "workers 3\n", "workers");
    one("", "listen 127.0.0.1:9443 reverse\n", "listen");
    one("listen 127.0.0.1:9443 reverse\n", "listen 127.0.0.1:9443 reverse name=x\n", "listen");
    one("", "admin 127.0.0.1:9180\n", "admin");
    one("admin 127.0.0.1:9180\n", "admin 127.0.0.1:9181\n", "admin");
    one("", "admin_socket /run/titer/a.sock\n", "admin_socket");
    one("pid_file /run/a.pid\n", "pid_file /run/b.pid\n", "pid_file");
    one("", "error_log syslog\n", "error_log");
    one("", "access_log /var/log/a.log\n", "access_log");
    one("access_log /var/log/a.log\n", "access_log syslog\n", "access_log");
    one("access_log syslog\n", "", "access_log");
    one("", "classifier /run/cl.sock\n", "classifier");
    one("", "account_max 100\n", "account_max");
    one("", "account_clients no\n", "account_clients");
    one("", "account_redis redis://127.0.0.1/acct\n", "account_redis");
    one("", "account_interval 5s\n", "account_interval");
    one("", "client_address truncate\n", "client_address");
    one("client_address truncate\n", "client_address truncate 16\n", "client_address");
    one("client_address hash\n", "client_address hash /etc/k\n", "client_address");
    one("", "proxy_name edge1\n", "proxy_name");
    one("", "events unix:/run/ev.sock\n", "events");
    one("events unix:/run/ev.sock\n", "events unix:/run/ev2.sock\n", "events");
    /* several at once, in a fixed order */
    one("", "workers 2\nuser nobody\nproxy_name x\n", "user, workers, proxy_name");

    /* a small buffer: the names that fit, each whole */
    {
        char d[16];
        CHECK(parse(&a, "") && parse(&b, "user nobody\nworkers 2\nproxy_name x\n"));
        live_fixed_diff(&a, &b, d, sizeof d);
        CHECK_STR(d, "user, workers");          /* 13 bytes; ", proxy_name" does not fit */
        live_fixed_diff(&a, &b, d, 13);
        CHECK_STR(d, "user");                   /* "user, workers" needs 14 with its NUL */
        live_fixed_diff(&a, &b, d, 14);
        CHECK_STR(d, "user, workers");
        live_fixed_diff(&a, &b, d, 4);
        CHECK_STR(d, "");                       /* "user" needs 5 */
        live_fixed_diff(&a, &b, d, 5);
        CHECK_STR(d, "user");
    }

    /* the ones a reload applies */
    one("", "max_connections 100\n", "");
    one("", "max_connections_per_client 5\n", "");
    one("", "hello_timeout 1s\n", "");
    one("", "connect_timeout 1s\n", "");
    one("", "idle_timeout 1s\n", "");
    if (FEAT_upgrade)
        one("", "upgrade_timeout 1s\n", "");
    one("", "drain_timeout 1s\n", "");
    one("", "hello_max 4096\n", "");
    one("", "rules /etc/titer/r.rules\n", "");
    one("", "list ads /etc/titer/ads.txt\n", "");
    one("", "default deny\n", "");
    one("", "log_level debug\n", "");
    one("access_log /var/log/a.log\n", "access_log /var/log/b.log json\n", "");
    one("", "health_check tcp\nhealth_interval 3s\nhealth_timeout 1s\nhealth_rise 3\nhealth_fall 4\n", "");
    one("", "source_interval 5s\nsource_timeout 1s\nredis_channel ch\n", "");
    one("classifier /run/cl.sock\n", "classifier /run/cl.sock\nclassifier_timeout 1s\nclassifier_ttl 1m\n", "");
    one("", "open_proxy yes\n", "");
    one("", "dns_access_log no\n", "");

    /* keep: the reloaded values stay next to the kept ones */
    CHECK(parse(&a, "workers 2\naccess_log /var/log/a.log\n"));
    CHECK(parse(&b, "workers 5\nidle_timeout 7s\naccess_log /var/log/b.log json\n"));
    live_fixed_keep(&a, &b);
    CHECK_EQ(b.workers, 2);
    CHECK_EQ(b.idle_timeout_ms, 7000);
    CHECK_STR(b.access_log, "/var/log/b.log");
    CHECK(b.access_log_json);
    /* a changed kind keeps the old file, and its format */
    CHECK(parse(&a, "access_log /var/log/a.log\n"));
    CHECK(parse(&b, "access_log syslog json\n"));
    live_fixed_keep(&a, &b);
    CHECK_STR(b.access_log, "/var/log/a.log");
    CHECK(!b.access_log_json);

    /* versions */
    CHECK(live_acquire() == NULL);
    CHECK_EQ(live_version(), 0);
    CHECK(parse(&a, "idle_timeout 1s\n"));
    const config *v1 = live_new(&a, err, sizeof err);
    CHECK(v1 && v1->idle_timeout_ms == 1000);
    CHECK(live_users(v1) && px_users_check(live_users(v1), "alice", "secret"));
    CHECK(!px_users_check(live_users(v1), "alice", "wrong"));
    live_publish(v1);
    CHECK_EQ(live_version(), 1);
    const config *held = live_acquire();            /* a connection accepted now */
    CHECK(held == v1);
    const px_users *taken = live_users_take(held);  /* a login being checked while the logins change */
    CHECK(taken && live_logins(held));
    /* the users file changes: the next version has the new logins, the held one the old */
    fd = open(users, O_WRONLY | O_TRUNC);
    CHECK(fd >= 0 && write(fd, "bob:pw\n", 7) == 7);
    close(fd);
    CHECK(parse(&b, "idle_timeout 2s\n"));
    const config *v2 = live_new(&b, err, sizeof err);
    CHECK(v2 != NULL);
    live_publish(v2);
    CHECK_EQ(live_version(), 2);
    const config *now = live_acquire();
    CHECK(now == v2 && now->idle_timeout_ms == 2000);
    CHECK(px_users_check(live_users(now), "bob", "pw") && !px_users_check(live_users(now), "alice", "secret"));
    /* the held version keeps its settings and that it asks for logins, but no table of them (they are checked
     * against the current one; at 1000000 users each table is 214 MB); a login in progress keeps its own */
    CHECK(held->idle_timeout_ms == 1000 && live_logins(held) && !live_users(held) && !live_users_take(held));
    CHECK(px_users_check(taken, "alice", "secret"));
    live_users_drop(taken);                         /* the last reference: v1's table is freed (ASan) */
    CHECK(live_retain(held) == held);
    live_release(held);
    live_release(held);                             /* the last reference: v1 is freed (ASan) */
    live_release(now);
    /* a users file that cannot be read: no version */
    unlink(users);
    CHECK(live_new(&b, err, sizeof err) == NULL);
    CHECK(strstr(err, users) != NULL);
    live_shutdown();
    CHECK(live_acquire() == NULL);
    live_release(NULL);
    return T_DONE();
}
