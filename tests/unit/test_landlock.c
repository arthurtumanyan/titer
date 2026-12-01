/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Landlock (src/landlock.c). First the rules titer derives from a configuration: the directory
 * of every file it reads again, writes or removes, with the rights each needs and no more, the
 * system directories, and nothing for settings that are off. Then the kernel, in child
 * processes: what the rules allow works, reading, writing and removing elsewhere is refused
 * (EACCES), with ABI 6 signals and abstract unix sockets outside the domain are refused too,
 * landlock no restricts nothing, a binary upgrade adds a rule set until the kernel's limit and
 * then keeps the inherited ones, a fresh start at that limit is an error, and a refused reload
 * gets a note that names Landlock (not under valgrind, which does not know the calls).
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <linux/filter.h>
#include <linux/seccomp.h>

#include "t.h"
#include "feature.h"
#include "config.h"
#include "landlock.h"

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define SANITIZED 1
#endif
#endif

#define LL_R (LL_READ_FILE | LL_READ_DIR)

static char dir[64], p_conf[160], p_rules[160], p_lists[160], p_log[160], p_pid[160], p_sock[160], p_users[160],
    p_out[160];
static config cfg;
static char err[512];

static const ll_rule *find(const ll_rule *r, size_t n, const char *path)
{
    for (size_t i = 0; i < n; i++)
        if (!strcmp(r[i].path, path))
            return &r[i];
    return NULL;
}

static uint64_t access_of(const ll_rule *r, size_t n, const char *path)
{
    const ll_rule *x = find(r, n, path);
    return x ? x->access : 0;
}

/* the rules on path with exactly these rights (a directory may have several rules) */
static unsigned count_rules(const ll_rule *r, size_t n, const char *path, uint64_t access)
{
    unsigned c = 0;
    for (size_t i = 0; i < n; i++)
        c += !strcmp(r[i].path, path) && r[i].access == access;
    return c;
}

static bool has_rule(const ll_rule *r, size_t n, const char *path, uint64_t access)
{
    return count_rules(r, n, path, access) > 0;
}

static bool under_valgrind(void)
{
    FILE *m = fopen("/proc/self/maps", "r");
    char line[512];
    bool vg = false;
    while (m && !vg && fgets(line, sizeof line, m))
        vg = strstr(line, "vgpreload") != NULL;
    if (m)
        fclose(m);
    return vg;
}

/* runs body in a child with stderr in a pipe; returns its wait status, the start of its stderr in out */
static int child(int (*body)(void), char *out, size_t outlen)
{
    int p[2];
    if (pipe(p) != 0)
        return -1;
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        close(p[0]);
        dup2(p[1], 2);
        _exit(body());
    }
    close(p[1]);
    size_t n = 0;
    char rest[4096];
    for (ssize_t k; (k = n + 1 < outlen ? read(p[0], out + n, outlen - 1 - n) : read(p[0], rest, sizeof rest)) > 0;)
        n += n + 1 < outlen ? (size_t)k : 0;
    out[n] = '\0';
    close(p[0]);
    int st = -1;
    waitpid(pid, &st, 0);
    return st;
}

static void put(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

static int abi(void) { return (int)syscall(__NR_landlock_create_ruleset, NULL, 0, 1u); }

/* errno of opening path with flags, 0 when it opens */
static int try_open(const char *path, int flags)
{
    int fd = open(path, flags | O_CLOEXEC, 0640);
    if (fd < 0)
        return errno;
    close(fd);
    return 0;
}

static int sub(const char *d, const char *name, char *out)
{
    return snprintf(out, 160, "%.120s/%.30s", d, name);   /* the paths of this test are short */
}

/* the rules in force: what titer needs works, the rest is refused */
static int enforced(void)
{
    char p[160];
    if (!landlock_apply(true, &cfg, p_conf, false, err, sizeof err))
        return 10;
    if (strcmp(getenv("TITER_LANDLOCK") ? getenv("TITER_LANDLOCK") : "", "yes"))
        return 11;
    if (try_open(p_conf, O_RDONLY) || try_open(p_rules, O_RDONLY) || try_open(p_users, O_RDONLY))
        return 12;                                  /* read again by a reload */
    sub(p_lists, "a.list", p);
    if (try_open(p, O_RDONLY) || try_open(p_lists, O_RDONLY | O_DIRECTORY))
        return 13;                                  /* a list directory: its files and itself */
    if (try_open("/etc/hosts", O_RDONLY))
        return 14;
    if (try_open(p_out, O_RDONLY) != EACCES)        /* elsewhere: refused */
        return 15;
    sub(dir, "conf/new.rules", p);
    if (try_open(p, O_WRONLY | O_CREAT) != EACCES || try_open(p_conf, O_WRONLY) != EACCES)
        return 16;                                  /* the conf directory is read only */
    sub(dir, "log/access.log.1", p);
    if (try_open(p_log, O_WRONLY | O_APPEND | O_CREAT) || try_open(p, O_WRONLY | O_APPEND | O_CREAT))
        return 17;                                  /* the log, also a new one after a rotation */
    if (try_open(p_log, O_RDONLY) != EACCES || unlink(p) == 0)
        return 18;                                  /* but neither read nor removed */
    if (try_open(p_pid, O_WRONLY | O_CREAT | O_TRUNC) || unlink(p_pid) != 0 || unlink(p_sock) != 0)
        return 19;                                  /* the pid file again (upgrade), both removed at the stop */
    if (unlink(p_conf) == 0 || errno != EACCES)
        return 20;
    struct sockaddr_un su = { .sun_family = AF_UNIX };
    int us = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    snprintf(su.sun_path, sizeof su.sun_path, "%s/run/new.sock", dir);
    if (us < 0 || bind(us, (struct sockaddr *)&su, sizeof su) != 0)
        return 24;                                  /* another admin socket after an upgrade */
    close(us);
    us = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    snprintf(su.sun_path, sizeof su.sun_path, "%s/conf/new.sock", dir);
    if (us < 0 || bind(us, (struct sockaddr *)&su, sizeof su) == 0 || errno != EACCES)
        return 25;
    close(us);
    sub(dir, "out/new", p);
    if (mkdir(p, 0700) == 0 || errno != EACCES)
        return 21;
    sub(dir, "log/new", p);
    if (mkdir(p, 0700) != 0)                    /* a new access log directory beneath the old one */
        return 23;
    if (abi() >= 6 && (kill(getppid(), 0) == 0 || errno != EPERM))
        return 22;                                  /* scoped: no signals out of the domain */
    return 0;
}

/* abstract unix sockets outside the domain (ABI 6): the parent listens on one */
static int abstract(void)
{
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    int n = snprintf(a.sun_path + 1, sizeof a.sun_path - 1, "titer-test-landlock-%ld", (long)getppid());
    socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + (size_t)n);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&a, len) != 0)
        return 10;                                  /* reachable before */
    close(fd);
    if (!landlock_apply(true, &cfg, p_conf, false, err, sizeof err))
        return 11;
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    return fd >= 0 && connect(fd, (struct sockaddr *)&a, len) != 0 && errno == EPERM ? 0 : 12;
}

/* a kernel without Landlock: a seccomp filter answers the probe with ENOSYS */
static int nolandlock(void)
{
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_landlock_create_ruleset, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { .len = 4, .filter = f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog))
        return 10;
    if (!landlock_apply(true, &cfg, p_conf, false, err, sizeof err))
        return 11;
    return !try_open(p_out, O_RDONLY) && !getenv("TITER_LANDLOCK") ? 0 : 12;
}

static int none(void)
{
    if (!landlock_apply(false, &cfg, p_conf, false, err, sizeof err))
        return 10;
    return !try_open(p_out, O_RDONLY) && !getenv("TITER_LANDLOCK") ? 0 : 11;
}

/* a binary upgrade: each new titer adds a rule set (the kernel nests at most 16); at the limit
 * the inherited ones stay. A titer not started by an upgrade fails there with the reason. */
static int upgraded(void)
{
    int i;
    for (i = 0; i < 40; i++) {
        if (!landlock_apply(true, &cfg, p_conf, i > 0, err, sizeof err))
            return 10;
    }
    if (try_open(p_out, O_RDONLY) != EACCES || try_open(p_conf, O_RDONLY))
        return 12;
    if (landlock_apply(true, &cfg, p_conf, false, err, sizeof err) ||
        !strstr(err, "landlock: cannot restrict titer: ") || getenv("TITER_LANDLOCK"))
        return 13;
    return 0;
}

/* landlock no after an upgrade from landlock yes: the rules stay, with a warning */
static int weaker(void)
{
    if (!landlock_apply(true, &cfg, p_conf, false, err, sizeof err) ||
        !landlock_apply(false, &cfg, p_conf, true, err, sizeof err))
        return 10;
    return try_open(p_out, O_RDONLY) == EACCES ? 0 : 11;
}

/* a refused reload names Landlock; other errors, and titer without rules, get no note */
static int explained(void)
{
    char e[256];
    snprintf(e, sizeof e, "%s: %s", p_out, strerror(EACCES));
    landlock_explain(e, sizeof e);
    if (strstr(e, "titer.conf(5) landlock"))
        return 10;                                  /* no rules yet */
    if (!landlock_apply(true, &cfg, p_conf, false, err, sizeof err))
        return 11;
    landlock_explain(e, sizeof e);
    if (!strstr(e, "Permission denied (titer.conf(5) landlock: outside the file system rules; "
                   "a directory new since the start needs a restart)"))
        return 12;
    snprintf(e, sizeof e, "%s: %s", p_out, strerror(ENOENT));
    landlock_explain(e, sizeof e);
    if (strstr(e, "titer.conf(5) landlock"))
        return 13;
    char small[8] = "1234567";                  /* full: left as it is */
    landlock_explain(small, sizeof small);
    return strcmp(small, "1234567") ? 14 : 0;
}

/* every kind of file titer reads again at a reload, each a link into a directory of its own */
#define N_LINKED 8
static config linked_cfg;
static char linked_conf[160], linked_path[N_LINKED][160], linked_dir[N_LINKED][160];
static const char *const linked_kind[N_LINKED] = { "titer.conf", "rules", "list", "proxy_users", "admin_users",
                                                   "deny_page", "client_key", "error_page" };

static int linked(void)
{
    if (!landlock_apply(true, &linked_cfg, linked_conf, false, err, sizeof err))
        return 10;
    for (int i = 0; i < N_LINKED; i++)
        if (try_open(linked_path[i], O_RDONLY)) {
            fprintf(stderr, "%s at a link: %s\n", linked_kind[i], strerror(try_open(linked_path[i], O_RDONLY)));
            return 20 + i;                          /* read through its link, as a reload does */
        }
    if (try_open(p_out, O_RDONLY) != EACCES)        /* elsewhere: still refused */
        return 15;
    return 0;
}

int main(void)
{
    /* proves: F-LANDLOCK F-LANDLOCK-UPGRADE */
    /* the rights per ABI */
    CHECK_EQ(landlock_handled(0), 0);
    CHECK_EQ(landlock_handled(1), 0x1fff);
    CHECK_EQ(landlock_handled(2), 0x3fff);
    CHECK_EQ(landlock_handled(3), 0x7fff);
    CHECK_EQ(landlock_handled(4), 0x7fff);
    CHECK_EQ(landlock_handled(5), 0xffff);
    CHECK_EQ(landlock_handled(8), 0xffff);
    CHECK_EQ(landlock_handled(-1), 0);              /* the probe failed */
    CHECK_EQ(landlock_scoped(5), 0);
    CHECK_EQ(landlock_scoped(6), 3);                /* abstract unix sockets, signals */
    CHECK_EQ(landlock_scoped(8), 3);

    /* the layout of a configuration */
    snprintf(dir, sizeof dir, "/tmp/titer-test-landlock.XXXXXX");
    CHECK(mkdtemp(dir) != NULL);
    const char *dirs[] = { "conf", "rules", "lists", "log", "run", "out" };
    char p[160];
    for (size_t i = 0; i < sizeof dirs / sizeof dirs[0]; i++) {
        sub(dir, dirs[i], p);
        mkdir(p, 0700);
    }
    sub(dir, "conf/titer.conf", p_conf);
    sub(dir, "rules/a.rules", p_rules);
    sub(dir, "lists", p_lists);
    sub(dir, "log/access.log", p_log);
    sub(dir, "run/titer.pid", p_pid);
    sub(dir, "run/admin.sock", p_sock);
    sub(dir, "conf/users", p_users);
    sub(dir, "out/secret", p_out);
    put(p_conf, "");
    put(p_rules, "");
    put(p_users, "");
    put(p_out, "secret\n");
    put(p_sock, "");
    sub(p_lists, "a.list", p);
    put(p, "");

    config_defaults(&cfg);
    CHECK(cfg.landlock);                            /* on by default */
    snprintf(cfg.rule_files[0], sizeof cfg.rule_files[0], "%s", p_rules);
    cfg.n_rule_files = 1;
    snprintf(cfg.lists[0].path, sizeof cfg.lists[0].path, "%s", p_lists);
    cfg.n_lists = 1;
    snprintf(cfg.access_log, sizeof cfg.access_log, "%s", p_log);
    snprintf(cfg.pid_file, sizeof cfg.pid_file, "%s", p_pid);
    snprintf(cfg.admin_unix, sizeof cfg.admin_unix, "%s", p_sock);
    snprintf(cfg.proxy_users, sizeof cfg.proxy_users, "%s", p_users);
    /* entries past the counts are not used */
    snprintf(cfg.rule_files[1], sizeof cfg.rule_files[1], "/unused/rules/b.rules");
    snprintf(cfg.lists[1].path, sizeof cfg.lists[1].path, "/unused/lists/b.list");

    ll_rule r[128];
    size_t n = landlock_rules(&cfg, p_conf, "", r, 128);
    char d_conf[160], d_rules[160], d_log[160], d_run[160];
    sub(dir, "conf", d_conf);
    sub(dir, "rules", d_rules);
    sub(dir, "log", d_log);
    sub(dir, "run", d_run);
    CHECK_EQ(access_of(r, n, d_conf), LL_R);        /* titer.conf, proxy_users: their directory */
    {                                               /* proxy_user_features: its directory, read again by reloads */
        char d_feat[160], p_feat[200];
        sub(dir, "feat", d_feat);
        CHECK_EQ(mkdir(d_feat, 0700), 0);
        sub(d_feat, "features", p_feat);
        put(p_feat, "");
        config fc = cfg;
        snprintf(fc.proxy_user_features, sizeof fc.proxy_user_features, "%s", p_feat);
        ll_rule fr[128];
        size_t fn = landlock_rules(&fc, p_conf, "", fr, 128);
        CHECK_EQ(access_of(fr, fn, d_feat), LL_R);
        CHECK(!find(r, n, d_feat));                 /* without it: not reachable */
        /* a network source names no file: no rule at all (before: one derived from the URL as a path) */
        config uc = cfg;
        snprintf(uc.proxy_users, sizeof uc.proxy_users, "riak://127.0.0.1:8098/titer/users");
        snprintf(uc.proxy_user_features, sizeof uc.proxy_user_features, "redis://127.0.0.1:6379/0/titer:feat");
        snprintf(uc.rule_files[0], sizeof uc.rule_files[0], "riak://127.0.0.1:8098/titer/rules");
        /* the URL read as a relative path exists in the working directory (proxyusers-6) */
        char cwd[PATH_MAX], d_url[200];
        CHECK(getcwd(cwd, sizeof cwd) != NULL && chdir(dir) == 0);
        CHECK(system("mkdir -p 'riak:/127.0.0.1:8098/titer' 'redis:/127.0.0.1:6379/0'") == 0);
        snprintf(d_url, sizeof d_url, "%s/riak:/127.0.0.1:8098/titer", dir);
        ll_rule ur[128];
        size_t un = landlock_rules(&uc, p_conf, "", ur, 128);
        size_t urls = 0;
        for (size_t i = 0; i < un; i++)
            urls += strstr(ur[i].path, "riak:") || strstr(ur[i].path, "redis:") || strstr(ur[i].path, "127.0.0.1:");
        CHECK_EQ(urls, 0);
        CHECK(system("rm -rf 'riak:' 'redis:'") == 0 && chdir(cwd) == 0);
        (void)d_url;
        unlink(p_feat);
        rmdir(d_feat);
    }
    CHECK_EQ(access_of(r, n, d_rules), LL_R);
    CHECK_EQ(access_of(r, n, p_lists), LL_R);       /* a list directory: itself */
    CHECK_EQ(access_of(r, n, d_log), LL_WRITE_FILE | LL_MAKE_REG | LL_MAKE_DIR);
    CHECK_EQ(access_of(r, n, "/etc"), LL_R);
    CHECK_EQ(access_of(r, n, "/usr"), LL_R);        /* no upgrade: nothing to execute */
    CHECK_EQ(access_of(r, n, "/sys/devices/system/cpu"), LL_R);
#ifdef SANITIZED
    CHECK_EQ(access_of(r, n, "/proc"), LL_R);
#else
    CHECK(!find(r, n, "/proc"));
#endif
    uint64_t run = 0;                               /* pid file and admin socket share a directory */
    for (size_t i = 0; i < n; i++)
        if (!strcmp(r[i].path, d_run))
            run |= r[i].access;
    CHECK_EQ(run, LL_WRITE_FILE | LL_MAKE_REG | LL_TRUNCATE | LL_REMOVE_FILE | LL_MAKE_SOCK);
    for (size_t i = 0; i < n; i++)
        CHECK(!(r[i].access & LL_EXECUTE));
    sub(dir, "out", p);
    CHECK(!find(r, n, p) && !find(r, n, dir) && !find(r, n, "/") && !find(r, n, "/tmp"));
    CHECK(!find(r, n, "/unused/rules") && !find(r, n, "/unused/lists") && !find(r, n, "/unused/lists/b.list"));

    config files;                                   /* a list, the client key and admin_users as files: their directory */
    config_defaults(&files);
    snprintf(files.lists[0].path, sizeof files.lists[0].path, "%s/a.list", p_lists);
    files.n_lists = 1;
    snprintf(files.client_key, sizeof files.client_key, "%s/rules/key", dir);
    snprintf(files.admin_users, sizeof files.admin_users, "%s/out/admin.users", dir);   /* read at every reload */
    size_t f = landlock_rules(&files, p_conf, "", r, 128);
    CHECK_EQ(access_of(r, f, p_lists), LL_R);
    char d_out2[160];
    sub(dir, "out", d_out2);
    CHECK_EQ(access_of(r, f, d_out2), LL_R);
    CHECK(!find(r, f, files.lists[0].path) && !find(r, f, files.client_key));
    CHECK_EQ(access_of(r, f, d_rules), LL_R);

    /* every file read again at a reload, at a link into a directory of its own: that directory gets a read rule
     * too, one per kind */
    {
        char d_links[160];
        sub(dir, "links", d_links);
        CHECK_EQ(mkdir(d_links, 0755), 0);
        config_defaults(&linked_cfg);
        for (int i = 0; i < N_LINKED; i++) {
            char real[200], name[16];
            snprintf(name, sizeof name, "real-%d", i);
            sub(dir, name, linked_dir[i]);
            CHECK_EQ(mkdir(linked_dir[i], 0755), 0);
            snprintf(real, sizeof real, "%.159s/%.30s", linked_dir[i], linked_kind[i]);   /* bounded for gcc 13 -Wformat-truncation */
            put(real, "x\n");
            snprintf(linked_path[i], sizeof linked_path[i], "%.120s/%.30s", d_links, linked_kind[i]);
            CHECK_EQ(symlink(real, linked_path[i]), 0);
        }
        snprintf(linked_conf, sizeof linked_conf, "%s", linked_path[0]);
        snprintf(linked_cfg.rule_files[0], CFG_PATH_MAX, "%s", linked_path[1]);
        linked_cfg.n_rule_files = 1;
        snprintf(linked_cfg.lists[0].path, CFG_PATH_MAX, "%s", linked_path[2]);
        linked_cfg.n_lists = 1;
        char *const field[] = { NULL, NULL, NULL, linked_cfg.proxy_users, linked_cfg.admin_users,
                            linked_cfg.deny_page, linked_cfg.client_key, linked_cfg.error_page };
        for (int i = 3; i < N_LINKED; i++)
            snprintf(field[i], CFG_PATH_MAX, "%s", linked_path[i]);
        snprintf(linked_cfg.access_log, sizeof linked_cfg.access_log, "syslog");
        size_t k = landlock_rules(&linked_cfg, linked_conf, "", r, 128);
        CHECK_EQ(access_of(r, k, d_links), LL_R);   /* the directory of the links, as before */
        for (int i = 0; i < N_LINKED; i++) {
            bool want = true;
            if (access_of(r, k, linked_dir[i]) != (want ? LL_R : 0))
                fprintf(stderr, "%s at a link: the rule of its target's directory has %#llx\n", linked_kind[i],
                        (unsigned long long)access_of(r, k, linked_dir[i]));
            CHECK_EQ(access_of(r, k, linked_dir[i]), want ? LL_R : 0);
        }
        size_t rules_here = 0;                      /* one rule for the directory of all the links */
        for (size_t i = 0; i < k; i++)
            rules_here += !strcmp(r[i].path, d_links);
        CHECK(rules_here >= 1);
        /* a link whose target is in the same directory, or a directory that is a link: nothing more */
        char same[200], ddir[200], dlink[160];
        snprintf(same, sizeof same, "%s/same", linked_dir[3]);
        CHECK_EQ(symlink("proxy_users", same), 0);
        snprintf(linked_cfg.proxy_users, CFG_PATH_MAX, "%s", same);
        size_t k2 = landlock_rules(&linked_cfg, linked_conf, "", r, 128);
        CHECK_EQ(k2, k - 1);                        /* one rule for the directory both are in, none more */
        sub(dir, "dirlink", dlink);
        CHECK_EQ(symlink(linked_dir[3], dlink), 0);
        snprintf(ddir, sizeof ddir, "%.160s/proxy_users", dlink);
        snprintf(linked_cfg.proxy_users, CFG_PATH_MAX, "%s", ddir);
        CHECK_EQ(landlock_rules(&linked_cfg, linked_conf, "", r, 128), k - 1);   /* its rule is on the target */
        snprintf(linked_cfg.proxy_users, CFG_PATH_MAX, "%s", linked_path[3]);
    }

    /* name resolution's files: a link out of /etc gets the directory it links to (Ubuntu's
     * resolv.conf), once; a file in /etc, or none at all, adds nothing */
    {
        char nl1[160], nl2[160], target[160], d_out[160];
        sub(dir, "out", d_out);
        sub(dir, "out/stub-resolv.conf", target);
        put(target, "nameserver 127.0.0.53\n");
        sub(dir, "conf/resolv.conf", nl1);
        sub(dir, "conf/hosts", nl2);
        CHECK_EQ(symlink(target, nl1), 0);
        CHECK_EQ(symlink(target, nl2), 0);
        const char *const none[] = { NULL };
        const char *const names[] = { nl1, "/etc", "/nonexistent/resolv.conf", nl2, NULL };
        const char *const *saved = landlock_name_files;
        landlock_name_files = none;
        size_t base = landlock_rules(&cfg, p_conf, "", r, 128);
        CHECK(!find(r, base, d_out));
        landlock_name_files = names;
        size_t w = landlock_rules(&cfg, p_conf, "", r, 128);
        CHECK_EQ(w, base + 1);
        CHECK_EQ(access_of(r, w, d_out), LL_R);
        CHECK_EQ(strcmp(r[1].path, d_out), 0);      /* right after /etc */
        CHECK_EQ(landlock_rules(&cfg, p_conf, "", r, 1), 1);   /* never more than max */
        CHECK_EQ(landlock_rules(&cfg, p_conf, "", r, 2), 2);
        landlock_name_files = saved;
        unlink(nl1);
        unlink(nl2);
        unlink(target);
    }

    char link[160], real[160];                      /* with an upgrade: titer at a link */
    sub(dir, "out/titer", real);
    sub(dir, "run/titer", link);
    put(real, "");
    CHECK_EQ(symlink(real, link), 0);
    size_t k = landlock_rules(&cfg, p_conf, link, r, 128);
    CHECK_EQ(k, n + 2);                             /* its directory, and that of the file it links to */
    sub(dir, "out", p);
    CHECK_EQ(access_of(r, k, p), LL_R | LL_EXECUTE);
    CHECK(has_rule(r, k, d_run, LL_REMOVE_FILE | LL_MAKE_SOCK));  /* the run directory keeps its own rights */
    CHECK_EQ(access_of(r, k, "/usr"), LL_R | LL_EXECUTE);
    unlink(link);
    unlink(real);
    k = landlock_rules(&cfg, p_conf, "/nonexistent/titer", r, 128);
    CHECK_EQ(k, n + 1);                             /* no file: its directory only */
    CHECK_EQ(access_of(r, k, "/nonexistent"), LL_R | LL_EXECUTE);
    CHECK_EQ(landlock_rules(&cfg, p_conf, "/usr/sbin/titer", r, 3), 3);    /* never more than max */
    CHECK_EQ(landlock_rules(&cfg, p_conf, "/usr/sbin/titer", r, 0), 0);

    config off;                                     /* settings that are off: no rules for them */
    config_defaults(&off);
    snprintf(off.access_log, sizeof off.access_log, "syslog");
    size_t m = landlock_rules(&off, "titer.conf", "", r, 128);
    CHECK_EQ(access_of(r, m, "."), LL_R);           /* titer.conf without a directory */
    for (size_t i = 0; i < m; i++)
        CHECK(r[i].path[0] == '/' || !strcmp(r[i].path, "."));
    CHECK_EQ(m, n - 6);                             /* rules, lists, proxy_users, log, run twice */
    m = landlock_rules(&off, "/titer.conf", "", r, 128);
    CHECK_EQ(access_of(r, m, "/"), LL_R);
    char edge[CFG_PATH_MAX + 8];                    /* a directory exactly as long as a rule holds: left out */
    memset(edge, 'b', sizeof edge - 1);
    edge[0] = '/';
    edge[CFG_PATH_MAX] = '/';
    edge[CFG_PATH_MAX + 1] = '\0';
    CHECK_EQ(landlock_rules(&off, edge, "", r, 128), m - 1);
    edge[CFG_PATH_MAX - 1] = '/';                   /* one shorter: kept */
    edge[CFG_PATH_MAX] = '\0';
    size_t e1 = landlock_rules(&off, edge, "", r, 128);
    CHECK_EQ(e1, m);
    bool edge_kept = false;
    for (size_t i = 0; i < e1; i++)
        edge_kept |= strlen(r[i].path) == CFG_PATH_MAX - 1;
    CHECK(edge_kept);
    char longp[CFG_PATH_MAX + 8];                   /* a directory too long for a rule: left out */
    memset(longp, 'a', sizeof longp - 1);
    longp[0] = '/';
    longp[sizeof longp - 3] = '/';
    longp[sizeof longp - 1] = '\0';
    CHECK_EQ(landlock_rules(&off, longp, "", r, 128), m - 1);

    /* the kernel */
    if (under_valgrind() || abi() < 1) {
        fprintf(stderr, "%s: no Landlock here (valgrind, old kernel): the checks against the kernel are skipped\n",
                __FILE__);
        return T_DONE();
    }
    char out[2048];
    int st = child(enforced, out, sizeof out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st))
        fprintf(stderr, "enforced: %d\n%s", WEXITSTATUS(st), out);
    CHECK(strstr(out, "landlock: file system access restricted to ") != NULL);
    put(p_pid, "");
    put(p_sock, "");
    if (abi() >= 6) {
        struct sockaddr_un a = { .sun_family = AF_UNIX };
        int len = snprintf(a.sun_path + 1, sizeof a.sun_path - 1, "titer-test-landlock-%ld", (long)getpid());
        int ls = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CHECK(ls >= 0 && bind(ls, (struct sockaddr *)&a, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 +
                                                                    (size_t)len)) == 0 && listen(ls, 4) == 0);
        st = child(abstract, out, sizeof out);
        CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
        close(ls);
    }
    st = child(none, out, sizeof out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    st = child(nolandlock, out, sizeof out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(strstr(out, "landlock: this kernel has no Landlock (Linux 5.13 or later, lsm=landlock): "
                      "Function not implemented; titer runs without file system rules") != NULL);
    st = child(upgraded, out, sizeof out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st))
        fprintf(stderr, "upgraded: %d\n%s", WEXITSTATUS(st), out);
    CHECK(strstr(out, "the file system rules of the titers before the binary upgrade stay") != NULL);
    st = child(weaker, out, sizeof out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    CHECK(strstr(out, "landlock no: the file system rules of the titer before the binary upgrade stay until a restart"));
    st = child(linked, out, sizeof out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st))
        fprintf(stderr, "linked: %d\n%s", WEXITSTATUS(st), out);
    st = child(explained, out, sizeof out);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st))
        fprintf(stderr, "explained: %d\n%s", WEXITSTATUS(st), out);

    snprintf(p, sizeof p, "rm -rf '%s'", dir);
    CHECK_EQ(system(p), 0);
    return T_DONE();
}
