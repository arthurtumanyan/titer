/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif

#include "feature.h"
#include "landlock.h"
#if defined(__OpenBSD__) && FEAT_quic
#include "opener.h"
#endif
#include "capsicum.h"
#include "log.h"
#include "upgrade.h"

/* the Landlock ABI as the kernel defines it (linux/landlock.h of older systems lacks parts) */
#define LL_CREATE_RULESET_VERSION 1u
#define LL_RULE_PATH_BENEATH 1
#define LL_SCOPE_ABSTRACT_UNIX 1ull
#define LL_SCOPE_SIGNAL 2ull

struct ll_ruleset_attr { uint64_t fs, net, scoped; };
struct __attribute__((packed)) ll_path_beneath { uint64_t allowed; int32_t parent_fd; };

/* builds with sanitizers: their runtime reads /proc/self/maps (at start, also in the new process
 * of an upgrade, and for the leak check at the exit) */
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define LL_SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define LL_SANITIZED 1
#endif
#endif

#define LL_R (LL_READ_FILE | LL_READ_DIR)

uint64_t landlock_handled(int abi)
{
    if (abi < 1)
        return 0;
    uint64_t h = (1ull << 13) - 1;              /* ABI 1: execute .. make_sym */
    if (abi >= 2)
        h |= 1ull << 13;                        /* refer */
    if (abi >= 3)
        h |= LL_TRUNCATE;
    if (abi >= 5)
        h |= 1ull << 15;                        /* ioctl on devices */
    return h;
}

uint64_t landlock_scoped(int abi) { return abi >= 6 ? LL_SCOPE_ABSTRACT_UNIX | LL_SCOPE_SIGNAL : 0; }

/* the directory of path: path itself when it is one, else the one it is in */
static bool dir_of(const char *path, char *out, size_t outlen)
{
    struct stat st;
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode))
        return snprintf(out, outlen, "%s", path) < (int)outlen;
    const char *slash = strrchr(path, '/');
    if (!slash)
        return snprintf(out, outlen, ".") < (int)outlen;
    size_t n = slash == path ? 1 : (size_t)(slash - path);
    if (n >= outlen)
        return false;
    memcpy(out, path, n);
    out[n] = '\0';
    return true;
}

static size_t add(ll_rule *out, size_t n, size_t max, const char *path, uint64_t access, bool parent)
{
    if (!path[0] || n >= max)
        return n;
    bool ok = parent ? dir_of(path, out[n].path, sizeof out[n].path)
                     : snprintf(out[n].path, sizeof out[n].path, "%s", path) < (int)sizeof out[n].path;
    if (!ok)
        return n;
    out[n].access = access;
    return n + 1;
}

/* A file read again by every reload (titer.conf, a rules file, a list, proxy_users, admin_users, deny_page,
 * error_page ...): the directory it is in, and when it is a link out of that directory
 * (openSUSE's /etc/ssl/ca-bundle.pem, a file of a configuration repository linked into /etc/titer) the
 * directory of the file it leads to, which a reload reads through it; read only. A directory that is a link
 * needs nothing more: its rule is on what it leads to (open follows it). */
static size_t add_read(ll_rule *out, size_t n, size_t max, const char *path)
{
    if (strstr(path, "://"))                    /* a network source: nothing on the file system */
        return n;
    size_t k = add(out, n, max, path, LL_R, true);
    if (k == n)
        return k;
    char real[PATH_MAX], rdir[PATH_MAX], at[PATH_MAX];
    if (!realpath(path, real) || !dir_of(real, rdir, sizeof rdir) || !strcmp(rdir, out[n].path) ||
        (realpath(out[n].path, at) && !strcmp(rdir, at)))
        return k;
    return add(out, k, max, rdir, LL_R, false);
}

static const char *const name_files[] = { "/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf", "/etc/host.conf",
                                          "/etc/gai.conf", NULL };
const char *const *landlock_name_files = name_files;

size_t landlock_lists_dirs(char out[2][CFG_PATH_MAX])
{
    char cand[2][CFG_PATH_MAX];
    size_t nc = 0, n = 0;
    const char *sd = getenv("STATE_DIRECTORY");    /* systemd's StateDirectory=: the first one */
    size_t sl = sd ? strcspn(sd, ":") : 0;
    if (sd && sd[0] == '/' && sl + 7 < sizeof cand[0])
        snprintf(cand[nc++], sizeof cand[0], "%.*s/lists", (int)sl, sd);
    snprintf(cand[nc++], sizeof cand[0], "%s", TITER_LISTS_DIR);
    for (size_t i = 0; i < nc; i++) {
        char real[PATH_MAX];
        struct stat st;
        if (!realpath(cand[i], real) || stat(real, &st) != 0 || !S_ISDIR(st.st_mode) || strlen(real) >= CFG_PATH_MAX)
            continue;
        if (n == 1 && !strcmp(out[0], real))
            continue;
        snprintf(out[n++], CFG_PATH_MAX, "%s", real);
    }
    return n;
}

size_t landlock_rules(const config *c, const char *conf_path, const char *exe, ll_rule *out, size_t max)
{
    uint64_t lib = exe[0] ? LL_R | LL_EXECUTE : LL_R;   /* an upgrade starts titer, its loader and libraries */
    size_t n = 0;
#if defined(__OpenBSD__) || defined(__FreeBSD__)
    /* titer as root (keep_client_ip: SO_BINDANY; or no user): the files of /etc that name resolution, the time zone
     * and the user and group databases read, not the directory (master.passwd, spwd.db, the private keys) */
    static const char *const etc_root[] = { "/etc/resolv.conf", "/etc/hosts", "/etc/services", "/etc/protocols",
                                            "/etc/localtime", "/etc/pwd.db", "/etc/group", NULL };
    if (geteuid() == 0)
        for (const char *const *f = etc_root; *f; f++)
            n = add(out, n, max, *f, LL_READ_FILE, false);
    else
#endif
    n = add(out, n, max, "/etc", LL_R, false);      /* name resolution, time zone, users */
    for (const char *const *f = landlock_name_files; *f; f++) {
        char real[PATH_MAX];
        if (!realpath(*f, real) || !strncmp(real, "/etc/", 5) || !strcmp(real, "/etc"))
            continue;
        size_t k = add(out, n, max, real, LL_R, true);
        for (size_t i = 0; k > n && i < n; i++)
            if (!strcmp(out[i].path, out[n].path))
                k = n;                              /* that directory has its rule already */
        n = k;
    }
#ifdef __FreeBSD__
    /* not /usr itself: the ports keep their configuration and keys in /usr/local/etc, which a titer that runs as
     * root would read through the sandbox helper; libraries, time zones, the trust stores (/usr/share/certs,
     * /usr/local/share/certs, which /etc/ssl/cert.pem leads to) and the panel */
    static const char *const usr[] = { "/usr/lib", "/usr/local/lib", "/usr/share", "/usr/local/share", NULL };
    for (const char *const *u = usr; *u; u++)
        n = add(out, n, max, *u, lib, false);
#else
    n = add(out, n, max, "/usr", lib, false);       /* libraries that name resolution loads; time zones */
#endif
#ifdef TITER_EXAMPLES_DIR
    n = add(out, n, max, TITER_EXAMPLES_DIR, LL_R, false);  /* the example catalog, built in */
#endif
#ifdef TITER_BL_SOURCES
    n = add(out, n, max, TITER_BL_SOURCES, LL_R, true);     /* the blocklists' sources file, built in: its directory */
#endif
#ifdef __linux__
    n = add(out, n, max, "/lib", lib, false);
    n = add(out, n, max, "/lib64", lib, false);
    n = add(out, n, max, "/sys/devices/system/cpu", LL_R, false);  /* the CPU count (workers auto) */
    /* the local port range, split among the workers: read again by the new titer of an upgrade */
    n = add(out, n, max, "/proc/sys/net/ipv4/ip_local_port_range", LL_READ_FILE, false);
#endif
#ifdef LL_SANITIZED
    n = add(out, n, max, "/proc", LL_R, false);
#endif
    if (exe[0]) {
        n = add(out, n, max, exe, LL_R | LL_EXECUTE, true);
        char real[PATH_MAX];
        if (realpath(exe, real))                    /* a link to titer elsewhere */
            n = add(out, n, max, real, LL_R | LL_EXECUTE, true);
    }
    n = add_read(out, n, max, conf_path);
    for (uint32_t i = 0; i < c->n_rule_files; i++)
        n = add_read(out, n, max, c->rule_files[i]);
    for (uint32_t i = 0; i < c->n_lists; i++)
        n = add_read(out, n, max, c->lists[i].path);
    /* the lists directory of the state directory, read beneath: a category directory made there after the start
     * (titer-fetch-lists) and named by a list line later is read by a reload, without a restart */
    char ldirs[2][CFG_PATH_MAX];
    for (size_t i = 0, k = landlock_lists_dirs(ldirs); i < k; i++)
        n = add(out, n, max, ldirs[i], LL_R, false);
    n = add_read(out, n, max, c->proxy_users);
    n = add_read(out, n, max, c->proxy_user_features);
    n = add_read(out, n, max, c->admin_users);
    n = add_read(out, n, max, c->deny_page);
    n = add_read(out, n, max, c->error_page);
    n = add_read(out, n, max, c->auth_page);
    n = add_read(out, n, max, c->limit_page);
    n = add_read(out, n, max, c->client_key);
    for (uint32_t i = 0; i < c->n_pwfiles; i++)     /* password_file= of the redis URLs: read again by every reload */
        n = add_read(out, n, max, c->pwfiles[i]);
    /* reopened after a rotation: maybe a new file; a reload may name one in a new directory beneath */
    if (strcmp(c->access_log, "syslog"))
        n = add(out, n, max, c->access_log, LL_WRITE_FILE | LL_MAKE_REG | LL_MAKE_DIR, true);
#if defined(__OpenBSD__) || defined(__FreeBSD__)
    /* the unix sockets titer sends to: connect(2) and sendto(2) need "w" on the socket under unveil and the sandbox
     * helper of FreeBSD (Landlock does not restrict them) */
    n = add(out, n, max, c->classifier, LL_WRITE_FILE, false);
#if defined(__OpenBSD__) && FEAT_quic
    for (uint32_t i = 0; i < c->n_listeners; i++)       /* titer-opener's socket (src/opener.c), once */
        if (c->listeners[i].mode == LM_QUIC) {
            n = add(out, n, max, OPENER_SOCK, LL_WRITE_FILE, false);
            break;
        }
#endif
    for (uint32_t i = 0; i < c->n_events; i++)
        if (!strncmp(c->events[i], "unix:", 5))
            n = add(out, n, max, c->events[i] + 5, LL_WRITE_FILE, false);
#endif
    /* written again by the new titer of an upgrade, removed at the stop */
    n = add(out, n, max, c->pid_file, LL_WRITE_FILE | LL_MAKE_REG | LL_TRUNCATE | LL_REMOVE_FILE, true);
    /* removed at the stop; the new titer of an upgrade that names another one creates it */
    n = add(out, n, max, c->admin_unix, LL_REMOVE_FILE | LL_MAKE_SOCK, true);
    return n;
}

void landlock_inherit(ll_rule *r, size_t n)
{
    /* in place: the rights a rule takes come from the directories above it, which are above every path below it as
     * well, so that a rule's rights grown here give a path below it nothing its own walk would not (no array of n,
     * which -Wvla refuses) */
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < n; j++) {
            size_t l = strlen(r[j].path);
            while (l > 1 && r[j].path[l - 1] == '/')
                l--;
            if (j != i && l && !strncmp(r[i].path, r[j].path, l) &&
                (r[i].path[l] == '/' || (l == 1 && r[j].path[0] == '/' && r[i].path[1])))
                r[i].access |= r[j].access;
        }
    }
}

size_t landlock_merge(ll_rule *r, size_t n)
{
    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        size_t j = 0;
        while (j < k && strcmp(r[j].path, r[i].path))
            j++;
        if (j < k) {
            r[j].access |= r[i].access;
            continue;
        }
        if (k != i)
            r[k] = r[i];
        k++;
    }
    return k;
}

#ifdef __NR_landlock_create_ruleset
/* 0, or the errno of the failed step (named in err) */
static int restrict_self(const config *c, const char *conf_path, int abi, size_t *rules, char *err, size_t errlen)
{
    struct ll_ruleset_attr attr = { .fs = landlock_handled(abi), .scoped = landlock_scoped(abi) };
    /* +2 the lists directories of the state directory, +1 port range, +1 deny_page, +1 error_page, +1 auth_page, +1 limit_page; every file read again (one per rules file and list) may add
     * the directory a link leads to */
    ll_rule r[52 + 4 * CFG_MAX_RULE_FILES + 3 * CFG_MAX_LISTS + 2 * CFG_MAX_PWFILES] = { 0 };
    size_t n = landlock_rules(c, conf_path, upgrade_exe(), r, sizeof r / sizeof r[0]);
    int rs = (int)syscall(__NR_landlock_create_ruleset, &attr, sizeof attr, 0), e;
    if (rs < 0) {
        e = errno;
        snprintf(err, errlen, "landlock: cannot create the rule set: %s", strerror(e));
        return e;
    }
    *rules = 0;
    for (size_t i = 0; i < n; i++) {
        struct ll_path_beneath pb = { .allowed = r[i].access & attr.fs };
        if (!pb.allowed || (pb.parent_fd = open(r[i].path, O_PATH | O_CLOEXEC)) < 0)
            continue;                               /* not on this system: nothing to allow */
        long rc = syscall(__NR_landlock_add_rule, rs, LL_RULE_PATH_BENEATH, &pb, 0);
        e = errno;
        close(pb.parent_fd);
        if (rc != 0) {
            snprintf(err, errlen, "landlock: %s: cannot add the rule: %s", r[i].path, strerror(e));
            close(rs);
            return e;
        }
        (*rules)++;
    }
    e = prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0 || syscall(__NR_landlock_restrict_self, rs, 0) != 0 ? errno : 0;
    if (e)
        snprintf(err, errlen, "landlock: cannot restrict titer: %s", strerror(e));
    close(rs);
    return e;
}
#endif

/* whether the mode of st refuses titer's ids the access want (the "other" bits: 4 read, 1 search) */
static bool mode_refuses(const struct stat *st, mode_t want)
{
    if (geteuid() == 0)
        return false;
    bool group = st->st_gid == getegid();
    gid_t gs[256];
    int n = getgroups(256, gs);
    for (int i = 0; !group && i < n; i++)
        group = gs[i] == st->st_gid;
    mode_t m = st->st_uid == geteuid() ? st->st_mode >> 6 : group ? st->st_mode >> 3 : st->st_mode;
    return (m & want) != want;
}

/* whether the file permissions alone refuse titer reading path: a directory on the way it may not search,
 * or the file it may not read. Such an EACCES is not Landlock's (Landlock leaves stat alone). */
static bool perms_refuse(const char *path, size_t len)
{
    char p[PATH_MAX];
    struct stat st;
    if (len >= sizeof p || len < 2 || path[0] != '/')
        return false;
    memcpy(p, path, len);
    p[len] = 0;
    for (char *q = p + 1; (q = strchr(q, '/')); q++) {
        *q = 0;
        bool no = stat(p, &st) == 0 && S_ISDIR(st.st_mode) && mode_refuses(&st, 1);
        *q = '/';
        if (no)
            return true;
    }
    return stat(p, &st) == 0 && mode_refuses(&st, S_ISDIR(st.st_mode) ? 5 : 4);
}

/* A "PATH: Permission denied" of a reload or start under Landlock (or the rules of the sandbox helper on FreeBSD)
 * gets the hint that the path lies outside the rules, unless the permissions of the path explain it (a rules file
 * only root may read). unveil(2) answers ENOENT outside its paths: on OpenBSD a "PATH: No such file or directory"
 * gets the hint when PATH is there as a symbolic link (its target is what is outside). */
void landlock_explain(char *err, size_t errlen)
{
    size_t n = strlen(err);
    const char *d = getenv("TITER_LANDLOCK") ? strstr(err, strerror(EACCES)) : NULL;
#ifdef __OpenBSD__
    bool link_out = false;
    if (!d && getenv("TITER_LANDLOCK") && (d = strstr(err, strerror(ENOENT))))
        link_out = true;
#endif
    if (!d || n >= errlen)
        return;
    const char *end = d >= err + 2 && d[-2] == ':' && d[-1] == ' ' ? d - 2 : NULL, *start = end;
    while (start && start > err && start[-1] != ' ')
        start--;
#ifdef __OpenBSD__
    if (link_out) {
        char p[PATH_MAX];
        struct stat st;
        if (!end || (size_t)(end - start) >= sizeof p)
            return;
        memcpy(p, start, (size_t)(end - start));
        p[end - start] = '\0';
        if (lstat(p, &st) != 0 || !S_ISLNK(st.st_mode))
            return;
    }
#endif
    if (end && perms_refuse(start, (size_t)(end - start)))
        return;
    snprintf(err + n, errlen - n, " (titer.conf(5) landlock: outside the file system rules; "
             "a directory new since the start needs a restart)");
}

#if defined(__OpenBSD__) || defined(__FreeBSD__)
/* The same rules as unveil(2) permissions: reading, writing (truncating), creating or removing, executing. */
static void unveil_perms(uint64_t a, char out[5])
{
    size_t k = 0;
    if (a & LL_R)
        out[k++] = 'r';
    if (a & (LL_WRITE_FILE | LL_TRUNCATE))
        out[k++] = 'w';
    if (a & (LL_MAKE_REG | LL_MAKE_DIR | LL_MAKE_SOCK | LL_REMOVE_FILE))
        out[k++] = 'c';
    if (a & LL_EXECUTE)
        out[k++] = 'x';
    out[k] = '\0';
}
#endif

#ifdef __OpenBSD__
/* unveil(2) of every path of landlock_rules, then locked: titer sees nothing else of the file system. A path
 * whose directory does not exist, or that titer's user may not reach (EACCES, EPERM: a directory of another
 * user), is left out: nothing to allow, as under Landlock. */
static bool unveil_all(const config *c, const char *conf_path, char *err, size_t errlen)
{
    /* as many as restrict_self's, and the unix sockets and the files of /etc of root */
    /* +1 the upgrade helper's socket */
    static ll_rule r[57 + 4 * CFG_MAX_RULE_FILES + 3 * CFG_MAX_LISTS + 2 * CFG_MAX_PWFILES + CFG_MAX_EVENTS + 1 + 8];
    memset(r, 0, sizeof r);
    size_t n = landlock_rules(c, conf_path, "", r, sizeof r / sizeof r[0]), done = 0;
    n = landlock_merge(r, n);                   /* one unveil per path: a second call replaces the first */
    landlock_inherit(r, n);                     /* the rights of the directories above, as Landlock grants them */
    for (size_t i = 0; i < n; i++) {
        char perms[5];
        unveil_perms(r[i].access, perms);
        if (!perms[0])
            continue;
        if (unveil(r[i].path, perms) != 0) {
            if (errno == ENOENT || errno == EACCES || errno == EPERM)
                continue;
            snprintf(err, errlen, "landlock: unveil %s \"%s\": %s", r[i].path, perms, strerror(errno));
            return false;
        }
        done++;
    }
    if (unveil(NULL, NULL) != 0) {
        snprintf(err, errlen, "landlock: cannot lock unveil: %s", strerror(errno));
        return false;
    }
    setenv("TITER_LANDLOCK", "yes", 1);             /* landlock_explain */
    log_info("landlock: file system access restricted to %zu paths (unveil)", done);
    return true;
}
#endif

#ifdef __FreeBSD__
/* The rules of unveil_all for the sandbox helper (src/capsicum.c): in capability mode titer reaches a path only
 * through it; without capability mode (seccomp no or log) nothing holds titer to them. */
static bool helper_rules(const config *c, const char *conf_path)
{
    if (c->seccomp != SC_YES) {
        log_warn("landlock: on FreeBSD the file rules are kept by capability mode (seccomp yes); with seccomp %s "
                 "titer runs without file system rules", c->seccomp == SC_NO ? "no" : "log");
        return true;
    }
    /* +1 the upgrade helper's socket */
    static ll_rule r[57 + 4 * CFG_MAX_RULE_FILES + 3 * CFG_MAX_LISTS + 2 * CFG_MAX_PWFILES + CFG_MAX_EVENTS + 1 + 8];
    memset(r, 0, sizeof r);
    size_t n = landlock_merge(r, landlock_rules(c, conf_path, "", r, sizeof r / sizeof r[0])), done = 0;
    for (size_t i = 0; i < n; i++) {
        char perms[5];
        unveil_perms(r[i].access, perms);
        done += perms[0] && capsicum_allow(r[i].path, perms);
    }
    capsicum_allow("", "");                         /* no rule at all is still the rules: nothing allowed */
    log_info("landlock: file system access restricted to %zu paths (capability mode, the sandbox helper)", done);
    return true;
}
#endif

bool landlock_apply(bool on, const config *c, const char *conf_path, bool inherited, char *err, size_t errlen)
{
    if (!inherited)
        unsetenv("TITER_LANDLOCK");                 /* only a titer before an upgrade sets it */
    if (!on) {
        if (inherited && getenv("TITER_LANDLOCK"))  /* a domain can be narrowed, never widened */
            log_warn("landlock no: the file system rules of the titer before the binary upgrade stay until a restart");
        return true;
    }
#ifdef __OpenBSD__
    return unveil_all(c, conf_path, err, errlen);
#elif defined(__FreeBSD__)
    (void)err;
    (void)errlen;
    return helper_rules(c, conf_path);
#elif defined(__NR_landlock_create_ruleset)
    int abi = (int)syscall(__NR_landlock_create_ruleset, NULL, 0, LL_CREATE_RULESET_VERSION);
    if (!landlock_handled(abi)) {
        int e = errno;
        if (e == EPERM)                         /* a filter of the service manager refuses the call itself */
            log_warn("landlock: a system call filter refuses Landlock's calls (%s), as systemd's SystemCallFilter= "
                     "without landlock_create_ruleset does (systemd before 254 ignores the group @sandbox); titer "
                     "runs without file system rules", strerror(e));
        else if (e == EOPNOTSUPP)
            log_warn("landlock: this kernel has Landlock turned off (lsm= of the kernel's command line lacks "
                     "landlock): %s; titer runs without file system rules", strerror(e));
        else
            log_warn("landlock: this kernel has no Landlock (Linux 5.13 or later, lsm=landlock): %s; "
                     "titer runs without file system rules", strerror(e));
        return true;
    }
    /* a new rule set also after an upgrade: it narrows the inherited one to what this
     * titer.conf needs, until the kernel's limit of 16 nested ones */
    size_t rules;
    int e = restrict_self(c, conf_path, abi, &rules, err, errlen);
    if (e == E2BIG && inherited && getenv("TITER_LANDLOCK")) {
        log_info("landlock: the file system rules of the titers before the binary upgrade stay "
                 "(the kernel's limit of nested rule sets)");
        return true;
    }
    if (e)
        return false;
    setenv("TITER_LANDLOCK", "yes", 1);             /* for a binary upgrade */
    log_info("landlock: file system access restricted to %zu directories (Landlock ABI %d)", rules, abi);
    return true;
#else
    (void)c;
    (void)conf_path;
    (void)err;
    (void)errlen;
    log_warn("landlock: this titer was built without the Landlock system calls; it runs without file system rules");
    return true;
#endif
}
