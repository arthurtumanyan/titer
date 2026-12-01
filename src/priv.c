/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <linux/capability.h>

#include "feature.h"
#include "log.h"
#include "priv.h"

static bool fail(char *err, size_t errlen, const char *what, const char *user)
{
    snprintf(err, errlen, "user %s: %s: %s", user, what, strerror(errno));
    return false;
}

static int caps_get(struct __user_cap_data_struct d[2])
{
    struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
    memset(d, 0, 2 * sizeof d[0]);      /* filled by the kernel; set first, so that no tool sees bytes unwritten */
    return (int)syscall(SYS_capget, &h, d);
}

static int caps_set(uint64_t keep)
{
    struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct d[2];
    for (int i = 0; i < 2; i++)
        d[i].effective = d[i].permitted = d[i].inheritable = (uint32_t)(keep >> (32 * i));
    return (int)syscall(SYS_capset, &h, d);
}

bool priv_has_cap(int cap)
{
    struct __user_cap_data_struct d[2];
    return caps_get(d) == 0 && (d[cap / 32].effective >> (cap % 32) & 1);
}

bool priv_check(const config *c, char *err, size_t errlen)
{
    if (!c->user[0])
        return true;
    errno = 0;
    const struct passwd *pw = getpwnam(c->user);
    if (!pw) {
        if (errno)
            return fail(err, errlen, "cannot look it up", c->user);
        snprintf(err, errlen, "user %s does not exist", c->user);
        return false;
    }
    if (geteuid() != 0 && geteuid() != pw->pw_uid) {
        snprintf(err, errlen, "user %s: titer runs as uid %u and can switch to another user only as root",
                 c->user, (unsigned)geteuid());
        return false;
    }
    return true;
}

static uint64_t caps_needed(const config *c, const ruleset *rs)
{
    uint64_t m = 0;
    for (uint32_t i = 0; i < c->n_listeners; i++)
        if (c->listeners[i].keep_client_ip || c->listeners[i].mode == LM_QUIC)   /* quic: IP_TRANSPARENT per flow */
            m |= 1ULL << CAP_NET_ADMIN;
    for (size_t i = 0; rs && i < rules_count(rs); i++) {
        const rule_t *r = rules_get(rs, i);
        if (r->has_mark)
            m |= 1ULL << CAP_NET_ADMIN;
        if (r->dev[0])
            m |= 1ULL << CAP_NET_RAW;
    }
    return m;
}

/* The bounding set down to keep: no later execve (a binary upgrade) gets another capability back.
 * Dropping needs CAP_SETPCAP; without it the set stays, and no_new_privs keeps an execve from
 * gaining what is not in the permitted set (file capabilities, set-user-ID). */
static bool bound_caps(uint64_t keep)
{
    if (!priv_has_cap(CAP_SETPCAP))
        return true;
    for (int cap = 0; cap < 64; cap++)
        if (!(keep >> cap & 1) && prctl(PR_CAPBSET_DROP, (long)cap, 0L, 0L, 0L) != 0)
            return errno == EINVAL;             /* past the kernel's last capability */
    return true;
}

/* no_new_privs and the bounding set cut to the permitted set, whatever seccomp and landlock say */
static bool no_new_privs(uint64_t keep, char *err, size_t errlen)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0 || !bound_caps(keep)) {
        snprintf(err, errlen, "cannot restrict the capabilities of later programs (no_new_privs, bounding set): %s",
                 strerror(errno));
        return false;
    }
    return true;
}

static uint64_t caps_permitted(void)
{
    struct __user_cap_data_struct d[2];
    return caps_get(d) == 0 ? (uint64_t)d[1].permitted << 32 | d[0].permitted : ~0ULL;
}

/* The admin socket titer bound at path, handed to uid:gid on its own descriptor: whatever someone who
 * may write its directory put at path since then (a link to a file of root's, a hard link) is not
 * changed. False with errno, ESTALE when path is not that socket any more. */
static bool hand_socket(const char *path, uid_t uid, gid_t gid)
{
    int fd = open(path, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return false;
    struct stat st;
    bool ok = fstat(fd, &st) == 0;
    if (ok && (!S_ISSOCK(st.st_mode) || st.st_nlink != 1 || st.st_uid != geteuid())) {
        errno = ESTALE;
        ok = false;
    }
    ok = ok && fchownat(fd, "", uid, gid, AT_EMPTY_PATH) == 0;
    int e = errno;
    close(fd);
    errno = e;
    return ok;
}

bool priv_drop(const config *c, const ruleset *rs, char *err, size_t errlen)
{
    const struct passwd *pw = c->user[0] ? getpwnam(c->user) : NULL;
    if (c->user[0] && !pw)
        return priv_check(c, err, errlen);
    if (!pw || geteuid() == pw->pw_uid) {       /* no user, already that user (root as root, an upgrade) */
        if (!no_new_privs(caps_permitted(), err, errlen))
            return false;
        if (pw)                                 /* said as after a switch: the check of who titer runs as */
            log_info("running as user %s (uid %u, gid %u), started as that user: nothing to switch", c->user,
                     (unsigned)pw->pw_uid, (unsigned)getegid());
        return true;
    }
    uid_t uid = pw->pw_uid;
    gid_t gid = pw->pw_gid;
    uint64_t keep = caps_needed(c, rs);
    if (!no_new_privs(keep, err, errlen))
        return false;
    if (c->admin_unix[0] && !hand_socket(c->admin_unix, uid, gid)) {
        if (errno == ESTALE) {
            snprintf(err, errlen, "user %s: cannot hand the admin socket over: %s is not the socket titer made "
                     "(a link or another file took its place)", c->user, c->admin_unix);
            return false;
        }
        return fail(err, errlen, "cannot hand the admin socket over", c->user);
    }
    if (initgroups(c->user, gid) != 0)
        return fail(err, errlen, "cannot set its groups", c->user);
    if (setgid(gid) != 0)
        return fail(err, errlen, "cannot switch the group", c->user);
    if (keep && prctl(PR_SET_KEEPCAPS, 1L, 0L, 0L, 0L) != 0)
        return fail(err, errlen, "cannot keep capabilities", c->user);
    if (setuid(uid) != 0)
        return fail(err, errlen, "cannot switch to it", c->user);
    if (keep) {
        prctl(PR_SET_KEEPCAPS, 0L, 0L, 0L, 0L);
        if (caps_set(keep) != 0)
            return fail(err, errlen, "cannot set the capabilities it keeps", c->user);
        for (int cap = 0; cap < 64; cap++)
            if (keep >> cap & 1 && prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, (long)cap, 0L, 0L) != 0)
                return fail(err, errlen, "cannot make the capabilities it keeps ambient", c->user);
    }
    errno = EPERM;
    if (setuid(0) == 0 || (gid != 0 && setgid(0) == 0)) {
        snprintf(err, errlen, "user %s: titer could switch back to root after switching to it", c->user);
        return false;
    }
    log_info("running as user %s (uid %u, gid %u)%s%s", c->user, (unsigned)uid, (unsigned)gid,
             keep & 1ULL << CAP_NET_ADMIN ? ", keeping CAP_NET_ADMIN" : "",
             keep & 1ULL << CAP_NET_RAW ? ", keeping CAP_NET_RAW" : "");
    return true;
}

static char g_default_user[64];

void priv_default_user(const char *name) { snprintf(g_default_user, sizeof g_default_user, "%s", name); }

uid_t priv_uid(const config *c)
{
    const char *name = c->user[0] ? c->user : g_default_user[0] ? g_default_user : NULL;
    const struct passwd *pw = name ? getpwnam(name) : NULL;
    return pw ? pw->pw_uid : geteuid();
}

void priv_warn_files(const config *c, uid_t uid)
{
    struct stat st;
    char dir[CFG_PATH_MAX];
    const char *slash = strrchr(c->pid_file, '/');
    if (c->pid_file[0] && slash) {
        size_t n = slash == c->pid_file ? 1 : (size_t)(slash - c->pid_file);
        snprintf(dir, sizeof dir, "%.*s", (int)n, c->pid_file);
        if (stat(dir, &st) == 0 && st.st_uid != uid)
            log_warn("pid_file %s: its directory %s is owned by uid %u, not by uid %u that titer runs as; titer may "
                     "create and remove files in it after the user switch (landlock): use a directory owned by "
                     "titer's user", c->pid_file, dir, (unsigned)st.st_uid, (unsigned)uid);
    }
    if (FEAT_explicit && c->proxy_users[0] && stat(c->proxy_users, &st) == 0 && st.st_mode & (S_IRGRP | S_IROTH))
        log_warn("proxy_users %s: the logins are readable by %s (mode %04o); keep the file readable by titer only "
                 "(chmod 600)", c->proxy_users, (st.st_mode & S_IRGRP) && (st.st_mode & S_IROTH) ? "group and others"
                 : st.st_mode & S_IRGRP ? "its group" : "others", (unsigned)(st.st_mode & 07777));
    if (FEAT_admin && c->admin_users[0] && stat(c->admin_users, &st) == 0 && st.st_mode & (S_IRGRP | S_IROTH))
        log_warn("admin_users %s: the logins are readable by %s (mode %04o); keep the file readable by titer only "
                 "(chmod 600)", c->admin_users, (st.st_mode & S_IRGRP) && (st.st_mode & S_IROTH) ? "group and others"
                 : st.st_mode & S_IRGRP ? "its group" : "others", (unsigned)(st.st_mode & 07777));
}
