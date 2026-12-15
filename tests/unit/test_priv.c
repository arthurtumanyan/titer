/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The insides of priv.c, built into this test: the permitted set read back (the bounding set of
 * later programs is cut to it), and the warnings about files: a pid_file directory titer's user
 * does not own, logins that group or others can read.
 * The admin socket's hand-over on its own descriptor, without a library put before titer's (so also
 * in a static build): the socket titer made is handed over, a link, a regular file or a second name of
 * the socket in its place is not (ESTALE). The user switch itself is tested by
 * tests/integ/test_hardening.py.
 */
#include "../../src/priv.c"

#include <fcntl.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/un.h>
#include "t.h"
#include "util.h"

static uint64_t status_caps(const char *key)
{
    char line[256];
    unsigned long long v = 0;
    FILE *f = fopen("/proc/self/status", "r");
    while (f && fgets(line, sizeof line, f))
        if (!strncmp(line, key, strlen(key)))
            v = strtoull(line + strlen(key), NULL, 16);
    if (f)
        fclose(f);
    return v;
}

/* what priv_warn_files logs, with stderr into a file */
static void warned(const config *c, uid_t uid, char *out, size_t cap)
{
    char path[] = "/tmp/titer-priv-log-XXXXXX";
    int fd = mkstemp(path), keep = dup(2);
    fflush(stderr);
    dup2(fd, 2);
    priv_warn_files(c, uid);
    fflush(stderr);
    dup2(keep, 2);
    close(keep);
    ssize_t k = pread(fd, out, cap - 1, 0);
    out[k > 0 ? k : 0] = '\0';
    close(fd);
    unlink(path);
}

static void warnings(void)
{
    /* proves: F-USER F-ADMIN-LOGIN */
    char dir[] = "/tmp/titer-priv-XXXXXX", out[2048], want[512], users[256], here[512];
    CHECK(mkdtemp(dir) != NULL && getcwd(here, sizeof here) != NULL);
    config c;
    memset(&c, 0, sizeof c);
    uid_t me = getuid(), other = me + 1;
    /* a pid_file in a directory another uid owns */
    snprintf(c.pid_file, sizeof c.pid_file, "%s/t.pid", dir);
    warned(&c, other, out, sizeof out);
    snprintf(want, sizeof want, "pid_file %s/t.pid: its directory %s is owned by uid %u, not by uid %u", dir, dir,
             (unsigned)me, (unsigned)other);
    CHECK(strstr(out, want) != NULL);
    warned(&c, me, out, sizeof out);
    CHECK_STR(out, "");
    /* a pid_file without a directory (the configuration's own is the current one): nothing */
    CHECK(chdir(dir) == 0);
    int fd = open("t.pid", O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
    CHECK(fd >= 0);
    close(fd);
    str_copy(c.pid_file, "t.pid");
    warned(&c, other, out, sizeof out);
    CHECK_STR(out, "");
    unlink("t.pid");
    CHECK(chdir(here) == 0);
    /* admin_users: readable by group and others, warned; 0600 or missing, not */
    c.pid_file[0] = '\0';
    if (!FEAT_admin) {
        rmdir(dir);
        return;
    }
    snprintf(users, sizeof users, "%s/users", dir);
    fd = open(users, O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
    CHECK(fd >= 0 && fchmod(fd, 0644) == 0);
    close(fd);
    str_copy(c.admin_users, users);
    warned(&c, me, out, sizeof out);
    snprintf(want, sizeof want, "admin_users %s: the logins are readable by group and others (mode 0644)", users);
    CHECK(strstr(out, want) != NULL);
    CHECK(chmod(users, 0600) == 0);
    warned(&c, me, out, sizeof out);
    CHECK_STR(out, "");
    unlink(users);
    warned(&c, me, out, sizeof out);
    CHECK_STR(out, "");
    /* no admin_users, and a pid_file in a directory others can read (/tmp): nothing about logins */
    c.admin_users[0] = '\0';
    str_copy(c.pid_file, "/tmp/t.pid");
    warned(&c, me, out, sizeof out);
    CHECK(strstr(out, "admin_users") == NULL);
    rmdir(dir);
}

/* R10: what someone who may write the socket's directory puts in its place between the bind and the
 * hand-over is not changed */
static void admin_socket(void)
{
    char dir[] = "/tmp/titer-priv-sock-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char sock[96], file[96], other[96];
    snprintf(sock, sizeof sock, "%s/ctl.sock", dir);
    snprintf(file, sizeof file, "%s/root-file", dir);
    snprintf(other, sizeof other, "%s/second", dir);
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    snprintf(a.sun_path, sizeof a.sun_path, "%s", sock);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(fd >= 0 && bind(fd, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(hand_socket(sock, getuid(), getgid()));                  /* the socket titer made */
    /* a link in its place */
    CHECK(rename(sock, other) == 0 && close(open(file, O_WRONLY | O_CREAT, 0600)) == 0 && symlink(file, sock) == 0);
    errno = 0;
    CHECK(!hand_socket(sock, getuid(), getgid()) && errno == ESTALE);   /* the link itself, not followed */
    /* a regular file in its place */
    CHECK(unlink(sock) == 0 && rename(file, sock) == 0);
    errno = 0;
    CHECK(!hand_socket(sock, getuid(), getgid()) && errno == ESTALE);
    /* the socket under a second name too (a hard link) */
    CHECK(unlink(sock) == 0 && link(other, sock) == 0);
    errno = 0;
    CHECK(!hand_socket(sock, getuid(), getgid()) && errno == ESTALE);
    close(fd);
    unlink(sock);
    unlink(other);
    rmdir(dir);
}

int main(void)
{
    admin_socket();
    /* proves: F-USER-CAPS */
    CHECK(caps_permitted() == status_caps("CapPrm:"));   /* what later programs may keep */
    warnings();
    return T_DONE();
}
