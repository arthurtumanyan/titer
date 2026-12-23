/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * read_text_file and config_load against real files in a temporary directory; the descriptor
 * read_text_file opens is close-on-exec.
 */
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/un.h>
#include "t.h"
#include "config.h"
#include "feature.h"

/* read_text_file checks its descriptor with fstat: the descriptor flags then, -1 = not asked. This
 * definition takes the C library's place in the test binary. */
static int fd_flags = -1;

/* FreeBSD's ThreadSanitizer runtime defines fstat itself (an interceptor): the replacement would be a second definition */
#if defined(__has_feature)
#if __has_feature(thread_sanitizer) && defined(__FreeBSD__)
#define NO_FSTAT_WRAP 1
#endif
#endif
#if defined(AT_EMPTY_PATH) && !defined(NO_FSTAT_WRAP)
#define FSTAT_WRAP 1
#endif

#ifdef FSTAT_WRAP
int fstat(int fd, struct stat *st)
{
    fd_flags = fcntl(fd, F_GETFD);
    return fstatat(fd, "", st, AT_EMPTY_PATH);
}
#endif

static char dir[200];                    /* $TMPDIR/titer-test-XXXXXX, checked in main */
static char err[600];

static void put(const char *name, const void *data, size_t n)
{
    char p[1024];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "wb");
    fwrite(data, 1, n, f);
    fclose(f);
}

static char *rd(const char *name, size_t max)
{
    char p[1024];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    return read_text_file(p, max, err, sizeof err);
}

static void reading(void)
{
    /* proves: F-CFG-ERRORS F-CFG-DIRECTIVES */
    char *t;
    put("empty", "", 0);
    t = rd("empty", 100); CHECK(t && t[0] == '\0'); free(t);
    put("small", "abc\n", 4);
    t = rd("small", 100); CHECK(t && !strcmp(t, "abc\n")); free(t);
    /* exactly at the limit, across several buffer growths */
    static char big[20000];
    memset(big, 'x', sizeof big);
    put("big", big, sizeof big);
    t = rd("big", sizeof big); CHECK(t && strlen(t) == sizeof big); free(t);
    t = rd("big", sizeof big - 1); CHECK(t == NULL); CHECK(strstr(err, "larger than 19999 bytes") != NULL);
    t = rd("big", 4096); CHECK(t == NULL); CHECK(strstr(err, "larger than 4096") != NULL);
    t = rd("big", 4097); CHECK(t == NULL);
    put("b4096", big, 4096);
    t = rd("b4096", 4096); CHECK(t && strlen(t) == 4096); free(t);
    put("b4097", big, 4097);
    t = rd("b4097", 4096); CHECK(t == NULL);
    t = rd("b4097", 4097); CHECK(t && strlen(t) == 4097); free(t);
    /* limits below the initial buffer size */
    t = rd("small", 4); CHECK(t && !strcmp(t, "abc\n")); free(t);
    t = rd("small", 3); CHECK(t == NULL);
    t = rd("empty", 0); CHECK(t && t[0] == '\0'); free(t);
    t = rd("small", 0); CHECK(t == NULL);
    put("nul", "ab\0cd", 5);
    t = rd("nul", 100); CHECK(t == NULL); CHECK(strstr(err, "contains a NUL byte") != NULL);
    put("nulend", "abcd\0", 5);
    t = rd("nulend", 100); CHECK(t == NULL);
    t = rd("missing", 100); CHECK(t == NULL); CHECK(strstr(err, "No such file or directory") != NULL);
    t = read_text_file(dir, 100, err, sizeof err); CHECK(t == NULL); CHECK(strstr(err, "not a regular file") != NULL);
    t = read_text_file("/dev/null", 100, err, sizeof err); CHECK(t == NULL); CHECK(strstr(err, "not a regular file") != NULL);
    /* the descriptor is close-on-exec: a reload may read a file while a binary upgrade starts
     * the new process (fileno below sees it) */
    put("cloexec", "x\n", 2);
    fd_flags = -1;
    t = rd("cloexec", 100); CHECK(t && !strcmp(t, "x\n")); free(t);
#ifdef FSTAT_WRAP
    CHECK(fd_flags >= 0 && (fd_flags & FD_CLOEXEC));
#endif
}

static void loading(void)
{
    /* proves: F-CFG-DIRECTIVES F-CFG-ERRORS */
    static config c;
    char p[1024];
    put("t.conf", "listen 127.0.0.1:1 reverse\nrules r1\nrules /abs/r2\nrules sub/r3\n", 62);
    snprintf(p, sizeof p, "%s/t.conf", dir);
    CHECK(config_load(p, &c, err, sizeof err));
    char want[600];
    snprintf(want, sizeof want, "%s/r1", dir);      CHECK_STR(c.rule_files[0], want);
    CHECK_STR(c.rule_files[1], "/abs/r2");
    snprintf(want, sizeof want, "%s/sub/r3", dir);  CHECK_STR(c.rule_files[2], want);
    /* a path without a directory part stays relative */
    char cwd[512];
    CHECK(getcwd(cwd, sizeof cwd) != NULL);
    CHECK(chdir(dir) == 0);
    CHECK(config_load("t.conf", &c, err, sizeof err));
    CHECK_STR(c.rule_files[0], "r1");
    CHECK(chdir(cwd) == 0);
    /* the other file paths too; syslog and absolute paths stay as they are */
    put("users", "u:p\n", 4);
    /* keys of features left out of the build are refused, so only the built ones are given */
    char ob[512];
    snprintf(ob, sizeof ob, "listen 127.0.0.1:1 reverse\naccess_log log/a.log\npid_file run/t.pid\n"
             "client_address hash key\n%s%s", FEAT_explicit ? "proxy_users users\n" : "",
             FEAT_admin ? "admin_socket ctl.sock\nadmin 127.0.0.1:1\nadmin_users users\n" : "");
    const char *other = ob;
    put("o.conf", other, strlen(other));
    snprintf(p, sizeof p, "%s/o.conf", dir);
    CHECK(config_load(p, &c, err, sizeof err) || (fprintf(stderr, "  '%s'\n", err), 0));
    snprintf(want, sizeof want, "%s/log/a.log", dir);  CHECK_STR(c.access_log, want);
    snprintf(want, sizeof want, "%s/run/t.pid", dir);  CHECK_STR(c.pid_file, want);
    snprintf(want, sizeof want, "%s/key", dir);        CHECK_STR(c.client_key, want);
    snprintf(want, sizeof want, "%s/users", dir);
    if (FEAT_explicit) CHECK_STR(c.proxy_users, want);
    if (FEAT_admin) {
        CHECK_STR(c.admin_users, want);
        snprintf(want, sizeof want, "%s/ctl.sock", dir);
        CHECK_STR(c.admin_unix, want);
    }
    other = "listen 127.0.0.1:1 reverse\naccess_log syslog\npid_file /run/t.pid\n";
    put("o.conf", other, strlen(other));
    CHECK(config_load(p, &c, err, sizeof err));
    CHECK_STR(c.access_log, "syslog");
    CHECK_STR(c.pid_file, "/run/t.pid");
    /* joined path at the limit: dir + "/" + name must be < CFG_PATH_MAX */
    size_t dl = strlen(dir) + 1;
    char name[CFG_PATH_MAX + 1], conf[CFG_PATH_MAX + 64];
    memset(name, 'n', sizeof name);
    name[CFG_PATH_MAX - 1 - dl] = '\0';                 /* joined length CFG_PATH_MAX - 1: fits */
    int n = snprintf(conf, sizeof conf, "listen 127.0.0.1:1 reverse\nrules %s\n", name);
    put("lim.conf", conf, (size_t)n);
    snprintf(p, sizeof p, "%s/lim.conf", dir);
    CHECK(config_load(p, &c, err, sizeof err));
    CHECK_EQ(strlen(c.rule_files[0]), CFG_PATH_MAX - 1);
    name[CFG_PATH_MAX - 1 - dl] = 'n';
    name[CFG_PATH_MAX - dl] = '\0';                     /* joined length CFG_PATH_MAX: too long */
    n = snprintf(conf, sizeof conf, "listen 127.0.0.1:1 reverse\nrules %s\n", name);
    put("lim2.conf", conf, (size_t)n);
    snprintf(p, sizeof p, "%s/lim2.conf", dir);
    CHECK(!config_load(p, &c, err, sizeof err));
    CHECK(strstr(err, "too long after joining") != NULL);
    /* admin_socket: at most sizeof sun_path - 1 bytes after joining too (107 on Linux, 103 on OpenBSD; titer -t
     * accepts no socket titer cannot open) */
    if (FEAT_admin) {
        const size_t um = sizeof ((struct sockaddr_un *)0)->sun_path - 1;
        size_t sl = dl < um - 7 ? um - dl : 7;              /* a $TMPDIR that long: the check below fails */
        CHECK(dl < um - 7);
        memset(name, 's', sizeof name);
        name[sl] = '\0';                                    /* joined: um bytes */
        n = snprintf(conf, sizeof conf, "listen 127.0.0.1:1 reverse\nadmin_socket %s\n", name);
        put("sock.conf", conf, (size_t)n);
        snprintf(p, sizeof p, "%s/sock.conf", dir);
        CHECK(config_load(p, &c, err, sizeof err) && strlen(c.admin_unix) == um);
        name[sl] = 's';
        name[sl + 1] = '\0';                                /* joined: um + 1 bytes */
        n = snprintf(conf, sizeof conf, "listen 127.0.0.1:1 reverse\nadmin_socket %s\n", name);
        put("sock.conf", conf, (size_t)n);
        CHECK(!config_load(p, &c, err, sizeof err));
        char want_msg[120];
        snprintf(want_msg, sizeof want_msg, "sock.conf: admin_socket: a unix socket path has at most %zu bytes, %zu after joining",
                 um, um + 1);
        CHECK(strstr(err, want_msg) != NULL || (fprintf(stderr, "  '%s'\n", err), 0));
    }
    /* errors from reading and from parsing are passed through */
    snprintf(p, sizeof p, "%s/none.conf", dir);
    CHECK(!config_load(p, &c, err, sizeof err)); CHECK(strstr(err, "No such file") != NULL);
    put("bad.conf", "listen x\n", 9);
    snprintf(p, sizeof p, "%s/bad.conf", dir);
    CHECK(!config_load(p, &c, err, sizeof err));
    snprintf(want, sizeof want, "%s/bad.conf:1:", dir);
    CHECK(strncmp(err, want, strlen(want)) == 0);
    /* config file larger than 1 MiB */
    static char huge[(1 << 20) + 2];
    memset(huge, '#', sizeof huge);
    put("huge.conf", huge, sizeof huge);
    snprintf(p, sizeof p, "%s/huge.conf", dir);
    CHECK(!config_load(p, &c, err, sizeof err)); CHECK(strstr(err, "larger than") != NULL);
}

int main(void)
{
    /* in $TMPDIR, so that test runners can keep it inside their own temporary tree */
    const char *base = getenv("TMPDIR");
    if (!base || !*base || strlen(base) > sizeof dir - 20)
        base = "/tmp";
    snprintf(dir, sizeof dir, "%s/titer-test-XXXXXX", base);
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
    reading();
    loading();
    char cmd[600];
    snprintf(cmd, sizeof cmd, "rm -rf -- '%s'", dir);
    if (system(cmd) != 0) fprintf(stderr, "cleanup failed\n");
    return T_DONE();
}
