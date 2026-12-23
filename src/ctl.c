/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <getopt.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "titer.h"
#include "admin.h"
#include "config.h"
#include "ctl.h"
#include "priv.h"
#include "syschange.h"
#include "util.h"

#define CTL_WAIT_MS 30000                   /* for each part of the answer */
#define CTL_DEFAULT_CONFIG TITER_CONF_DEFAULT

static void usage(FILE *f)
{
    fprintf(f, "usage: titerctl [-s SOCKET | -c CONFIG] COMMAND [ARGS...]\n"
               "       titer ctl [-s SOCKET | -c CONFIG] COMMAND [ARGS...]\n"
               "  -s, --socket PATH   titer's admin_socket (default " CTL_DEFAULT_SOCKET ")\n"
               "  -c, --config FILE   take admin_socket from this configuration file\n"
               "commands (titerctl help asks titer for the full list):\n"
               "  stats [N] | metrics | top [hosts|clients] [N] [bytes|conns|denied] | conns | kill ID\n"
               "  reload | drain [DURATION] | upgrade | rules show | rules add RULE | rules del N | status | help\n"
               "  changes [--json] | undo   (the system changes of titer system apply; undo as root)\n");
}

int ctl_main(int argc, char **argv)
{
    static const struct option longopts[] = {
        { "socket", required_argument, NULL, 's' }, { "config", required_argument, NULL, 'c' },
        { "help", no_argument, NULL, 'h' }, { NULL, 0, NULL, 0 } };
    const char *path = CTL_DEFAULT_SOCKET, *conf = NULL;
    int o;
    /* a configuration read here is the service's: without 'user', that of the service manager's user (the files
     * it owns trusted as titer trusts them) */
    priv_default_user("titer");
    while ((o = getopt_long(argc, argv, "+s:c:h", longopts, NULL)) != -1) {
        switch (o) {
        case 's': path = optarg; break;
        case 'c': conf = optarg; break;
        case 'h': usage(stdout); return 0;
        default:  usage(stderr); return 2;
        }
    }
    if (optind == argc) {
        usage(stderr);
        return 2;
    }
    /* titerctl undo and changes: the journal of the system changes, read here (no control socket) */
    int sr = sys_ctl(argc - optind, argv + optind);
    if (sr >= 0)
        return sr;
    static config cfg;
    char err[512];
    if (conf) {
        if (!config_load(conf, &cfg, err, sizeof err)) {
            fprintf(stderr, "titerctl: %s\n", err);
            return 2;
        }
        if (!cfg.admin_unix[0]) {
            fprintf(stderr, "titerctl: %s has no admin_socket\n", conf);
            return 3;                           /* told apart: the service scripts then send SIGHUP instead */
        }
        path = cfg.admin_unix;
    }
    char line[ADMIN_REQ_MAX];
    size_t n = 0;
    for (int i = optind; i < argc; i++) {
        size_t l = strlen(argv[i]);
        if (n + l + 2 > sizeof line || strpbrk(argv[i], "\r\n")) {
            fprintf(stderr, "titerctl: the command is longer than %d bytes or has a line break\n", ADMIN_REQ_MAX - 2);
            return 2;
        }
        if (i > optind)
            line[n++] = ' ';
        memcpy(line + n, argv[i], l);
        n += l;
    }
    line[n++] = '\n';
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    if (strlen(path) >= sizeof a.sun_path) {
        fprintf(stderr, "titerctl: socket path too long: %s\n", path);
        return 2;
    }
    str_copy(a.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        fprintf(stderr, "titerctl: %s: %s (is titer running with admin_socket %s?)\n", path, strerror(errno), path);
        return 2;
    }
    if (send(fd, line, n, MSG_NOSIGNAL) != (ssize_t)n) {
        fprintf(stderr, "titerctl: %s: %s\n", path, strerror(errno));
        return 2;
    }
    /* "OK\n" or "ERR ": the rest goes to stdout or stderr as it comes */
    char buf[65536], head[4];
    size_t hl = 0;
    int rc = -1;
    for (;;) {
        struct pollfd pf = { .fd = fd, .events = POLLIN };
        if (poll(&pf, 1, CTL_WAIT_MS) != 1) {
            fprintf(stderr, "titerctl: no answer within %d s\n", CTL_WAIT_MS / 1000);
            return 2;
        }
        ssize_t k = recv(fd, buf, sizeof buf, 0);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            break;
        size_t off = 0;
        while (rc < 0 && off < (size_t)k && hl < 4)
            head[hl++] = buf[off++];
        if (rc < 0 && hl == 4) {
            if (!memcmp(head, "OK\n", 3)) {
                rc = 0;
                fwrite(head + 3, 1, 1, stdout);
            } else if (!memcmp(head, "ERR ", 4)) {
                rc = 1;
                fputs("titerctl: ", stderr);
            } else {
                break;
            }
        }
        if (rc >= 0)
            fwrite(buf + off, 1, (size_t)k - off, rc ? stderr : stdout);
    }
    close(fd);
    if (rc < 0 && hl == 3 && !memcmp(head, "OK\n", 3))
        rc = 0;                                 /* "OK\n" and nothing else */
    if (rc < 0) {
        fprintf(stderr, "titerctl: no valid answer from %s\n", path);
        return 2;
    }
    fflush(stdout);
    return rc;
}
