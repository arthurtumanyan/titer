/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * write() to the IPv6 forwarding sysctl answered as the handler of Linux 6.12 answered it (LD_PRELOAD,
 * tests/cli/test_syschange.sh): of "1\n" the number is taken and its length returned, the newline is left unread.
 * Every other write is passed on unchanged. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

ssize_t write(int fd, const void *buf, size_t n)
{
    static ssize_t (*real)(int, const void *, size_t);
    if (!real)
        real = (ssize_t (*)(int, const void *, size_t))dlsym(RTLD_NEXT, "write");
    char link[64], path[128];
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t k = readlink(link, path, sizeof path - 1);
    if (k > 0) {
        path[k] = '\0';
        if (strcmp(path, "/proc/sys/net/ipv6/conf/all/forwarding") == 0) {
            const char *b = buf;
            size_t d = 0;
            while (d < n && b[d] >= '0' && b[d] <= '9')
                d++;
            if (d > 0 && d < n)
                return real(fd, buf, d);
        }
    }
    return real(fd, buf, n);
}
