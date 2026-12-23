/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The /dev/pf descriptor of src/pfnat.c answers DIOCNATLOOK and nothing else (security review A-4): a read-only
 * descriptor of pf would answer every DIOCGET* request (the rules, the host's states, the tables). As root with pf
 * loaded, from tests/freebsd/test_capsicum.sh: pfnat_caps
 */
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>

#include "pfnat.h"

static int fails;

static void ck(const char *what, int ok)
{
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    fails += !ok;
}

int main(void)
{
    /* the descriptor pfnat.c keeps: the lowest free one before pfnat_open (open(2) takes it). Its rights are read
     * by cap_rights_get(3) and cap_ioctls_get(3), which need none; fcntl(F_KINFO) is refused on it as the rest */
    int pf = 3;
    while (fcntl(pf, F_GETFD) != -1)
        pf++;
    pfnat_open();
    if (pfnat_why()) {
        printf("FAIL pfnat_open: %s\n", pfnat_why());
        return 1;
    }
    cap_rights_t have, only;
    cap_rights_init(&only, CAP_IOCTL);
    unsigned long cmds[4] = { 0 };
    ssize_t nc = cap_ioctls_get(pf, cmds, 4);
    ck("pfnat_open keeps a descriptor of /dev/pf with CAP_IOCTL alone, DIOCNATLOOK the one request it allows",
       fcntl(pf, F_GETFD) != -1 && cap_rights_get(pf, &have) == 0 && cap_rights_contains(&only, &have) &&
       cap_rights_contains(&have, &only) && nc == 1 && cmds[0] == DIOCNATLOOK);
    struct pfioc_nv nv;
    char buf[4096];
    memset(&nv, 0, sizeof nv);
    nv.data = buf;
    nv.size = sizeof buf;
    errno = 0;
    int r = ioctl(pf, DIOCGETSTATUSNV, &nv);
    ck("DIOCGETSTATUSNV on it: ENOTCAPABLE", r < 0 && errno == ENOTCAPABLE);
    struct pfioc_rule pr;
    memset(&pr, 0, sizeof pr);
    errno = 0;
    r = ioctl(pf, DIOCGETRULES, &pr);
    ck("DIOCGETRULES on it: ENOTCAPABLE", r < 0 && errno == ENOTCAPABLE);
    struct pfioc_natlook nl;
    memset(&nl, 0, sizeof nl);
    nl.af = AF_INET;                    /* addresses and ports of no state (pf answers EINVAL to zeros) */
    nl.proto = IPPROTO_TCP;
    nl.direction = PF_OUT;
    nl.saddr.v4.s_addr = htonl(0x0afffe01);
    nl.daddr.v4.s_addr = htonl(0x0afffe02);
    nl.sport = htons(40999);
    nl.dport = htons(443);
    errno = 0;
    r = ioctl(pf, DIOCNATLOOK, &nl);
    ck("DIOCNATLOOK on it is made (no such state: ENOENT, not ENOTCAPABLE)", r < 0 && errno == ENOENT);
    return fails ? 1 : 0;
}
