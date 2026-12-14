/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The reading of a packet NFLOG hands titer for firewall_forward deny (src/fwlog.c): the protocol and destination
 * port of IPv4 and IPv6 packets (TCP, UDP, ICMP, ESP), IPv6 extension headers walked, a later fragment without a
 * port, and truncated or foreign packets refused; the flows of the refusals (the table's bound, the eviction of the
 * least recently refused, the lines a second, the refusals of evicted flows counted as unlogged, the top list).
 * proves: F-SYSCHANGE-FORWARD F-FWLOG-FLOWS
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "t.h"
#include "../../src/fwlog.h"
#include "../../src/sbuf.h"

static uint8_t pk[128];

static void v4(uint8_t proto, uint16_t port, uint16_t frag)
{
    memset(pk, 0, sizeof pk);
    pk[0] = 0x45;
    pk[6] = (uint8_t)(frag >> 8);
    pk[7] = (uint8_t)frag;
    pk[9] = proto;
    pk[20 + 2] = (uint8_t)(port >> 8);
    pk[20 + 3] = (uint8_t)port;
}

static void packets(void)
{
    uint8_t pr = 0;
    uint16_t po = 1;
    v4(6, 8080, 0);
    CHECK(fwlog_packet(pk, 40, &pr, &po) && pr == 6 && po == 8080);
    v4(17, 51820, 0x4000);                      /* don't fragment: still the first */
    CHECK(fwlog_packet(pk, 28, &pr, &po) && pr == 17 && po == 51820);
    v4(17, 53, 0x0010);                         /* a later fragment: no transport header */
    CHECK(fwlog_packet(pk, 28, &pr, &po) && pr == 17 && po == 0);
    v4(1, 0x0800, 0);                           /* ICMP: no port, whatever follows */
    CHECK(fwlog_packet(pk, 28, &pr, &po) && pr == 1 && po == 0);
    v4(50, 7, 0);
    CHECK(fwlog_packet(pk, 28, &pr, &po) && pr == 50 && po == 0);
    v4(6, 8080, 0);
    CHECK(!fwlog_packet(pk, 22, &pr, &po));     /* the ports cut off */
    CHECK(!fwlog_packet(pk, 19, &pr, &po));
    pk[0] = 0x44;                               /* a header length below 20 */
    CHECK(!fwlog_packet(pk, 40, &pr, &po));
    pk[0] = 0x4f;                               /* 60 bytes of header in 40 */
    CHECK(!fwlog_packet(pk, 40, &pr, &po));
    pk[0] = 0x55;                               /* neither IPv4 nor IPv6 */
    CHECK(!fwlog_packet(pk, 40, &pr, &po));
    CHECK(!fwlog_packet(pk, 0, &pr, &po));

    memset(pk, 0, sizeof pk);                   /* IPv6, UDP 443 */
    pk[0] = 0x60;
    pk[6] = 17;
    pk[40 + 2] = 0x01;
    pk[40 + 3] = 0xbb;
    CHECK(fwlog_packet(pk, 48, &pr, &po) && pr == 17 && po == 443);
    CHECK(!fwlog_packet(pk, 39, &pr, &po));
    pk[6] = 0;                                  /* hop-by-hop (8 bytes), then a fragment header, then TCP 22 */
    pk[40] = 44;
    pk[41] = 0;
    pk[48] = 6;
    pk[56 + 2] = 0;
    pk[56 + 3] = 22;
    CHECK(fwlog_packet(pk, 64, &pr, &po) && pr == 6 && po == 22);
    pk[48 + 2] = 0x00;                          /* a later fragment */
    pk[48 + 3] = 0x08;
    CHECK(fwlog_packet(pk, 64, &pr, &po) && pr == 6 && po == 0);
    CHECK(!fwlog_packet(pk, 52, &pr, &po));     /* the fragment header cut off */
    pk[6] = 58;                                 /* ICMPv6 */
    CHECK(fwlog_packet(pk, 48, &pr, &po) && pr == 58 && po == 0);
    memset(pk, 0, sizeof pk);                   /* IPv6 with an authentication header (16 bytes), then GRE */
    pk[0] = 0x60;
    pk[6] = 51;
    pk[40] = 47;
    pk[41] = 2;                                 /* (2 + 2) * 4 = 16 bytes */
    CHECK(fwlog_packet(pk, 64, &pr, &po) && pr == 47 && po == 0);
    pk[40] = 17;                                /* ... then UDP 4500: its port read after the header */
    pk[56 + 2] = 0x11;
    pk[56 + 3] = 0x94;
    CHECK(fwlog_packet(pk, 64, &pr, &po) && pr == 17 && po == 4500);
    CHECK(!fwlog_packet(pk, 47, &pr, &po));     /* the authentication header cut off */
    memset(pk, 0, sizeof pk);                   /* nine extension headers: more than are walked */
    pk[0] = 0x60;
    pk[6] = 60;
    for (int i = 0; i < 9; i++)
        pk[40 + i * 8] = 60;
    CHECK(!fwlog_packet(pk, 128, &pr, &po));
}

/* the flows of the refusals: the table of FWLOG_FLOWS, the least recently refused dropped first, FWLOG_LINES_S lines a
 * second (no access log here: the lines are taken from the budget all the same), the top list of /stats */
static void flows(void)
{
    sbuf b;
    for (unsigned i = 0; i < 5000; i++) {      /* 5000 clients, each one GRE packet to 10.2.0.2 */
        v4(47, 0, 0);
        pk[12] = 10;
        pk[13] = (uint8_t)(i >> 16);
        pk[14] = (uint8_t)(i >> 8);
        pk[15] = (uint8_t)i;
        pk[16] = 10, pk[17] = 2, pk[18] = 0, pk[19] = 2;
        fwlog_feed(pk, 28);
    }
    for (int k = 0; k < 10; k++) {             /* one flow refused ten times: first in the top list */
        v4(17, 51820, 0);
        pk[12] = 192, pk[13] = 168, pk[14] = 1, pk[15] = 20;
        pk[16] = 203, pk[17] = 0, pk[18] = 113, pk[19] = 9;
        fwlog_feed(pk, 28);
    }
    sbuf_init(&b, 1 << 16);
    fwlog_json(&b);
    CHECK(b.p && strstr(b.p, "\"flows\":4096,\"flows_evicted\":905,"));
    /* the first 100 flows got their line in the budget of the second; the evicted ones after them had none: their
     * refusals are counted as unlogged (a second turning over meanwhile gives at most 100 more lines) */
    const char *u = b.p ? strstr(b.p, "\"unlogged\":") : NULL;
    long un = u ? strtol(u + 11, NULL, 10) : -1;
    CHECK(un >= 705 && un <= 805);
    CHECK(b.p && strstr(b.p, "\"top\":[{\"client\":\"192.168.1.20\",\"dst\":\"203.0.113.9:51820\",\"proto\":\"udp\","
                             "\"port\":51820,\"packets\":10,"));
    if (!(b.p && strstr(b.p, "\"flows\":4096")) || un < 705 || un > 805)
        fprintf(stderr, "  %s\n", b.p ? b.p + (strlen(b.p) > 600 ? strlen(b.p) - 600 : 0) : "");
    sbuf_free(&b);
}

int main(void)
{
    packets();
    flows();
    return T_DONE();
}
