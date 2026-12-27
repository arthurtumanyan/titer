/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The flow table and the records of quicrelay.c, built into this test with one hash bucket, so
 * that every flow is on the same chain: a lookup must compare listener, client and original
 * destination in full, and removing a flow must leave the others findable. Also the address
 * helpers, the access-log line and the recognition of another QUIC connection on a relayed
 * flow (the client Initial of RFC 9001 A.2 as golden file). Also, with a clock the test sets: the
 * connection IDs and limits of a server's Retry and of the datagrams held before a decision (an
 * Initial of another connection among them dropped at the decision), the facts read from a hello
 * (a name of the largest size), the per-client hello count, the limits changed by a reload, the
 * poll time-out and the time-outs of flows, the end of the thread's loop and a titerctl request it
 * does not answer in time. Also, on Linux, datagrams the kernel joined (UDP_GRO, UDP_SEGMENT), with a
 * recvmsg that gives batches of the test's and a sendmsg that refuses joined ones: every datagram arrives
 * with its size and in order, the checks of each one hold inside a batch, and a refusal costs none. The
 * relay itself is tested end to end by tests/integ/test_quic.py.
 */
#define QUIC_BUCKETS 1
/* time.h first: on 32-bit musl it renames clock_gettime to __clock_gettime64 by an asm label, which
 * would otherwise go to t_clock_gettime and replace the C library's clock in the whole test */
#include <time.h>
#define clock_gettime t_clock_gettime   /* quicrelay.c's monotonic clock, set by the test (t_mono) */
static int t_clock_gettime(clockid_t id, struct timespec *ts);
#ifdef __linux__
#include <sys/socket.h>
#define recvmsg t_recvmsg               /* a batch of the test's (t_in), else the kernel's */
#define sendmsg t_sendmsg               /* counts the joined sends, refuses them with t_refuse */
static ssize_t t_recvmsg(int fd, struct msghdr *m, int flags);
static ssize_t t_sendmsg(int fd, const struct msghdr *m, int flags);
#endif
#include "../../src/quicrelay.c"
#undef clock_gettime
#undef recvmsg
#undef sendmsg

#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include "metrics.h"
#include "t.h"
#include "util.h"
#include "vendor/gcm.h"

static uint64_t t_mono;                 /* ms; 0: the real clock */

static int t_clock_gettime(clockid_t id, struct timespec *ts)
{
    if (id == CLOCK_MONOTONIC && t_mono) {
        ts->tv_sec = (time_t)(t_mono / 1000);
        ts->tv_nsec = (long)(t_mono % 1000) * 1000000;
        return 0;
    }
    return clock_gettime(id, ts);
}

static struct sockaddr_storage v4(const char *ip, uint16_t port)
{
    struct sockaddr_storage ss = { 0 };
    struct sockaddr_in *a = (struct sockaddr_in *)&ss;
    a->sin_family = AF_INET;
    a->sin_port = htons(port);
    inet_pton(AF_INET, ip, &a->sin_addr);
    return ss;
}

static struct sockaddr_storage v6(const char *ip, uint16_t port)
{
    struct sockaddr_storage ss = { 0 };
    struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
    a->sin6_family = AF_INET6;
    a->sin6_port = htons(port);
    inet_pton(AF_INET6, ip, &a->sin6_addr);
    return ss;
}

static config cfg;

static void table(void)
{
    /* proves: F-QUIC-RELAY */
    struct sockaddr_storage p1 = v4("10.1.0.2", 5000), p1b = v4("10.1.0.2", 5001), p2 = v4("10.1.0.3", 5000),
                            o1 = v4("10.2.0.2", 443), o2 = v4("10.2.0.3", 443), o1b = v4("10.2.0.2", 444),
                            q1 = v6("fd01::2", 5000), q2 = v6("fd02::2", 443);
    flow *a = flow_new(0, &p1, &o1, &o1), *b = flow_new(0, &p2, &o1, &o1), *c = flow_new(0, &p1, &o2, &o2),
         *d = flow_new(1, &p1, &o1, &o1), *e = flow_new(0, &p1b, &o1, &o1), *f = flow_new(0, &p1, &o1b, &o1b),
         *g = flow_new(0, &q1, &q2, &q2);
    CHECK(a && b && c && d && e && f && g);
    CHECK_EQ(g_nflows, 7);
    CHECK_EQ(g_npending, 7);
    /* each found by all of listener, client address and port, destination address and port */
    CHECK(find(0, &p1, &o1) == a);
    CHECK(find(0, &p2, &o1) == b);
    CHECK(find(0, &p1, &o2) == c);
    CHECK(find(1, &p1, &o1) == d);
    CHECK(find(0, &p1b, &o1) == e);
    CHECK(find(0, &p1, &o1b) == f);
    CHECK(find(0, &q1, &q2) == g);
    CHECK(find(0, &p2, &o2) == NULL);
    CHECK(find(2, &p1, &o1) == NULL);
    CHECK(find(0, &q1, &o1) == NULL);
    /* removed from the middle, the head and the tail of the chain */
    flow_free(b, NULL);
    CHECK(find(0, &p2, &o1) == NULL);
    CHECK(find(0, &p1, &o1) == a && find(0, &p1, &o2) == c && find(1, &p1, &o1) == d);
    flow_free(g, NULL);                         /* the last one added: the head */
    CHECK(find(0, &q1, &q2) == NULL && find(0, &p1, &o1b) == f);
    flow_free(a, NULL);                         /* the first one added: the tail */
    CHECK(find(0, &p1, &o1) == NULL && find(0, &p1b, &o1) == e && find(1, &p1, &o1) == d);
    CHECK_EQ(g_nflows, 4);
    CHECK_EQ(g_npending, 4);
    /* hello_end gives back the place of a flow that waited for a hello, once */
    hello_end(c);
    hello_end(c);
    CHECK_EQ(g_npending, 3);
    CHECK_EQ(g_nflows, 4);
    while (g_flows)
        flow_free(g_flows, NULL);
    free_dead();
    CHECK_EQ(g_nflows, 0);
    CHECK_EQ(g_npending, 0);
    CHECK(g_hash[0] == NULL);

    /* at most QUIC_PENDING flows wait for a hello */
    for (int i = 0; i < QUIC_PENDING; i++) {
        struct sockaddr_storage p = v4("10.1.0.2", (uint16_t)(10000 + i));
        CHECK(flow_new(0, &p, &o1, &o1) != NULL);
    }
    struct sockaddr_storage p = v4("10.1.0.2", 20000);
    CHECK(flow_new(0, &p, &o1, &o1) == NULL);
    CHECK_EQ(g_nflows, QUIC_PENDING);
    hello_end(g_flows);                         /* decided: no longer waiting, so room for one */
    CHECK(flow_new(0, &p, &o1, &o1) != NULL);
    CHECK(flow_new(0, &p1, &o1, &o1) == NULL);
    while (g_flows)
        flow_free(g_flows, NULL);
    free_dead();
}

static void addresses(void)
{
    struct sockaddr_storage m = v6("::ffff:10.1.0.2", 7), p6 = v6("fd01::2", 8), p4 = v4("10.1.0.2", 9), z = v6("::", 1);
    unmap(&m);
    CHECK(m.ss_family == AF_INET && ((struct sockaddr_in *)&m)->sin_addr.s_addr == inet_addr("10.1.0.2") &&
          port_of(&m) == 7);
    struct sockaddr_storage keep = p6;
    unmap(&p6);
    CHECK(memcmp(&keep, &p6, sizeof keep) == 0);
    keep = p4;
    unmap(&p4);
    CHECK(memcmp(&keep, &p4, sizeof keep) == 0);
    keep = z;
    unmap(&z);
    CHECK(memcmp(&keep, &z, sizeof keep) == 0);
    CHECK_EQ(port_of(&p6), 8);
    CHECK_EQ(port_of(&p4), 9);
    CHECK_EQ(sa_len(&p4), sizeof(struct sockaddr_in));
    CHECK_EQ(sa_len(&p6), sizeof(struct sockaddr_in6));
}

static void records(void)
{
    struct sockaddr_storage p = v4("10.1.0.2", 5000), o = v4("10.2.0.2", 443), u = v4("10.2.0.3", 443);
    flow *f = flow_new(0, &p, &o, &o);
    CHECK(f != NULL);
    char line[1024];
    str_copy(f->host, "a.example");
    f->proto = P_QUIC;
    f->up = 1234;
    f->down = 56789;
    logfmt fa, fe;
    logfmt_access_default(&fa);
    logfmt_all(&fe);
    size_t n = record(f, "closed", NULL, &fa, false, true, line, sizeof line);
    CHECK(n == strlen(line) && n > 21 && line[n - 1] == '\n');
    CHECK(strncmp(line + 21, "q 10.1.0.2:5000 10.2.0.2:443 a.example quic rule=0 closed up=1234 down=56789 ms=", 80) == 0);
    f->dst = u;                                 /* the destination it was sent to, once known */
    f->proto = P_UDP;
    f->host[0] = '\0';
    n = record(f, "denied", NULL, &fe, true, false, line, sizeof line);
    CHECK(n == strlen(line) && line[n - 1] == '}');
    CHECK(strstr(line, "\"listener\":\"q\",\"client\":\"10.1.0.2:5000\",\"dst\":\"10.2.0.3:443\",\"host\":\"\","
                       "\"proto\":\"udp\",\"rule\":0,\"result\":\"denied\",\"up\":1234,\"down\":56789,\"ms\":") != NULL);
    n = record(f, "denied", NULL, &fe, true, true, line, sizeof line);
    CHECK(line[n - 1] == '\n' && line[n - 2] == '}');
    CHECK_EQ(record(f, "closed", NULL, &fa, false, true, line, 40), 0);   /* does not fit: nothing */
    n = record(f, "closed", NULL, &fa, false, true, line, sizeof line);
    CHECK_EQ(record(f, "closed", NULL, &fa, false, true, line, n), 0);   /* one byte short (the NUL): nothing */
    CHECK_EQ(record(f, "closed", NULL, &fa, false, true, line, n + 1), n);
    flow_free(f, NULL);
    free_dead();
}

/* A protected v1 client Initial under dcid (dl bytes): the frames fr, padded until the datagram has
 * size bytes (0: no padding), and the packet number pn, of which 1 byte is sent. */
static size_t initial(uint8_t *out, const uint8_t *dcid, uint8_t dl, unsigned pn, const uint8_t *fr, size_t fl, size_t size)
{
    static quic_hello_state ks;
    static uint8_t pay[2048];
    memset(pay, 0, sizeof pay);
    memcpy(pay, fr, fl);
    if (size)
        fl = size - (1 + 4 + 1 + dl + 1 + 1 + 2) - 1 - 16;
    quic_initial_keys(&ks, QUIC_V1, dcid, dl);
    size_t k = 0;
    out[k++] = 0xc0;                                    /* Initial, packet number of 1 byte */
    out[k++] = 0; out[k++] = 0; out[k++] = 0; out[k++] = 1;
    out[k++] = dl;
    memcpy(out + k, dcid, dl);
    k += dl;
    out[k++] = 0;                                       /* no SCID, no token */
    out[k++] = 0;
    out[k++] = (uint8_t)(0x40 | (1 + fl + 16) >> 8);    /* Length: packet number, frames, tag */
    out[k++] = (uint8_t)(1 + fl + 16);
    size_t pn_off = k;
    out[k++] = (uint8_t)pn;
    uint8_t iv[12];
    memcpy(iv, ks.iv, 12);
    iv[11] ^= (uint8_t)pn;
    iv[10] ^= (uint8_t)(pn >> 8);
    aes128_gcm_seal(&ks.key, iv, out, k, pay, fl, out + k, out + k + fl);
    k += fl + 16;
    uint8_t mask[16];
    aes128_encrypt(&ks.hp, out + pn_off + 4, mask);
    out[0] ^= mask[0] & 0x0f;
    out[pn_off] ^= mask[1];
    return k;
}

/* one with a CRYPTO frame of a hello's first bytes and no padding: a datagram well below 1200 bytes
 * that authenticates under its own keys */
static size_t small_initial(uint8_t *out, const uint8_t *dcid)
{
    static const uint8_t fr[] = { 0x06, 0x00, 0x11, 0x01, 0x00, 0x00, 0xed, 0x03, 0x03, 0xeb, 0xf8,
                                  0xfa, 0x56, 0xf1, 0x29, 0x39, 0xb9, 0x58, 0x4a, 0x38 };
    return initial(out, dcid, 8, 0, fr, sizeof fr, 0);
}

/* the connection of the client Initial d is the one decided on */
static void decided_by(flow *f, const uint8_t *d, size_t n)
{
    static quic_hello_state s;
    tls_hello th;
    quic_hello_init(&s);
    CHECK_EQ(quic_hello_feed(&s, d, n, g_scratch, &th), QUIC_OK);
    CHECK(decide_on(f, &s));
}

static size_t long_head(uint8_t *p, uint8_t first, const uint8_t *cid, uint8_t n);
static size_t retry_pkt(uint8_t *p, const uint8_t *scid, uint8_t sl);

/* An Initial under the DCID and version decided on: relayed while it repeats the hello decided on, dropped when it
 * carries another one or does not open; from the client on a relayed flow, among what was held until the decision, and
 * under a Retry's connection ID. */
static void same_id(void)
{
    /* proves: F-QUIC-RELAY */
    static const uint8_t cid[8] = { 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68 };
    static const uint8_t rcid[8] = { 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78 };
    static uint8_t gold[2048], hello[4 + 512], first[1200], again[1200], other[1200], shut[1200], got[2048];
    FILE *fp = fopen("tests/golden/quic-v1-rfc9001.bin", "rb");
    CHECK(fp != NULL);
    if (!fp)
        return;
    size_t gn = fread(gold, 1, sizeof gold, fp);
    fclose(fp);
    static quic_hello_state s;
    tls_hello th;
    quic_hello_init(&s);
    CHECK_EQ(quic_hello_feed(&s, gold, gn, g_scratch, &th), QUIC_OK);
    CHECK(s.need == 0xf1 && !strcmp(th.sni, "example.com"));
    hello[0] = 0x06;                                   /* CRYPTO, offset 0, 241 bytes */
    hello[1] = 0;
    hello[2] = 0x40;
    hello[3] = 0xf1;
    memcpy(hello + 4, s.buf, s.need);
    size_t hl = 4 + s.need, name = 0;
    while (memcmp(hello + name, "example.com", 11))
        name++;
    /* under each ID: the hello, the hello in a packet of its own, another name, a packet that does not open: its
     * number is 256, sent as 0, which a server that has read number 255 completes and titer does not. A Retry's ID
     * can be shorter than the 8 bytes of a client's */
    for (int retry = 0; retry < 3; retry++) {
        const uint8_t *id = retry ? rcid : cid, idl = retry == 2 ? 1 : 8;
        initial(first, id, idl, 0, hello, hl, 1200);
        initial(again, id, idl, 1, hello, hl, 1200);
        initial(shut, id, idl, 256, hello, hl, 1200);
        memcpy(hello + name, "badsite.com", 11);
        initial(other, id, idl, 1, hello, hl, 1200);
        memcpy(hello + name, "example.com", 11);
        int sp[2];
        CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) == 0);
        flow *f = calloc(1, sizeof *f);
        f->sfd = sp[0];
        f->state = F_RELAY;
        f->peer = v4("10.1.0.2", 5000);
        f->held_tail = &f->held;
        str_copy(f->host, "example.com");
        size_t sent = 0;
        if (retry) {
            static uint8_t c0[1200];
            initial(c0, cid, 8, 0, hello, hl, 1200);
            decided_by(f, c0, 1200);
            uint8_t rp[128];
            f->proto = P_QUIC;
            retry_seen(f, rp, retry_pkt(rp, rcid, idl));
            CHECK(f->rqs && f->rdcid_len == idl);
            /* a hello of two datagrams, and between them a packet that does not open: held, then dropped */
            static uint8_t p1[1200], p2[1200], half[4 + 512];
            half[0] = 0x06, half[1] = 0, half[2] = 0x40, half[3] = 100;
            memcpy(half + 4, s.buf, 100);
            initial(p1, rcid, idl, 0, half, 104, 1200);
            half[1] = 0x40, half[2] = 100, half[3] = 0x40, half[4] = 0xf1 - 100;
            memcpy(half + 5, s.buf + 100, 0xf1 - 100);
            initial(p2, rcid, idl, 1, half, 5 + 0xf1 - 100, 1200);
            from_client(f, p1, 1200);
            from_client(f, shut, 1200);
            CHECK(f->rqs && f->n_held == 2 && recv(sp[1], got, sizeof got, MSG_DONTWAIT) < 0);
            from_client(f, p2, 1200);
            CHECK(!f->rqs && !f->rdcid_len && !f->n_held && f->dcid_len == idl && !memcmp(f->dcid, rcid, idl));
            CHECK(recv(sp[1], got, sizeof got, MSG_DONTWAIT) == 1200 && !memcmp(got, p1, 1200));
            CHECK(recv(sp[1], got, sizeof got, MSG_DONTWAIT) == 1200 && !memcmp(got, p2, 1200));
            sent = 3 * 1200;
        } else
            decided_by(f, first, 1200);
        CHECK(f->hello_len == 0xf1 && !memcmp(f->hello, s.buf, 0xf1));
        const uint8_t *go[] = { first, other, again, shut, first, other };
        for (int i = 0; i < 6; i++) {
            from_client(f, go[i], 1200);
            bool on = go[i] == first || go[i] == again;
            ssize_t g = recv(sp[1], got, sizeof got, MSG_DONTWAIT);
            CHECK(on ? g == 1200 && !memcmp(got, go[i], 1200) : g < 0);
        }
        CHECK_EQ(f->up, sent + 6 * 1200);              /* the dropped ones counted, as ever */
        /* the hello decided on, under an ID that no server gave the client: of any length another connection's */
        for (uint8_t l = 0; l <= 8; l++) {
            static const uint8_t strange[8] = { 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88 };
            static uint8_t d[1200];
            initial(d, strange, l, 0, hello, hl, 1200);
            CHECK(new_connection(f, d, 1200));
        }
        close(sp[0]);
        close(sp[1]);
        free(f->hello);
        free(f);
    }
}

/* a datagram of the non-blocking socket fd, waited for up to ms: FreeBSD and OpenBSD deliver loopback UDP through a
 * queue of the kernel (netisr), not within the sender's call as Linux does; -1 when none came */
static ssize_t recv_wait(int fd, void *b, size_t n, int ms)
{
    struct pollfd pf = { .fd = fd, .events = POLLIN };
    return poll(&pf, 1, ms) == 1 ? recv(fd, b, n, 0) : -1;
}

/* held until the decision, unread (during a lookup): the same */
static void same_id_held(flow *f, int srv)
{
    static uint8_t gold[2048], d[1200], got[2048];
    static const uint8_t frame[] = { 0x06, 0x00, 0x04, 0x01, 0x00, 0x00, 0xee };   /* a hello of another length */
    FILE *fp = fopen("tests/golden/quic-v1-rfc9001.bin", "rb");
    CHECK(fp != NULL);
    size_t n = fp ? fread(gold, 1, sizeof gold, fp) : 0;
    if (fp)
        fclose(fp);
    tls_hello th;
    CHECK_EQ(quic_hello_feed(f->qs, gold, n, g_scratch, &th), QUIC_OK);
    initial(d, f->qs->dcid, 8, 3, frame, sizeof frame, sizeof d);
    from_client(f, gold, n);
    from_client(f, d, sizeof d);
    from_client(f, gold, n);
    CHECK(f->n_held == 3 && f->up == 0);
    decided(f, NULL);
    CHECK(f->state == F_RELAY && f->up == 2 * n + sizeof d && !f->n_held);
    for (int i = 0; i < 2; i++)
        CHECK(recv_wait(srv, got, sizeof got, 1000) == (ssize_t)n && !memcmp(got, gold, n));
    CHECK(recv_wait(srv, got, sizeof got, 100) < 0);
}

static void other_connection(void)
{
    /* proves: F-QUIC-RELAY */
    static uint8_t d[2048], bad[2048];
    FILE *fp = fopen("tests/golden/quic-v1-rfc9001.bin", "rb");
    CHECK(fp != NULL);
    if (!fp)
        return;
    size_t n = fread(d, 1, sizeof d, fp);
    fclose(fp);
    CHECK(n >= QUIC_MIN_DGRAM);
    static const uint8_t rfc_dcid[8] = { 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    flow f;
    memset(&f, 0, sizeof f);
    CHECK(new_connection(&f, d, n));                   /* a flow decided as plain UDP: any QUIC Initial */
    decided_by(&f, d, n);
    CHECK(f.dcid_len == 8 && !memcmp(f.dcid, rfc_dcid, 8) && f.version == QUIC_V1);
    CHECK(!new_connection(&f, d, n));                  /* the connection decided on */
    f.version = QUIC_V2;
    CHECK(new_connection(&f, d, n));                   /* its DCID in another version: another connection */
    f.version = QUIC_V1;
    memset(f.dcid, 0x11, 8);
    CHECK(new_connection(&f, d, n));                   /* a client Initial under its own keys */
    f.dcid_len = 9;
    CHECK(new_connection(&f, d, n));                   /* DCID length differs */
    f.dcid_len = 8;
    memcpy(bad, d, n);
    bad[n - 1] ^= 1;                                   /* does not authenticate under its own keys: */
    CHECK(!new_connection(&f, bad, n));                /* a later Initial of the same connection */
    uint8_t *five = malloc(5);                         /* a long header cut after its version: */
    CHECK(five != NULL);
    if (five) {
        memcpy(five, d, 5);
        CHECK(!new_connection(&f, five, 5));           /* nothing read past its end */
        free(five);
    }
    memcpy(bad, d, n);
    bad[0] = 0x40;                                     /* short header */
    CHECK(!new_connection(&f, bad, n));
    /* the Initial in a version not read here (draft-29, gQUIC Q050): on a flow decided as QUIC,
     * another connection under any DCID, the decided one included; a flow decided as plain UDP
     * keeps relaying what it cannot read */
    static const uint8_t odd[2][4] = { { 0xff, 0x00, 0x00, 0x1d }, { 'Q', '0', '5', '0' } };
    for (int i = 0; i < 2; i++) {
        memcpy(bad, d, n);
        memcpy(bad + 1, odd[i], 4);
        memset(f.dcid, 0x11, 8);
        CHECK(new_connection(&f, bad, n));             /* under another DCID */
        memcpy(f.dcid, rfc_dcid, 8);
        CHECK(new_connection(&f, bad, n));             /* under the DCID decided on */
        f.dcid_len = 0;
        CHECK(!new_connection(&f, bad, n));            /* plain UDP */
        f.dcid_len = 8;
    }
    memset(f.dcid, 0x11, 8);
    /* an Initial of another connection that authenticates in a datagram below 1200 bytes: a
     * conforming server discards it (RFC 9000 section 14.1), another one would read it; dropped */
    static const uint8_t ocid[8] = { 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58 };
    size_t sn = small_initial(bad, ocid);
    CHECK(sn < 100 && new_connection(&f, bad, sn));
    bad[sn - 1] ^= 1;
    CHECK(!new_connection(&f, bad, sn));               /* not authenticated: a later packet */
    bad[sn - 1] ^= 1;
    memcpy(f.dcid, ocid, 8);
    CHECK(!new_connection(&f, bad, sn));               /* the connection decided on */
    memset(f.dcid, 0x11, 8);
    /* packets coalesced behind a v1 packet of the connection decided on (a Handshake packet of
     * 4 bytes under its DCID): another one of the same version and DCID goes on; an Initial in
     * draft-29 or Q050, or a v1 Initial under another DCID, is another connection */
    static uint8_t co[4096];
    size_t hl = long_head(co, 0xe0, f.dcid, 8);
    co[hl++] = 0;                                      /* no SCID */
    co[hl++] = 4;                                      /* Length */
    memset(co + hl, 0x5a, 4);
    hl += 4;
    memcpy(co + hl, co, hl);                           /* the same packet again: one connection */
    CHECK(!new_connection(&f, co, 2 * hl));
    memcpy(co + hl, d, n);                             /* the golden v1 Initial, DCID 8394c8f0..: */
    CHECK(new_connection(&f, co, hl + n));             /* another DCID */
    for (int i = 0; i < 2; i++) {
        memcpy(co + hl + 1, odd[i], 4);
        memcpy(co + hl + 6, f.dcid, 8);                /* in draft-29 / Q050, also under its DCID */
        CHECK(new_connection(&f, co, hl + n));
    }
    memcpy(co + hl, co, hl);
    co[2 * hl] = 0x40;                                 /* a short header after it: not walked */
    CHECK(!new_connection(&f, co, 2 * hl + 20));
    /* a flow decided on a v2 hello, then a server's Retry: the hello read under the Retry's
     * connection ID (here a v1 one) is the connection decided on, in its own version */
    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) == 0);
    flow *r = calloc(1, sizeof *r);
    r->sfd = sp[0];
    r->state = F_RELAY;
    r->peer = v4("10.1.0.2", 5000);
    r->held_tail = &r->held;
    r->dcid_len = 8;
    memset(r->dcid, 0x11, 8);
    r->version = QUIC_V2;
    r->rqs = malloc(sizeof *r->rqs);
    quic_hello_init(r->rqs);
    r->rdcid_len = 8;
    memcpy(r->rdcid, rfc_dcid, 8);
    str_copy(r->host, "example.com");
    from_client(r, d, n);
    CHECK(!r->rqs && r->up == n && r->dcid_len == 8 && !memcmp(r->dcid, rfc_dcid, 8) && r->version == QUIC_V1);
    CHECK(!new_connection(r, d, n));
    static uint8_t got[2048];
    CHECK(recv(sp[1], got, sizeof got, MSG_DONTWAIT) == (ssize_t)n && recv(sp[1], got, sizeof got, MSG_DONTWAIT) < 0);
    /* a v1 hello under the Retry's connection ID, and before it an Initial under the same ID in
     * v2 (with a hello of its own) that the v1 reader skips and holds: at the decision the v2 one
     * is another connection, dropped; the v1 one goes on */
    static uint8_t d2[2048];
    fp = fopen("tests/golden/quic-v2-rfc9369.bin", "rb");
    CHECK(fp != NULL);
    size_t n2 = fp ? fread(d2, 1, sizeof d2, fp) : 0;
    if (fp)
        fclose(fp);
    CHECK(n2 >= QUIC_MIN_DGRAM && d2[5] == 8 && !memcmp(d2 + 6, rfc_dcid, 8));
    free(r->hello);
    memset(r, 0, sizeof *r);
    r->sfd = sp[0];
    r->state = F_RELAY;
    r->peer = v4("10.1.0.2", 5000);
    r->held_tail = &r->held;
    r->dcid_len = 8;
    memset(r->dcid, 0x11, 8);
    r->version = QUIC_V1;
    r->rqs = malloc(sizeof *r->rqs);
    quic_hello_init(r->rqs);
    quic_initial_keys(r->rqs, QUIC_V1, rfc_dcid, 8);   /* a v1 Initial under that ID was read before */
    r->rqs->version = QUIC_V1;
    r->rdcid_len = 8;
    memcpy(r->rdcid, rfc_dcid, 8);
    str_copy(r->host, "example.com");
    from_client(r, d2, n2);
    CHECK(r->rqs && r->n_held == 1);                   /* skipped by the v1 reader, held */
    memcpy(bad, d, n);
    memcpy(bad + 1, odd[0], 4);                        /* the same in draft-29: unread, held, */
    from_client(r, bad, n);                            /* then another connection, dropped */
    CHECK(r->rqs && r->n_held == 2);
    from_client(r, d, n);
    CHECK(!r->rqs && r->up == 2 * n + n2 && r->version == QUIC_V1);
    ssize_t g1 = recv(sp[1], got, sizeof got, MSG_DONTWAIT), g2 = recv(sp[1], got, sizeof got, MSG_DONTWAIT);
    CHECK(g1 == (ssize_t)n && g2 < 0);                 /* the v1 hello alone reached the server */
    close(sp[0]);
    close(sp[1]);
    free(r->hello);
    free(r);
    free(f.hello);
}

/* a long header up to the DCID: v1, the DCID of n bytes */
static size_t long_head(uint8_t *p, uint8_t first, const uint8_t *cid, uint8_t n)
{
    p[0] = first;
    p[1] = p[2] = p[3] = 0;
    p[4] = 1;
    p[5] = n;
    memcpy(p + 6, cid, n);
    return 6u + n;
}

/* a server's Retry to the client's DCID 0x11.., with the new connection ID scid */
static size_t retry_pkt(uint8_t *p, const uint8_t *scid, uint8_t sl)
{
    static const uint8_t cdcid[8] = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 };
    size_t n = long_head(p, 0xf0, cdcid, 8);
    p[n++] = sl;
    memcpy(p + n, scid, sl);
    n += sl;
    memcpy(p + n, "tokn", 4);                           /* the token, then the integrity tag */
    memset(p + n + 4, 0x77, 16);
    return n + 20;
}

static void retries(void)
{
    /* proves: F-QUIC-RELAY */
    static const uint8_t cid[4] = { 0xa, 0xb, 0xc, 0xd };
    uint8_t d[64] = { 0 }, p[128], s1[8], s2[8];
    size_t hl = long_head(d, 0xc0, cid, 4);
    CHECK(same_dcid(d, hl, cid, 4));                    /* the header up to the DCID, nothing after it */
    CHECK(!same_dcid(d, hl - 1, cid, 4));
    d[5] = 5;
    CHECK(!same_dcid(d, 30, cid, 4));                   /* another DCID length */
    d[5] = 4;
    d[9] = 0xe;
    CHECK(!same_dcid(d, 30, cid, 4));                   /* another DCID */
    d[9] = 0xd;
    d[0] = 0x40;
    CHECK(!same_dcid(d, 30, cid, 4));                   /* a short header: no version, no DCID length */
    memset(s1, 0x51, 8);
    memset(s2, 0x52, 8);
    flow *f = calloc(1, sizeof *f);
    size_t n1 = retry_pkt(p, s1, 8);
    f->proto = P_QUIC;
    retry_seen(f, p, n1);                               /* no connection decided on yet (no DCID) */
    CHECK(!f->retried && !f->rqs && !f->rdcid_len);
    f->proto = P_UDP;
    f->dcid_len = 8;
    retry_seen(f, p, n1);                               /* a flow decided as plain UDP */
    CHECK(!f->retried && !f->rqs && !f->rdcid_len);
    f->proto = P_QUIC;
    retry_seen(f, p, n1);
    CHECK(f->retried && f->rqs && f->rdcid_len == 8 && !memcmp(f->rdcid, s1, 8));
    quic_hello_state *rqs = f->rqs;
    retry_seen(f, p, retry_pkt(p, s2, 8));              /* only the first Retry counts */
    CHECK(f->rqs == rqs && !memcmp(f->rdcid, s1, 8));
    /* the hello under the Retry's ID, after a first Initial of it: a datagram without an Initial
     * (a Handshake packet) waits for the next */
    f->held_tail = &f->held;
    f->rqs->version = QUIC_V1;
    f->rqs->dcid_len = 8;
    memcpy(f->rqs->dcid, s1, 8);
    uint8_t small[64];
    size_t sn = long_head(small, 0xe0, s1, 8);
    small[sn++] = 0;                                    /* SCID length, length 32 */
    small[sn++] = 0x40;
    small[sn++] = 32;
    memset(small + sn, 0x33, 32);
    sn += 32;
    quic_hello_state probe;
    tls_hello th;
    probe = *f->rqs;
    CHECK_EQ(quic_hello_feed(&probe, small, sn, g_scratch, &th), QUIC_IGNORED);
    retry_hello(f, small, sn);
    CHECK(f->rqs == rqs && f->rdcid_len == 8 && f->n_held == 1);
    /* at the hold limits it is dropped with what was held (counted as sent by the client) */
    for (int i = 1; i < QUIC_HOLD; i++)
        hold(f, small, 10);
    uint64_t want = f->held_bytes;
    retry_hello(f, small, sn);
    CHECK(!f->rqs && !f->rdcid_len && !f->n_held && f->up == want);
    f->rqs = malloc(sizeof *f->rqs);
    quic_hello_init(f->rqs);
    f->rdcid_len = 8;
    f->up = 0;
    static uint8_t big[QUIC_HOLD_BYTES];
    hold(f, big, QUIC_HOLD_BYTES - 1);
    hold(f, big, 1);                                    /* 64 KiB held: the byte limit */
    retry_hello(f, small, sn);
    CHECK(!f->rqs && f->up == QUIC_HOLD_BYTES);
    /* a long header with a zero-length DCID on a relayed flow without a Retry is relayed */
    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) == 0);
    f->sfd = sp[0];
    f->state = F_RELAY;
    f->up = 0;
    uint8_t z[40] = { 0 };
    long_head(z, 0xe0, cid, 0);
    from_client(f, z, sizeof z);
    CHECK(f->up == sizeof z);
    close(sp[0]);
    close(sp[1]);
    free(f);
}

static void holds(void)
{
    /* proves: F-QUIC-RELAY */
    flow *f = calloc(1, sizeof *f);
    f->held_tail = &f->held;
    f->state = F_RESOLVE;                               /* waiting for a lookup: held for the server */
    static uint8_t d[QUIC_HOLD_BYTES];
    for (int i = 0; i < QUIC_HOLD; i++)
        from_client(f, d, 10);
    CHECK(f->n_held == QUIC_HOLD && f->up == 0);
    from_client(f, d, 10);                              /* the 17th: not held, counted */
    CHECK(f->n_held == QUIC_HOLD && f->up == 10);
    held_free(f);
    from_client(f, d, QUIC_HOLD_BYTES - 1);
    from_client(f, d, 1);
    CHECK(f->n_held == 2 && f->held_bytes == QUIC_HOLD_BYTES);
    f->up = 0;
    from_client(f, d, 5);                               /* 64 KiB held: not held */
    CHECK(f->n_held == 2 && f->up == 5);
    held_free(f);
    free(f);
}

/* The datagrams held until a flow is decided go to the server as they would after the decision:
 * a client Initial of another connection among them (sent while the hello was read, or during a
 * lookup) is dropped, the rest is sent in order. */

static void decision(void)
{
    /* proves: F-QUIC-RELAY */
    static uint8_t other[2048];
    FILE *fp = fopen("tests/golden/quic-v1-rfc9001.bin", "rb");
    CHECK(fp != NULL);
    if (!fp)
        return;
    size_t on = fread(other, 1, sizeof other, fp);     /* an Initial under its own DCID 8394c8f0.. */
    fclose(fp);
    static const uint8_t cid[8] = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 };
    uint8_t same[64] = { 0 }, shorth[40] = { 0x40 };
    long_head(same, 0xe0, cid, 8);                      /* a packet of the connection decided on */
    listener_cfg l1 = cfg.listeners[1];
    cfg.listeners[1].addr = v4("127.0.0.1", 4433);
    g_nls = 1;
    g_ls[0] = (lsock){ .kind = K_LISTEN, .fd = -1, .li = 1 };
    g_ep = evq_open();                                  /* epoll on Linux, kqueue on the BSDs */
    int srv = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    struct sockaddr_storage sa = v4("127.0.0.1", 0), p = v4("127.0.0.1", 5000), o = v4("127.0.0.1", 4433);
    socklen_t sl = sizeof sa;
    CHECK(g_ep >= 0 && srv >= 0 && bind(srv, (struct sockaddr *)&sa, sizeof(struct sockaddr_in)) == 0 &&
          getsockname(srv, (struct sockaddr *)&sa, &sl) == 0);
    flow *f = flow_new(1, &p, &o, &o);                      /* sent to titer's own address: no TPROXY socket */
    CHECK(f != NULL);
    if (f) {
        f->qs->version = QUIC_V1;
        f->qs->dcid_len = 8;
        memcpy(f->qs->dcid, cid, 8);
        f->proto = P_QUIC;
        f->dst = sa;
        f->state = F_RESOLVE;                           /* waiting for a lookup: held unread */
        from_client(f, same, sizeof same);
        from_client(f, other, on);
        from_client(f, shorth, sizeof shorth);
        CHECK(f->n_held == 3 && f->up == 0);
        decided(f, NULL);
        uint8_t got[2048];
        ssize_t n1 = recv_wait(srv, got, sizeof got, 1000), n2 = recv_wait(srv, got, sizeof got, 1000),
                n3 = recv_wait(srv, got, sizeof got, 100);
        CHECK(n1 == (ssize_t)sizeof same && n2 == (ssize_t)sizeof shorth && n3 < 0);
        CHECK(f->state == F_RELAY && f->up == sizeof same + on + sizeof shorth && !f->n_held);
        flow_free(f, NULL);
        free_dead();
    }
    /* a held Initial that authenticates under the DCID and version decided on is the same connection: sent */
    static const uint8_t ocid[8] = { 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    f = flow_new(1, &p, &o, &o);
    CHECK(f != NULL);
    if (f) {
        tls_hello th;
        CHECK_EQ(quic_hello_feed(f->qs, other, on, g_scratch, &th), QUIC_OK);
        CHECK(f->qs->dcid_len == 8 && !memcmp(f->qs->dcid, ocid, 8));
        f->proto = P_QUIC;
        f->dst = sa;
        f->state = F_RESOLVE;
        from_client(f, other, on);
        decided(f, NULL);
        uint8_t got[2048];
        ssize_t n1 = recv_wait(srv, got, sizeof got, 1000);
        CHECK(n1 == (ssize_t)on && memcmp(got, other, on) == 0 && f->state == F_RELAY && f->up == on);
        flow_free(f, NULL);
        free_dead();
    }
    /* held before the decision: the Initial in draft-29 and in gQUIC Q050, under the DCID decided
     * on and under another one, is another connection (unread), dropped; the v1 one goes on */
    f = flow_new(1, &p, &o, &o);
    CHECK(f != NULL);
    if (f) {
        static uint8_t odd[4][2048];
        for (int i = 0; i < 4; i++) {
            memcpy(odd[i], other, on);
            memcpy(odd[i] + 1, i & 1 ? "Q050" : "\xff\x00\x00\x1d", 4);
            if (i >= 2)
                odd[i][6] ^= 0x55;                      /* another DCID */
        }
        tls_hello th;
        CHECK_EQ(quic_hello_feed(f->qs, other, on, g_scratch, &th), QUIC_OK);
        CHECK(f->qs->dcid_len == 8 && !memcmp(f->qs->dcid, ocid, 8));
        f->proto = P_QUIC;
        f->dst = sa;
        f->state = F_RESOLVE;
        static const uint8_t scid[8] = { 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58 };
        uint8_t sm[128];
        size_t sn = small_initial(sm, scid);            /* another connection, below 1200 bytes */
        for (int i = 0; i < 4; i++)
            from_client(f, odd[i], on);
        from_client(f, sm, sn);
        from_client(f, other, on);
        CHECK(f->n_held == 6 && f->up == 0);
        decided(f, NULL);
        uint8_t got[2048];
        ssize_t n1 = recv_wait(srv, got, sizeof got, 1000), n2 = recv_wait(srv, got + 1, sizeof got - 1, 100);
        CHECK(n1 == (ssize_t)on && memcmp(got, other, on) == 0 && n2 < 0);
        CHECK(f->state == F_RELAY && f->up == 5 * on + sn && !f->n_held);
        from_client(f, sm, sn);                         /* after the decision: dropped as well */
        CHECK(recv_wait(srv, got, sizeof got, 100) < 0 && f->up == 5 * on + 2 * sn);
        flow_free(f, NULL);
        free_dead();
    }
    f = flow_new(1, &p, &o, &o);
    CHECK(f != NULL);
    if (f) {
        f->proto = P_QUIC;
        f->dst = sa;
        f->state = F_RESOLVE;
        same_id_held(f, srv);
        flow_free(f, NULL);
        free_dead();
    }
    close(srv);
    close(g_ep);
    g_ep = -1;
    memset(g_ls, 0, sizeof g_ls);
    g_nls = 0;
    cfg.listeners[1] = l1;
}

static void facts(void)
{
    /* proves: F-QUIC-RELAY */
    flow *f = calloc(1, sizeof *f);
    tls_hello *th = calloc(1, sizeof *th);
    conn_facts fs;
    char host[TITER_HOST_MAX + 1], ja4[JA4_LEN + 1];
    f->peer = v4("10.1.0.2", 5000);
    str_copy(th->sni, "a.example");
    th->sni_valid = true;
    memset(host, 'x', sizeof host);
    hello_facts(f, th, &fs, host, ja4);
    CHECK(!strcmp(host, "a.example") && fs.host == host);
    /* after a Retry: the same name and rule (no rules: none) */
    str_copy(f->host, "a.example");
    CHECK(same_decision(f, th));
    str_copy(th->sni, "b.example");
    CHECK(!same_decision(f, th));
    /* a name of the largest size, into the flow's own field: the fields after it stay */
    memset(th->sni, 'a', TITER_HOST_MAX);
    th->sni[TITER_HOST_MAX] = '\0';
    f->rs = (ruleset *)(uintptr_t)0x123457;
    hello_facts(f, th, &fs, f->host, ja4);
    CHECK(strlen(f->host) == TITER_HOST_MAX && f->rs == (ruleset *)(uintptr_t)0x123457);
    f->rs = NULL;
    CHECK(same_decision(f, th));
    free(th);
    free(f);
}

static void per_client(void)
{
    /* proves: F-QUIC-RELAY F-PROXY-LIMITS */
    flow *f = calloc(1, sizeof *f);
    climit *h = climit_new(QUIC_PENDING_CLIENT, QUIC_PENDING), *keep = g_hellos;
    g_hellos = h;
    uint8_t a[16] = { [10] = 0xff, [11] = 0xff, [12] = 10, [15] = 7 };
    bool c1, c2;
    CHECK(climit_acquire(h, a, &c1) && climit_acquire(h, a, &c2) && climit_count(h, a) == 2);
    memcpy(f->addr, a, 16);
    f->hello_held = true;
    f->held_tail = &f->held;
    hello_end(f);                                       /* decided */
    hello_end(f);                                       /* freed: the place is not given back twice */
    CHECK_EQ(climit_count(h, a), 1);
    g_hellos = keep;
    climit_free(h);
    free(f);
}

static void listeners(void)
{
    /* proves: F-QUIC-RELAY */
    listener_cfg l0 = cfg.listeners[0], l1 = cfg.listeners[1];
    cfg.listeners[0].addr = v4("127.0.0.1", 8443);     /* not a quic listener */
    cfg.listeners[1].addr = v4("127.0.0.1", 4433);
    g_nls = 1;
    g_ls[0] = (lsock){ .kind = K_LISTEN, .fd = 7, .li = 1 };
    struct sockaddr_storage q = v4("127.0.0.1", 4433), t = v4("127.0.0.1", 8443);
    CHECK(loops_back(&q) && !loops_back(&t));
    /* at most max: the descriptors and the counters */
    g_nls = 2;
    g_ls[1] = (lsock){ .kind = K_LISTEN, .fd = 8, .li = 0 };
    int ep = g_ep;
    g_ep = -1;                                          /* evq_add fails: the flow is not watched */
    CHECK(!ep_add(0, &g_ls[0]) && !strncmp(g_ep_why, "cannot watch the flow's sockets: ", 33));
    g_ep = ep;
    int *one = malloc(sizeof *one);
    CHECK(quic_fds(one, 1) == 1 && one[0] == 7);
    free(one);
    quic_listener_stats *ls = malloc(sizeof *ls);
    CHECK(quic_stats(ls, 1) == 2 && !strcmp(ls[0].listener, "127.0.0.1:4433"));
    free(ls);
    /* /metrics: the families of the two listeners, no more */
    sbuf b;
    sbuf_init(&b, (size_t)4 << 20);
    metrics_prometheus(&b);
    int na = 0, nt = 0;
    for (const char *x = b.p; x && (x = strstr(x, "\ntiter_quic_flows_active{")); x++)
        na++;
    for (const char *x = b.p; x && (x = strstr(x, "\ntiter_quic_flows_total{")); x++)
        nt++;
    CHECK(na == 2 && nt == 2 * QR_COUNT);
    sbuf_free(&b);
    g_nls = CFG_MAX_LISTENERS;                          /* all of them: every counter of the last one */
    for (size_t i = 0; i < CFG_MAX_LISTENERS; i++)
        g_ls[i] = (lsock){ .kind = K_LISTEN, .fd = -1, .li = 0 };
    ls = malloc(CFG_MAX_LISTENERS * sizeof *ls);
    CHECK(quic_stats(ls, CFG_MAX_LISTENERS) == CFG_MAX_LISTENERS);
    free(ls);
    memset(g_ls, 0, sizeof g_ls);
    g_nls = 0;
    cfg.listeners[0] = l0;
    cfg.listeners[1] = l1;
}

static void lookups(void)
{
    /* proves: F-QUIC-RELAY */
    res_job *j = calloc(1, sizeof *j);
    j->n = RES_ADDRS;
    for (int k = 0; k < RES_ADDRS; k++)
        j->addr[k] = v6("fd02::2", 443);
    CHECK_EQ(pick_addr(j, AF_INET), 0);                 /* none of the client's family: the first */
    j->n = 3;
    j->addr[1] = v4("10.2.0.2", 443);
    j->addr[2] = v4("10.2.0.3", 443);
    CHECK_EQ(pick_addr(j, AF_INET), 1);                 /* the first of the client's family */
    CHECK_EQ(pick_addr(j, AF_INET6), 0);
    free(j);
}

static void reload_limits(void)
{
    /* proves: F-QUIC-RELAY F-PROXY-LIMITS */
    char err[256];
    g_climit = climit_new(2, 4);
    g_climit_max = 2;
    g_climit_cap = 4;
    g_hellos = climit_new(QUIC_PENDING_CLIENT, QUIC_PENDING);
    config c = cfg;
    c.max_connections_per_client = 3;                   /* a reload: 3 per client, still 4 in all */
    c.max_connections = 4;
    live_publish(live_new(&c, err, sizeof err));
    struct sockaddr_storage o = v4("10.2.0.2", 443);
    flow *f[6] = { 0 };
    for (int i = 0; i < 4; i++) {
        struct sockaddr_storage p = v4("10.1.0.7", (uint16_t)(1000 + i));
        f[i] = flow_new(0, &p, &o, &o);
    }
    CHECK(f[0] && f[1] && f[2] && !f[3]);               /* the third from one address: the new limit */
    for (int i = 0; i < 4; i++)
        if (f[i])
            flow_free(f[i], NULL);
    free_dead();
    c.max_connections = 6;                              /* then 6 in all, 3 per client as before */
    live_publish(live_new(&c, err, sizeof err));
    char ip[32];
    for (int i = 0; i < 5; i++) {
        snprintf(ip, sizeof ip, "10.1.0.%d", 20 + i);
        struct sockaddr_storage p = v4(ip, 1000);
        f[i] = flow_new(0, &p, &o, &o);
    }
    CHECK(f[0] && f[1] && f[2] && f[3] && f[4]);        /* 5 clients at once: more than the 4 before */
    CHECK_EQ(g_climit_cap, 6);                          /* the table sized for the new max_connections */
    for (int i = 0; i < 5; i++)
        if (f[i])
            flow_free(f[i], NULL);
    free_dead();
    live_shutdown();
    climit_free(g_climit);
    climit_free(g_hellos);
    g_climit = g_hellos = NULL;
}

static void timeouts(void)
{
    /* proves: F-QUIC-RELAY */
    CHECK_EQ(expire(), -1);                             /* no flow: no time-out */
    g_drained = true;
    CHECK_EQ(expire(), -1);                             /* draining without a deadline: none either */
    t_mono = 5000000;
    atomic_store(&g_deadline, t_mono + 500);
    CHECK_EQ(expire(), 500);                            /* draining: the deadline */
    atomic_store(&g_deadline, 0);
    g_drained = false;
    /* a lookup that has not come back by connect_timeout ends as resolve-timeout, also in the
     * millisecond it falls due */
    char err[256];
    live_publish(live_new(&cfg, err, sizeof err));
    struct sockaddr_storage p = v4("10.1.0.8", 1000), o = v4("10.2.0.2", 443);
    flow *f = flow_new(0, &p, &o, &o);
    res_job *j = calloc(1, sizeof *j);
    CHECK(f && j);
    if (f && j) {
        str_copy(j->host, "slow.example");
        j->owner = f;
        f->res = j;
        f->state = F_RESOLVE;
        f->res_ms = t_mono - cfg.connect_timeout_ms;
        uint64_t before = atomic_load(&g_m_total[0][QR_RESOLVE_TIMEOUT]);
        expire();
        CHECK(atomic_load(&g_m_total[0][QR_RESOLVE_TIMEOUT]) == before + 1 && g_nflows == 0);
        free_dead();
    }
    free(j);                                            /* not queued: resolve_cancel left it to its lookup */
    /* the end of a flow is written to the access log */
    char path[] = "/tmp/titer-quic-alog-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0 && access_log_open(path, err, sizeof err));
    f = flow_new(0, &p, &o, &o);
    if (f)
        flow_free(f, "denied");
    free_dead();
    access_log_close();
    char line[512] = "";
    ssize_t k = fd >= 0 ? read(fd, line, sizeof line - 1) : -1;
    CHECK(k > 0 && strstr(line, " q 10.1.0.8:1000 10.2.0.2:443 - udp rule=0 denied up=0 down=0 ms=0\n"));
    if (fd >= 0)
        close(fd);
    unlink(path);
    live_shutdown();
    t_mono = 0;
}

static atomic_bool t_asked;
static bool t_found;

static void *asker(void *arg)
{
    (void)arg;
    t_found = quic_kill(42);
    atomic_store(&t_asked, true);
    return NULL;
}

/* true when the asker has its answer within ms */
static bool answered(int ms)
{
    struct timespec ts = { 0, 10000000 };
    for (int i = 0; i < ms / 10 && !atomic_load(&t_asked); i++)
        nanosleep(&ts, NULL);
    return atomic_load(&t_asked);
}

static void answer(bool found)
{
    qctl_req *r = atomic_exchange(&g_req, NULL);
    CHECK(r && r->id == 42);
    if (!r)
        return;
    pthread_mutex_lock(&g_req_lock);
    r->found = found;
    r->done = true;
    pthread_cond_broadcast(&g_req_cond);
    pthread_mutex_unlock(&g_req_lock);
}

static void thread_end(void)
{
    /* proves: F-QUIC-RELAY F-CTL */
    g_ep = evq_open();
    CHECK(evq_wake_open(g_wake) == 0);
    atomic_store(&g_stop, true);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, quic_main, NULL) == 0 && pthread_join(th, NULL) == 0);
    CHECK(atomic_load(&g_exited));                      /* the loop has ended: requests are refused */
    CHECK(!quic_kill(42));
    close(g_ep);
    evq_wake_close(g_wake);
    g_ep = -1;
    atomic_store(&g_stop, false);
    atomic_store(&g_exited, false);
    atomic_store(&g_alive, true);
    /* a thread slow to answer: the request waits for it (not only 100 ms) */
    atomic_store(&t_asked, false);
    CHECK(pthread_create(&th, NULL, asker, NULL) == 0);
    CHECK(!answered(300));
    answer(true);
    CHECK(answered(2000) && t_found);
    pthread_join(th, NULL);
    /* the loop ends without taking it: the sender takes it back and has no answer */
    atomic_store(&t_asked, false);
    CHECK(pthread_create(&th, NULL, asker, NULL) == 0);
    struct timespec ts = { 0, 10000000 };
    for (int i = 0; i < 100 && !atomic_load(&g_req); i++)
        nanosleep(&ts, NULL);
    atomic_store(&g_exited, true);
    bool back = answered(1000);
    CHECK(back && !t_found && !atomic_load(&g_req));
    if (!back)
        answer(false);                                  /* let it end */
    pthread_join(th, NULL);
    atomic_store(&g_alive, false);
    atomic_store(&g_exited, false);
}

/* a flow's socket, bound before it is connected to its client: a datagram of another client queued on it in
 * between is not this client's and is dropped; the client's own is taken (security review C-1) */
static void stray_datagram(void)
{
    int cs = socket(AF_INET, SOCK_DGRAM, 0), a = socket(AF_INET, SOCK_DGRAM, 0), b = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in lo = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t l = sizeof lo;
    CHECK(cs >= 0 && a >= 0 && b >= 0);
    CHECK(bind(cs, (struct sockaddr *)&lo, sizeof lo) == 0 && bind(a, (struct sockaddr *)&lo, sizeof lo) == 0 &&
          bind(b, (struct sockaddr *)&lo, sizeof lo) == 0);
    struct sockaddr_in to, pa;
    CHECK(getsockname(cs, (struct sockaddr *)&to, &l) == 0);
    l = sizeof pa;
    CHECK(getsockname(a, (struct sockaddr *)&pa, &l) == 0);
    flow f;
    memset(&f, 0, sizeof f);
    f.cfd = cs;
    f.state = F_DROP;                       /* what the client sends is counted in up, nothing else */
    memcpy(&f.peer, &pa, sizeof pa);
    CHECK(sendto(b, "bbbbbbb", 7, 0, (struct sockaddr *)&to, sizeof to) == 7);
    CHECK(sendto(a, "aaaa", 4, 0, (struct sockaddr *)&to, sizeof to) == 4);
    struct pollfd pf = { cs, POLLIN, 0 };
    CHECK(poll(&pf, 1, 1000) == 1);
    usleep(50000);                          /* both queued */
    fcntl(cs, F_SETFL, O_NONBLOCK);
    client_read(&f);
    CHECK(f.up == 4);                       /* the 7 bytes of the other source dropped */
    close(cs);
    close(a);
    close(b);
}

#ifdef __linux__
static uint8_t t_in[65536];             /* what the next t_reads reads give: t_in_n bytes, datagrams of t_in_seg */
static size_t t_in_n;
static int t_in_seg, t_reads;
static int t_joined, t_refused, t_refuse;       /* joined sends that went out, that were refused; the errno to refuse with */

static ssize_t t_recvmsg(int fd, struct msghdr *m, int flags)
{
    if (!t_reads)
        return recvmsg(fd, m, flags);
    t_reads--;
    memcpy(m->msg_iov[0].iov_base, t_in, t_in_n);
    if (m->msg_name) {                  /* from the client the socket is connected to */
        socklen_t l = m->msg_namelen;
        CHECK(getpeername(fd, m->msg_name, &l) == 0);
    }
    struct cmsghdr *c = CMSG_FIRSTHDR(m);
    c->cmsg_level = IPPROTO_UDP;
    c->cmsg_type = UDP_GRO;
    c->cmsg_len = CMSG_LEN(sizeof t_in_seg);
    memcpy(CMSG_DATA(c), &t_in_seg, sizeof t_in_seg);
    return (ssize_t)t_in_n;
}

static ssize_t t_sendmsg(int fd, const struct msghdr *m, int flags)
{
    bool joined = false;
    struct msghdr h = *m;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&h); c; c = CMSG_NXTHDR(&h, c))
        joined |= c->cmsg_level == IPPROTO_UDP && c->cmsg_type == UDP_SEGMENT;
    if (joined && t_refuse) {
        t_refused++;
        errno = t_refuse;
        return -1;
    }
    ssize_t n = sendmsg(fd, m, flags);
    t_joined += joined && n >= 0;
    return n;
}

/* n bytes into t_in for the next read: datagrams of seg bytes with a short header, each byte after it telling them
 * apart (the number of the datagram), the last one shorter when seg does not divide n */
static void batch(size_t n, int seg)
{
    for (size_t i = 0; i < n; i++)
        t_in[i] = i % (size_t)seg ? (uint8_t)(i / (size_t)seg) : 0x40;
    t_in_n = n;
    t_in_seg = seg;
    t_reads = 1;
    t_joined = t_refused = 0;
}

/* the next datagram of fd is the n bytes at d */
static bool next_is(int fd, const uint8_t *d, size_t n)
{
    static uint8_t got[65536];
    ssize_t r = recv_wait(fd, got, sizeof got, 1000);
    return r == (ssize_t)n && memcmp(got, d, n) == 0;
}

/* fd gets exactly the datagrams of t_in, in their order and sizes */
static bool all_of(int fd)
{
    for (size_t o = 0; o < t_in_n; o += (size_t)t_in_seg)
        if (!next_is(fd, t_in + o, t_in_n - o < (size_t)t_in_seg ? t_in_n - o : (size_t)t_in_seg))
            return false;
    uint8_t more;
    return recv(fd, &more, 1, MSG_DONTWAIT) < 0;
}

static int lo_socket(struct sockaddr_storage *a)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    socklen_t l = sizeof *a;
    *a = v4("127.0.0.1", 0);
    CHECK(fd >= 0 && bind(fd, (struct sockaddr *)a, sizeof(struct sockaddr_in)) == 0 &&
          getsockname(fd, (struct sockaddr *)a, &l) == 0);
    return fd;
}

static const uint8_t t_cid[8] = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 };

/* batches of the test's on the relayed flow f, whose server is srv and whose client is cli */
static void batches(flow *f, int srv, int cli)
{
    int down = f->cfd;
    /* the largest batch the kernel gives, and more datagrams than one send takes: 64, 64 and the rest */
    batch(65507, 1200);
    server_read(f);
    CHECK(all_of(cli) && t_joined == 1);
    batch(150 * 10 - 3, 10);
    server_read(f);
    CHECK(all_of(cli) && t_joined == 3);
    batch(129 * 10, 10);                        /* one is left over: sent alone */
    client_read(f);
    CHECK(all_of(srv) && t_joined == 2);
    batch(64 * 10, 10);
    client_read(f);
    CHECK(all_of(srv) && t_joined == 1);

    /* a turn ends after 64 datagrams, however they came */
    for (int per = 16; per > 9; per -= 6) {     /* 16 in a batch: 4 reads; 10: 7, the last one is relayed whole */
        batch((size_t)per * 20, 20);
        t_reads = 100;
        server_read(f);
        CHECK_EQ(t_reads, 100 - (63 + per) / per);
        t_reads = 100;
        client_read(f);
        CHECK_EQ(t_reads, 100 - (63 + per) / per);
    }
    t_reads = 0;
    while (recv(cli, t_in, sizeof t_in, 0) >= 0 || recv(srv, t_in, sizeof t_in, 0) >= 0)
        ;

    /* refused for good: every datagram goes alone, and no joined send is tried again that way */
    static const int lasting[] = { EIO, EINVAL, EMSGSIZE }, passing[] = { EAGAIN, ENOBUFS, ECONNREFUSED, EPERM };
    for (int i = 0; i < 3; i++) {
        batch(5 * 100 + 37, 100);
        t_refuse = lasting[i];
        f->down = 0;
        server_read(f);
        CHECK(all_of(cli) && t_refused == 1 && !t_joined && f->down == t_in_n);
        CHECK(f->apart[0] && !f->apart[1]);
        t_reads = 1;
        server_read(f);
        CHECK(all_of(cli) && t_refused == 1);
        f->apart[0] = false;
        t_reads = 1;
        f->up = 0;
        client_read(f);
        CHECK(all_of(srv) && t_refused == 2 && f->up == t_in_n);
        CHECK(!f->apart[0] && f->apart[1]);
        f->apart[1] = false;
    }
    /* refused this time (a full queue, an ICMP error of an earlier datagram): the next batch is joined again */
    for (int i = 0; i < 4; i++) {
        batch(5 * 100 + 37, 100);
        t_refuse = passing[i];
        server_read(f);
        CHECK(all_of(cli) && t_refused == 1 && !f->apart[0]);
        t_refuse = 0;
        t_reads = 1;
        server_read(f);
        CHECK(all_of(cli) && t_refused == 1);
        CHECK(t_joined == 1);
    }

    /* from the client: an Initial of another connection inside a batch is dropped, a packet of the connection decided
     * on goes on, and the datagrams around them keep their order */
    static uint8_t other[2048];
    uint8_t none;
    FILE *fp = fopen("tests/golden/quic-v1-rfc9001.bin", "rb");
    CHECK(fp != NULL);
    size_t n = fp ? fread(other, 1, sizeof other, fp) : 0;     /* an Initial under its own DCID 8394c8f0.. */
    if (fp)
        fclose(fp);
    CHECK_EQ(n, 1200);
    batch(6 * 1200 + 20, 1200);
    memcpy(t_in + 2 * 1200, other, 1200);
    memset(t_in + 4 * 1200, 0, 1200);
    long_head(t_in + 4 * 1200, 0xe0, t_cid, 8);
    f->up = 0;
    client_read(f);
    for (int i = 0; i < 7; i++)
        CHECK(i == 2 || next_is(srv, t_in + i * 1200, i == 6 ? 20 : 1200));
    CHECK(recv(srv, &none, 1, 0) < 0);
    CHECK_EQ(f->up, t_in_n);                    /* the dropped one counted, as ever */
    CHECK(t_joined == 2);                       /* 0 and 1; 5 and 6 */
    batch(3 * 1200, 1200);                      /* as the first and the last one of a batch */
    memcpy(t_in, other, 1200);
    memcpy(t_in + 2400, other, 1200);
    client_read(f);
    CHECK(next_is(srv, t_in + 1200, 1200) && recv(srv, &none, 1, 0) < 0 && !t_joined);
    /* one under the connection ID decided on: relayed when it repeats the hello decided on, dropped with another */
    for (int same = 0; same < 2; same++) {
        const uint8_t head[] = { 0x06, 0x00, 0x04, 0x01, 0x00, 0x00, same ? 40 : 41 };
        batch(3 * 1200, 1200);
        CHECK_EQ(initial(t_in + 1200, t_cid, 8, 1, head, sizeof head, 1200), 1200);
        client_read(f);
        CHECK(next_is(srv, t_in, 1200) && (!same || next_is(srv, t_in + 1200, 1200)) && next_is(srv, t_in + 2400, 1200));
        CHECK(recv(srv, &none, 1, 0) < 0);
    }

    /* a server's Retry inside a batch is seen, wherever it stands; then the client's Initial under its ID is held for
     * its hello, from inside a batch too */
    uint8_t scid[8], retry[128];
    memset(scid, 0x51, 8);
    size_t rn = retry_pkt(retry, scid, 8);
    for (size_t at = 0; at < 4; at++) {
        batch(4 * rn, (int)rn);
        memcpy(t_in + at * rn, retry, rn);
        f->retried = false;
        f->rdcid_len = 0;
        free(f->rqs);
        f->rqs = NULL;
        server_read(f);
        CHECK(all_of(cli));
        CHECK(f->retried && f->rqs && f->rdcid_len == 8 && !memcmp(f->rdcid, scid, 8));
    }
    batch(4 * 64, 64);
    size_t hl = long_head(t_in + 64, 0xe0, scid, 8);
    t_in[64 + hl] = 0;                          /* SCID length, length 32 */
    t_in[64 + hl + 1] = 0x40;
    t_in[64 + hl + 2] = 32;
    f->rqs->version = QUIC_V1;                  /* as after a first Initial under that ID */
    f->rqs->dcid_len = 8;
    memcpy(f->rqs->dcid, scid, 8);
    client_read(f);
    CHECK(next_is(srv, t_in, 64) && next_is(srv, t_in + 128, 64) && next_is(srv, t_in + 192, 64));
    CHECK(recv(srv, &none, 1, 0) < 0 && f->n_held == 1 && f->held->len == 64);

    /* a flow sent to titer's own address: through the listener, joined and refused */
    struct sockaddr_storage own;
    listener_cfg l1 = cfg.listeners[1];
    int ls = lo_socket(&own);
    cfg.listeners[1].addr = own;
    g_ls[0] = (lsock){ .kind = K_LISTEN, .fd = ls, .li = 1 };
    g_nls = 1;
    f->cfd = -1;
    f->orig = own;
    for (int i = 0; i < 2; i++) {
        batch(5 * 100 + 37, 100);
        t_refuse = i ? EIO : 0;
        f->down = 0;
        server_read(f);
        CHECK(all_of(cli) && f->down == t_in_n && f->apart[0] == i);
        CHECK(t_joined == !i);
    }
    t_refuse = 0;
    f->cfd = down;
    g_nls = 0;
    memset(g_ls, 0, sizeof g_ls);
    cfg.listeners[1] = l1;
    close(ls);
}

static void joined_datagrams(void)
{
    /* proves: F-QUIC-BATCH */
    struct sockaddr_storage sa, ca, ua, la;
    int srv = lo_socket(&sa), cli = lo_socket(&ca), up = lo_socket(&ua), down = lo_socket(&la);
    CHECK(connect(up, (struct sockaddr *)&sa, sizeof(struct sockaddr_in)) == 0 &&
          connect(down, (struct sockaddr *)&ca, sizeof(struct sockaddr_in)) == 0);
    flow *f = flow_new(1, &ca, &la, &la);
    CHECK(f != NULL);
    if (!f)
        return;
    hello_end(f);
    f->state = F_RELAY;
    f->proto = P_QUIC;
    f->dcid_len = 8;
    memcpy(f->dcid, t_cid, 8);
    f->version = QUIC_V1;
    f->hello_len = 4 + 40;
    f->hello = calloc(1, f->hello_len);
    f->hello[0] = 1;                            /* ClientHello, 40 bytes of zeros */
    f->hello[3] = 40;
    f->sfd = up;
    f->cfd = down;

    /* the kernel's own: joined datagrams with a shorter last one, then single ones of any size, an empty one too */
    take_joined(up);
    int on = 0;
    socklen_t ol = sizeof on;
    bool kernel = getsockopt(up, IPPROTO_UDP, UDP_GRO, &on, &ol) == 0 && on;    /* Linux 5.0 and later */
    batch(5 * 100 + 37, 100);
    t_reads = 0;
    if (kernel) {
        int seg = 100;
        CHECK(connect(srv, (struct sockaddr *)&ua, sizeof(struct sockaddr_in)) == 0);
        CHECK(setsockopt(srv, IPPROTO_UDP, UDP_SEGMENT, &seg, sizeof seg) == 0);
        CHECK(send(srv, t_in, t_in_n, 0) == (ssize_t)t_in_n);
        seg = 0;
        CHECK(setsockopt(srv, IPPROTO_UDP, UDP_SEGMENT, &seg, sizeof seg) == 0);
        server_read(f);
        CHECK(all_of(cli));
        CHECK(t_joined == 1 && f->down == t_in_n);
    }
    static const size_t sizes[] = { 100, 100, 300, 0, 50, 50, 1 };
    f->down = 0;
    for (size_t i = 0; i < 7; i++)
        CHECK(sendto(srv, t_in, sizes[i], 0, (struct sockaddr *)&ua, sizeof(struct sockaddr_in)) == (ssize_t)sizes[i]);
    server_read(f);
    for (size_t i = 0; i < 7; i++)
        CHECK(next_is(cli, t_in, sizes[i]));
    CHECK(f->down == 601 && t_joined == (kernel ? 1 : 0));
    f->up = 0;
    for (size_t i = 0; i < 7; i++)
        CHECK(sendto(cli, t_in, sizes[i], 0, (struct sockaddr *)&la, sizeof(struct sockaddr_in)) == (ssize_t)sizes[i]);
    client_read(f);
    for (size_t i = 0; i < 7; i++)
        CHECK(next_is(srv, t_in, sizes[i]));
    CHECK_EQ(f->up, 601);

    if (kernel)
        batches(f, srv, cli);
    else
        fprintf(stderr, "test_quicrelay: this kernel has no UDP_GRO (Linux before 5.0): batches not run\n");
    flow_free(f, NULL);                         /* closes up and down */
    free_dead();
    close(srv);
    close(cli);
}
#endif

int main(void)
{
    config_defaults(&cfg);
    cfg.n_listeners = 2;
    cfg.listeners[0].mode = cfg.listeners[1].mode = LM_QUIC;
    str_copy(cfg.listeners[0].name, "q");
    g_c = &cfg;
    table();
    addresses();
    records();
    other_connection();
    same_id();
    retries();
    holds();
    decision();
    facts();
    per_client();
    listeners();
    lookups();
    reload_limits();
    timeouts();
    thread_end();
    stray_datagram();
#ifdef __linux__
    joined_datagrams();
#endif
    return T_DONE();
}
