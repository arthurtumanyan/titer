/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The rules of the pf anchor (src/syschange.c pf_ruleset), built on Linux for both texts: OpenBSD's (divert-to the
 * listener's address with the mark of its states, the packets to and from an address of the interfaces of titer's
 * rdomain tagged through pf's dynamic (IF) and left alone by every rule that diverts or refuses, divert-reply for
 * keep_client_ip as root) and FreeBSD's (rdr-to, self in the table, the packets to and from pf's dynamic (self)
 * tagged and left alone, one rule per interface for IPv6 to a listener on any address); the forward guard and firewall_forward deny and deny strict in both.
 * proves: F-SYSCHANGE F-SYSCHANGE-FORWARD
 */
#define TITER_PF_TEXT 1
#include "../../src/syschange.c"
#include "t.h"

static config cf;
static plan pl;
static sbuf out;

/* the anchor's text for conf (with uid), or NULL when the configuration or the plan is refused */
static const char *rules(bool obsd, const char *conf, uid_t uid)
{
    char err[512];
    pf_obsd = obsd;
    sbuf_free(&out);
    sbuf_init(&out, 1 << 20);
    memset(&cf, 0, sizeof cf);
    if (!config_parse(conf, "titer.conf", &cf, err, sizeof err) || !make_plan(&cf, &pl, err, sizeof err)) {
        fprintf(stderr, "refused: %s\n", err);
        return NULL;
    }
    pf_ruleset(&cf, &pl, uid, &out);
    return out.failed ? NULL : out.p;
}

static bool has(const char *t, const char *line)
{
    size_t n = strlen(line);
    for (const char *p = t; p && (p = strstr(p, line)); p++)
        if ((p == t || p[-1] == '\n') && p[n] == '\n')
            return true;
    return false;
}

/* every rule that sends to titer or refuses (pass in quick, pass out quick, block) leaves a packet tagged
 * titer_self alone; the count of such rules in *n */
static bool all_untagged_only(const char *t, int *n)
{
    *n = 0;
    for (const char *p = t; p && *p; ) {
        const char *e = strchr(p, '\n');
        size_t l = e ? (size_t)(e - p) : strlen(p);
        if (!strncmp(p, "pass ", 5) || !strncmp(p, "block ", 6)) {
            (*n)++;
            char line[4096];
            snprintf(line, sizeof line, "%.*s", (int)l, p);
            if (!strstr(line, " ! tagged titer_self"))
                return false;
        }
        p = e ? e + 1 : NULL;
    }
    return true;
}

#define BASE "firewall yes\nfirewall_interfaces em1\nfirewall_ports 80 443\nuser nobody\n"

static void openbsd(void)
{
    pf_test_here = "10.0.0.1, fe80::/10";
    pf_test_ifs = "em0 em1 lo0";
    const char *t = rules(true, "listen 10.0.0.1:18080 transparent\n" BASE, 1000);
    CHECK(t != NULL);
    if (!t)
        return;
    CHECK(has(t, "table <titer_local> const { 10.0.0.1, fe80::/10, 224.0.0.0/4, 255.255.255.255, ff00::/8, "
                 "em1:broadcast }"));
    CHECK(!strstr(t, "(self)"));                     /* pf's self spans every rdomain */
    CHECK(has(t, "match in on { em1 } to (em0) tag titer_self"));
    CHECK(has(t, "match out on { em1 } from (em0) tag titer_self"));
    CHECK(has(t, "match in on { em1 } to (em1) tag titer_self"));
    CHECK(has(t, "match in on { em1 } to (lo0) tag titer_self"));
    CHECK(has(t, "match out on { em1 } from (lo0) tag titer_self"));
    CHECK(has(t, "pass in quick on { em1 } inet proto tcp from any to ! <titer_local> port { 80, 443 } "
                 "! tagged titer_self scrub (max-mss 65535) divert-to 10.0.0.1 port 18080"));
    CHECK(has(t, "block return in quick on { em1 } inet proto tcp from any to ! <titer_local> port { 80, 443 } "
                 "! tagged titer_self"));
    CHECK(has(t, "block return out quick on { em1 } inet proto tcp from ! <titer_local> port { 80, 443 } to any "
                 "! tagged titer_self"));
    CHECK(!strstr(t, "rdr-to") && !strstr(t, "divert-reply") && !strstr(t, "inet6"));
    CHECK(!strstr(t, "titer_mark_"));                /* a transparent listener's packets carry no mark (as on Linux) */
    /* the tags come before the first rule that diverts or refuses: pf evaluates in order */
    CHECK(strstr(t, "match in ") && strstr(t, "pass in quick") && strstr(t, "match in ") < strstr(t, "pass in quick"));
    int n;
    CHECK(all_untagged_only(t, &n) && n == 3);

    /* tproxy keep_client_ip as root, both families: divert-to each, divert-reply for root's connections */
    pf_test_here = "10.0.0.1, fd00::1, fe80::/10";
    pf_test_ifs = "em1";
    t = rules(true, "listen 10.0.0.1:18080 tproxy keep_client_ip\nlisten [fd00::1]:18080 tproxy keep_client_ip\n"
                    "firewall yes\nfirewall_interfaces em1\nfirewall_ports 80\n", 0);
    CHECK(t != NULL);
    if (!t)
        return;
    CHECK(has(t, "pass in quick on { em1 } inet6 proto tcp from any to ! <titer_local> port { 80 } "
                 "! tagged titer_self tag titer_mark_0x7469 scrub (max-mss 65535) divert-to fd00::1 port 18080"));
    CHECK(has(t, "pass in quick on { em1 } inet proto tcp from any to ! <titer_local> port { 80 } "
                 "! tagged titer_self tag titer_mark_0x7469 scrub (max-mss 65535) divert-to 10.0.0.1 port 18080"));
    CHECK(!strstr(t, " rtable "));                   /* divert-to delivers without a routing table (L-FW-09) */
    CHECK(has(t, "pass out quick inet proto tcp from ! <titer_local> to any user 0 ! tagged titer_self divert-reply"));
    CHECK(has(t, "pass out quick inet6 proto tcp from ! <titer_local> to any user 0 ! tagged titer_self "
                 "divert-reply"));
    CHECK(all_untagged_only(t, &n) && n == 6);
    /* firewall_mark as the pf tag of the packets a tproxy or quic listener takes (Linux: meta mark) */
    t = rules(true, "listen 10.0.0.1:18080 tproxy\nlisten 10.0.0.1:18443 quic\nfirewall yes\nfirewall_interfaces em1\n"
                    "firewall_ports 80\nfirewall_quic_ports 443\nfirewall_mark 0x7\nfirewall_table 107\n", 0);
    CHECK(t != NULL);
    if (t) {
        CHECK(has(t, "pass in quick on { em1 } inet proto tcp from any to ! <titer_local> port { 80 } "
                     "! tagged titer_self tag titer_mark_0x7 scrub (max-mss 65535) divert-to 10.0.0.1 port 18080"));
        CHECK(strstr(t, "proto udp") && strstr(t, "tag titer_mark_0x7 scrub (max-mss 65535) divert-to 10.0.0.1 port 18443"));
        CHECK(!strstr(t, "titer_mark_0x7469") && !strstr(t, " rtable ") && !strstr(t, "107"));
    }
    /* without keep_client_ip no divert-reply */
    t = rules(true, "listen 10.0.0.1:18080 tproxy\nfirewall yes\nfirewall_interfaces em1\nfirewall_ports 80\n", 0);
    CHECK(t && !strstr(t, "divert-reply"));

    /* firewall_forward deny strict with a bypass: logged refusals to what is neither here nor in the LAN */
    t = rules(true, "listen 10.0.0.1:18080 transparent\n" BASE "firewall_forward deny strict\n"
                    "firewall_bypass tcp/8080 proto/47\n", 1000);
    CHECK(t != NULL);
    if (!t)
        return;
    CHECK(has(t, "table <titer_stay> const { 10.0.0.1, fd00::1, fe80::/10, 224.0.0.0/4, 255.255.255.255, ff00::/8, "
                 "em1:broadcast, em1:network }"));
    CHECK(has(t, "block return in log quick on { em1 } proto tcp from any to ! <titer_stay> port { 1:8079, "
                 "8081:65535 } ! tagged titer_self"));
    CHECK(has(t, "block return in log quick on { em1 } proto udp from any to ! <titer_stay> ! tagged titer_self"));
    const char *s = strstr(t, "block return in log quick on { em1 } proto {");
    CHECK(s != NULL);
    if (s) {
        char line[4096];
        snprintf(line, sizeof line, "%.*s", (int)strcspn(s, "\n"), s);
        CHECK(strstr(line, "{ 2, 3, 4, 5, 7,") != NULL);        /* 1 (ICMP) and 6 (TCP) left out */
        CHECK(!strstr(line, " 17,") && !strstr(line, " 47,") && !strstr(line, " 58,"));
        CHECK(strstr(line, " } from any to ! <titer_stay> ! tagged titer_self") != NULL);
    }
    CHECK(all_untagged_only(t, &n) && n == 6);
}

static void freebsd(void)
{
    const char *t = rules(false, "listen 10.0.0.1:18080 transparent\nlisten [::]:18080 transparent\n" BASE, 1000);
    CHECK(t != NULL);
    if (!t)
        return;
    CHECK(has(t, "table <titer_local> const { self, 224.0.0.0/4, 255.255.255.255, ff00::/8, em1:broadcast }"));
    CHECK(has(t, "pass in quick on { em1 } inet proto tcp from any to ! <titer_local> port { 80, 443 } "
                 "! tagged titer_self rdr-to 10.0.0.1 port 18080"));
    CHECK(has(t, "pass in quick on em1 inet6 proto tcp from any to ! <titer_local> port { 80, 443 } "
                 "! tagged titer_self rdr-to (em1) port 18080"));
    CHECK(has(t, "block return in quick on { em1 } proto tcp from any to ! <titer_local> port { 80, 443 } "
                 "! tagged titer_self"));
    /* the addresses this machine has now, (self) re-evaluated by pf, are left to the rules after the anchor */
    CHECK(has(t, "match in on { em1 } to (self) tag titer_self"));
    CHECK(has(t, "match out on { em1 } from (self) tag titer_self"));
    int n;
    CHECK(all_untagged_only(t, &n) && n == 4);
    CHECK(!strstr(t, "divert") && !strstr(t, "max-mss"));
    t = rules(false, "listen 10.0.0.1:18080 tproxy keep_client_ip\nfirewall yes\nfirewall_interfaces em1\n"
                     "firewall_ports 80\n", 0);
    CHECK(t && !strstr(t, "divert-reply"));               /* FreeBSD: IP_BINDANY, no divert-reply */
}

/* the anchor name is PF_ANCHOR: titer, or titer-test in a build with PF_ANCHOR_TEST */
/* the call of the anchor in pfctl -s rules made one line (pf_ready and the firewall record decide by it) */
/* firewall_mark on FreeBSD: the rdr-to rules of tproxy and quic listeners carry the pf tag titer_mark_0xMARK, by which
 * they are told apart in pfctl -sr; transparent listeners carry none (freebsd above) */
static void freebsd_mark(void)
{
    const char *t = rules(false, "listen 10.0.0.1:18080 tproxy\nlisten 10.0.0.1:18443 quic\n" BASE, 1000);
    CHECK(t != NULL);
    if (!t)
        return;
    CHECK(has(t, "pass in quick on { em1 } inet proto tcp from any to ! <titer_local> port { 80, 443 } "
                 "! tagged titer_self tag titer_mark_0x7469 rdr-to 10.0.0.1 port 18080"));
    CHECK(strstr(t, "inet proto udp from any to ! <titer_local>") != NULL);
    const char *u = strstr(t, "inet proto udp from any to ! <titer_local>");
    CHECK(u && strstr(u, "tag titer_mark_0x7469 rdr-to 10.0.0.1 port 18443") != NULL &&
          strstr(u, "tag titer_mark_0x7469 rdr-to 10.0.0.1 port 18443") < strchr(u, '\n'));
    t = rules(false, "listen 10.0.0.1:18080 tproxy\nfirewall_mark 7\n" BASE, 1000);
    CHECK(t && strstr(t, "! tagged titer_self tag titer_mark_0x7 rdr-to 10.0.0.1 port 18080\n") && !strstr(t, "0x7469"));
    t = rules(false, "listen 10.0.0.1:18080 tproxy\nfirewall_mark 0xffffffff\n" BASE, 1000);
    CHECK(t && strstr(t, " tag titer_mark_0xffffffff rdr-to 10.0.0.1 port 18080\n"));
}

static void anchor_call(void)
{
    CHECK(pf_calls_anchor("block drop all pass out all anchor \"" PF_ANCHOR "\" all pass in all"));
    CHECK(pf_calls_anchor("anchor \"" PF_ANCHOR "\""));
    CHECK(!pf_calls_anchor("block drop all pass out all"));
    CHECK(!pf_calls_anchor("anchor \"" PF_ANCHOR "opener\" all"));       /* another anchor */
    CHECK(!pf_calls_anchor("anchor \"" PF_ANCHOR "/sub\" all"));
    CHECK(!pf_calls_anchor("# anchor \"" PF_ANCHOR "\"x"));
}

int main(void)
{
    openbsd();
    freebsd();
    freebsd_mark();
    anchor_call();
    sbuf_free(&out);
    return T_DONE();
}
