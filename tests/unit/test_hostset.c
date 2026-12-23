/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Host lists (hostset.c): what each kind of entry covers, every list format with the
 * lines real feeds contain, skipped lines and their reasons, and the table against a
 * reference model (linear search over the same entries) on 20000 random names; size of
 * a large list.
 */
#include <stdlib.h>
#include "t.h"
#include "clientaddr.h"
#include "hostset.h"
#include "util.h"

static hs_stats ST;

static hostset *from(const char *text, enum hs_format fmt)
{
    hostset *s = hostset_new();
    memset(&ST, 0, sizeof ST);
    if (!s || !hostset_add_text(s, text, fmt, &ST)) {
        fprintf(stderr, "out of memory\n");
        exit(2);
    }
    return s;
}

static void kinds(void)
{
    /* proves: F-LIST-MATCH */
    hostset *s = hostset_new();
    CHECK(hostset_add(s, "exact.example", HS_EXACT));
    CHECK(hostset_add(s, "sub.example", HS_SUB));
    CHECK(hostset_add(s, "dom.example", HS_DOMAIN));
    CHECK(hostset_match(s, "exact.example"));
    CHECK(!hostset_match(s, "a.exact.example"));          /* exact: not below it */
    CHECK(!hostset_match(s, "sub.example"));              /* sub: not itself */
    CHECK(hostset_match(s, "a.sub.example"));
    CHECK(hostset_match(s, "a.b.c.sub.example"));
    CHECK(hostset_match(s, "dom.example"));
    CHECK(hostset_match(s, "x.dom.example"));
    CHECK(!hostset_match(s, "xdom.example"));             /* whole labels only */
    CHECK(!hostset_match(s, "example"));
    CHECK(!hostset_match(s, "dom.example.org"));
    /* the same name again joins the kinds */
    CHECK(hostset_add(s, "exact.example", HS_SUB));
    CHECK(hostset_match(s, "a.exact.example") && hostset_match(s, "exact.example"));
    CHECK_EQ(hostset_count(s), 3);
    hostset_free(s);
}

static void formats(void)
{
    /* proves: F-LIST-FORMATS */
    hostset *s = from("# StevenBlack style\n"
                      "127.0.0.1 localhost\n"
                      "0.0.0.0 ads.example.com   # comment after\n"
                      "0.0.0.0\tTracker.Example.NET. other.example\r\n"
                      ":: v6only.example\n"
                      "0.0.0.0\n"                          /* no name */
                      "ads2.example.com\n"                 /* no IP: wrong in a hosts list */
                      "0.0.0.0 bad_name!.example\n", HSF_HOSTS);
    CHECK(hostset_match(s, "ads.example.com") && !hostset_match(s, "x.ads.example.com"));
    CHECK(hostset_match(s, "tracker.example.net"));      /* normalized: lower case, no trailing dot */
    CHECK(hostset_match(s, "other.example") && hostset_match(s, "v6only.example"));
    CHECK(hostset_match(s, "localhost"));
    CHECK(!hostset_match(s, "ads2.example.com"));
    CHECK_EQ(ST.lines, 8);
    CHECK_EQ(ST.added, 5);
    CHECK_EQ(ST.skipped, 3);
    CHECK_EQ(ST.first_bad_line, 6);
    CHECK_STR(ST.first_bad_reason, "hosts line without a name");
    hostset_free(s);

    s = from("example.org\n*.wild.example\n.both.example\n  spaced.example  \n# c\n\ntwo words\n*.\n.\n", HSF_PLAIN);
    CHECK(hostset_match(s, "example.org") && !hostset_match(s, "a.example.org"));
    CHECK(!hostset_match(s, "wild.example") && hostset_match(s, "a.wild.example"));
    CHECK(hostset_match(s, "both.example") && hostset_match(s, "a.both.example"));
    CHECK(hostset_match(s, "spaced.example"));
    CHECK_EQ(ST.added, 4);
    CHECK_EQ(ST.skipped, 3);
    CHECK_STR(ST.first_bad_reason, "more than one word");
    hostset_free(s);

    s = from("[Adblock Plus 2.0]\n! Title: test\n||ads.example^\n||track.example^|\n"
             "||opt.example^$third-party\n@@||allowed.example^\n||path.example/ad.js\nexample.com##.banner\n"
             "||star*.example^\n", HSF_FILTER);
    CHECK(hostset_match(s, "ads.example") && hostset_match(s, "x.ads.example"));
    CHECK(hostset_match(s, "track.example"));
    CHECK(!hostset_match(s, "opt.example") && !hostset_match(s, "allowed.example"));
    CHECK(!hostset_match(s, "path.example"));
    CHECK_EQ(ST.added, 2);
    CHECK_EQ(ST.exceptions, 1);                                     /* @@||allowed.example^ */
    CHECK_EQ(ST.skipped, 4);
    CHECK_STR(ST.first_bad_reason, "filter rule with an option titer does not use");
    hostset_free(s);

    /* auto: each line by its look */
    s = from("0.0.0.0 h.example\n||a.example^\n.d.example\nplain.example\n! filter list comment\n@@||x.example^\n",
             HSF_AUTO);
    CHECK(hostset_match(s, "h.example") && !hostset_match(s, "x.h.example"));
    CHECK(hostset_match(s, "q.a.example") && hostset_match(s, "q.d.example") && hostset_match(s, "plain.example"));
    CHECK_EQ(ST.added, 4);
    CHECK_EQ(ST.exceptions, 1);
    CHECK_EQ(ST.skipped, 0);
    hostset_free(s);

    enum hs_format f;
    CHECK(hostset_parse_format("auto", &f) && f == HSF_AUTO);
    CHECK(hostset_parse_format("hosts", &f) && f == HSF_HOSTS);
    CHECK(hostset_parse_format("plain", &f) && f == HSF_PLAIN);
    CHECK(hostset_parse_format("filter", &f) && f == HSF_FILTER);
    f = HSF_AUTO;
    CHECK(hostset_parse_format("adblock", &f) && f == HSF_FILTER);   /* the former name, an alias */
    CHECK(!hostset_parse_format("csv", &f) && !hostset_parse_format("", &f));
}

/* A reference model: a plain array searched linearly, with the same rules. */
static char model_name[20000][40];
static uint8_t model_kind[20000];
static int model_n;

static bool model_match(const char *h)
{
    for (int i = 0; i < model_n; i++) {
        size_t nl = strlen(model_name[i]), hl = strlen(h);
        if ((model_kind[i] & HS_EXACT) && !strcmp(h, model_name[i]))
            return true;
        if ((model_kind[i] & HS_SUB) && hl > nl && h[hl - nl - 1] == '.' && !strcmp(h + hl - nl, model_name[i]))
            return true;
    }
    return false;
}

static uint64_t rng = 99;
static uint32_t rnd(uint32_t n) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return (uint32_t)(rng % n); }

static void random_name(char *out, int min_depth)
{
    static const char *const labels[] = { "a", "b", "ads", "cdn", "x1", "track", "img", "api" };
    static const char *const tops[] = { "example", "test", "org" };
    int depth = min_depth + (int)rnd(4 - (uint32_t)min_depth);
    out[0] = '\0';
    for (int i = 0; i < depth; i++) {
        strcat(out, labels[rnd(8)]);
        strcat(out, ".");
    }
    strcat(out, tops[rnd(3)]);
}

static void reference(void)
{
    /* proves: F-LIST-MATCH */
    hostset *s = hostset_new();
    model_n = 0;
    for (int i = 0; i < 400; i++) {
        char n[40];
        random_name(n, 2);                  /* entries of 2-3 labels: they cover part of the names */
        uint8_t k = (uint8_t)(1 + rnd(3));
        CHECK(hostset_add(s, n, k));
        int j;
        for (j = 0; j < model_n && strcmp(model_name[j], n); j++)
            ;
        if (j == model_n) {
            str_copy(model_name[model_n], n);
            model_kind[model_n++] = k;
        } else {
            model_kind[j] |= k;
        }
    }
    CHECK_EQ(hostset_count(s), model_n);
    int diff = 0, hits = 0;
    for (int i = 0; i < 20000; i++) {
        char h[60];
        random_name(h, 1);
        if (rnd(4) == 0) {                                   /* also deeper names */
            char d[70];
            snprintf(d, sizeof d, "q%u.%s", rnd(9), h);
            str_copy(h, d);
        }
        bool a = hostset_match(s, h), b = model_match(h);
        diff += a != b;
        hits += a;
    }
    CHECK_EQ(diff, 0);
    CHECK((hits > 1000 && hits < 19000) || (fprintf(stderr, "  hits %d of 20000\n", hits), 0));   /* both outcomes seen */
    hostset_free(s);
}

/* The borders of each format, line by line. */
static void edges(void)
{
    /* proves: F-LIST-FORMATS */
    static const struct { const char *line; enum hs_format f; const char *match, *nomatch; int added, skipped; } E[] = {
        { "|", HSF_AUTO, NULL, NULL, 0, 1 },                                 /* one bar: plain, and not a name */
        { "||", HSF_AUTO, NULL, NULL, 0, 1 },                                /* a filter rule without ^ */
        { "||^", HSF_AUTO, NULL, NULL, 0, 1 },                               /* empty name */
        { "|a.example^", HSF_AUTO, "a.example", "b.a.example", 1, 0 },      /* one bar: the name only */
        { "|a.example^|", HSF_FILTER, "a.example", "b.a.example", 1, 0 },
        { "||a.example^$important", HSF_FILTER, "b.a.example", NULL, 1, 0 },
        { "||a.example^|$important", HSF_FILTER, "a.example", NULL, 1, 0 },
        { "||a.example^$", HSF_FILTER, NULL, "a.example", 0, 1 },           /* an empty option */
        { "||a.example^$important,", HSF_FILTER, NULL, "a.example", 0, 1 },
        { "||a.example$important", HSF_FILTER, NULL, "a.example", 0, 1 },   /* $ before ^ */
        { "||a.example^$badfilter", HSF_FILTER, NULL, "a.example", 0, 0 },  /* used, adds nothing */
        { "@@|a.example^", HSF_FILTER, NULL, "a.example", 0, 0 },
        { "@", HSF_AUTO, NULL, NULL, 0, 1 },
        { "@@", HSF_AUTO, NULL, NULL, 0, 1 },
        { "@@||a.example^", HSF_FILTER, NULL, "a.example", 0, 0 },          /* an exception: no name */
        { "@@||a.example^", HSF_PLAIN, NULL, "a.example", 0, 1 },            /* not in plain lists */
        { "@@||a.example^", HSF_HOSTS, NULL, "a.example", 0, 1 },
        { "||a.example^|", HSF_FILTER, "a.example", NULL, 1, 0 },
        { "||a.example^||", HSF_FILTER, NULL, "a.example", 0, 1 },          /* more after ^ than "|" */
        { "||a.example^x", HSF_FILTER, NULL, "a.example", 0, 1 },
        { "*.", HSF_PLAIN, NULL, NULL, 0, 1 },
        { "*.a", HSF_PLAIN, "b.a", "a", 1, 0 },                              /* shortest subdomain entry */
        { ".", HSF_PLAIN, NULL, NULL, 0, 1 },
        { ".a", HSF_PLAIN, "a", NULL, 1, 0 },                                /* shortest domain entry */
        { "a", HSF_PLAIN, "a", "b.a", 1, 0 },
        { "*a.example", HSF_PLAIN, NULL, "a.example", 0, 1 },                 /* "*" without the dot */
        { "a.example\t\t", HSF_PLAIN, "a.example", NULL, 1, 0 },           /* trailing tabs */
        { "a.example \t\r", HSF_PLAIN, "a.example", NULL, 1, 0 },          /* trailing space, tab, CR */
        { "a.example\t# note", HSF_PLAIN, "a.example", NULL, 1, 0 },        /* comment after a tab */
        { "0.0.0.0\ta.example\t\tb.example ", HSF_HOSTS, "b.example", NULL, 2, 0 },   /* tabs between words */
        { "0.0.0.0", HSF_HOSTS, NULL, NULL, 0, 1 },
        { "0.0.0.0 ", HSF_HOSTS, NULL, NULL, 0, 1 },
        { "1.2.3 a.example", HSF_HOSTS, NULL, "a.example", 0, 1 },           /* not an IP address */
        { "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16.17.18.19.20.21.22.23.24 a.example", HSF_HOSTS, NULL, NULL, 0, 1 },
        { "!", HSF_FILTER, NULL, NULL, 0, 0 }, { "[x", HSF_FILTER, NULL, NULL, 0, 0 },
        { "   ", HSF_AUTO, NULL, NULL, 0, 0 }, { "\t#c", HSF_AUTO, NULL, NULL, 0, 0 },
        { "!x", HSF_AUTO, NULL, NULL, 0, 0 }, { "[x", HSF_AUTO, NULL, NULL, 0, 0 },   /* filter list comments, also in auto */
        { "a.example # note", HSF_PLAIN, "a.example", NULL, 1, 0 },        /* comment after a space */
    };
    for (size_t i = 0; i < sizeof E / sizeof E[0]; i++) {
        hostset *s = from(E[i].line, E[i].f);
        bool ok = (int)ST.added == E[i].added && (int)ST.skipped == E[i].skipped &&
                  (!E[i].match || hostset_match(s, E[i].match)) && (!E[i].nomatch || !hostset_match(s, E[i].nomatch));
        CHECK(ok || (fprintf(stderr, "  line '%s': added %llu skipped %llu\n", E[i].line,
                             (unsigned long long)ST.added, (unsigned long long)ST.skipped), 0));
        hostset_free(s);
    }
    /* the reason kept for the first skipped line, for each way a line is refused */
    static const struct { const char *line; enum hs_format f; const char *reason; } R[] = {
        { "||", HSF_AUTO, "filter rule without ^" }, { "a|", HSF_AUTO, "not a valid host name" },
        { "@@", HSF_AUTO, "exception rule without || or |" },
        { "@@a.example^", HSF_AUTO, "exception rule without || or |" },
        { "@@||a*.example^|", HSF_AUTO, "filter rule with a wildcard" },
        { "@@||a.example^$important", HSF_AUTO, "exception rule with $important is not used" },
        { "@@||a.example^$client=127.0.0.1", HSF_AUTO, "filter rule with an option titer does not use" },
        { "||a.example^x", HSF_AUTO, "filter rule with more after ^" },
        { "x@", HSF_AUTO, "not a valid host name" }, { "a.example", HSF_FILTER, "not a ||NAME^ rule" },
        { "||a.example^$third-party", HSF_AUTO, "filter rule with an option titer does not use" },
        { "a.example", HSF_HOSTS, "hosts line without an IP address first" },
        { "0.0.0.0", HSF_HOSTS, "hosts line without a name" }, { "a b", HSF_PLAIN, "more than one word" },
    };
    for (size_t i = 0; i < sizeof R / sizeof R[0]; i++) {
        hostset *s = from(R[i].line, R[i].f);
        CHECK((ST.skipped == 1 && ST.first_bad_line == 1 && !strcmp(ST.first_bad_reason, R[i].reason)) ||
              (fprintf(stderr, "  line '%s': skipped %llu, reason '%s'\n", R[i].line, (unsigned long long)ST.skipped,
                       ST.first_bad_reason), 0));
        hostset_free(s);
    }
    /* the longest name (253 characters) and one more; a first word of 64 characters (longer
     * than any IP address) is a name, not an address, in auto lists */
    char lng[300];
    memset(lng, 'a', 253);
    for (int k = 63; k < 253; k += 64)
        lng[k] = '.';
    lng[253] = '\0';
    hostset *s = from(lng, HSF_PLAIN);
    CHECK(ST.added == 1 && hostset_match(s, lng));
    hostset_free(s);
    lng[253] = 'a';
    lng[254] = '\0';
    s = from(lng, HSF_PLAIN);
    CHECK(ST.added == 0 && ST.skipped == 1);
    hostset_free(s);
    memset(lng, 'b', 64);
    lng[30] = '.';
    lng[64] = '\0';                                                 /* "bbb...b.bbb" of 64 */
    s = from(lng, HSF_AUTO);
    CHECK(ST.added == 1 && hostset_match(s, lng));
    hostset_free(s);

    /* names that fill the arena exactly, then one byte more (4096-byte first arena) */
    s = hostset_new();
    char n[64];
    size_t used = 0;
    int i = 0;
    while (used + 40 <= 4096) {                                   /* 39-character names + NUL */
        snprintf(n, sizeof n, "n%08d.aaaaaaaaaaaaaaaaaaaaaaaaaaaaa", i++);
        CHECK(hostset_add(s, n, HS_EXACT));
        used += 40;
    }
    size_t rest = 4096 - used - 1;                                /* a name that fills it to the byte */
    memset(n, 'z', rest);
    n[rest] = '\0';
    size_t b0 = hostset_bytes(s);
    CHECK(rest >= 1 && hostset_add(s, n, HS_EXACT));
    CHECK_EQ(hostset_bytes(s), b0);                               /* it fits: the arena does not grow */
    CHECK(hostset_add(s, "one-more.example", HS_EXACT));          /* the arena grows */
    CHECK(hostset_bytes(s) > b0);
    CHECK(hostset_match(s, n) && hostset_match(s, "one-more.example") && hostset_match(s, "n00000000.aaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    CHECK(hostset_finish(s));
    CHECK(hostset_match(s, n));
    hostset_free(s);
    /* a name one byte too long for the room left: its terminating NUL needs the growth */
    s = hostset_new();
    for (int k = 0; k < i; k++) {
        snprintf(n, sizeof n, "n%08d.aaaaaaaaaaaaaaaaaaaaaaaaaaaaa", k);
        CHECK(hostset_add(s, n, HS_EXACT));
    }
    b0 = hostset_bytes(s);
    memset(n, 'y', rest + 1);
    n[rest + 1] = '\0';
    CHECK(hostset_add(s, n, HS_EXACT) && hostset_bytes(s) > b0 && hostset_match(s, n));
    hostset_free(s);
    /* two names with the same 30-bit hash tag and the same first slot (found by search over
     * c0000000..c4194303.example): each is found only as itself */
    s = hostset_new();
    CHECK(hostset_add(s, "c0758356.example", HS_EXACT));
    CHECK(hostset_match(s, "c0758356.example") && !hostset_match(s, "c3326975.example"));
    CHECK(hostset_add(s, "c3326975.example", HS_SUB));
    CHECK(hostset_count(s) == 2 && !hostset_match(s, "c3326975.example") && hostset_match(s, "x.c3326975.example") &&
          !hostset_match(s, "x.c0758356.example"));
    hostset_free(s);
    /* an empty set: finishing it and looking up in it */
    s = hostset_new();
    CHECK(hostset_finish(s) && hostset_count(s) == 0 && !hostset_match(s, "a.example"));
    hostset_free(s);
    /* the table grows at half full: 32 names fit 64 slots, the 33rd grows it, all still found */
    s = hostset_new();
    size_t t32 = 0;
    for (int k = 0; k < 40; k++) {
        snprintf(n, sizeof n, "g%d.example", k);
        CHECK(hostset_add(s, n, HS_EXACT));
        if (k == 0)
            b0 = hostset_bytes(s);
        if (k == 31)
            t32 = hostset_bytes(s);
        if (k == 32)
            CHECK(t32 == b0 && hostset_bytes(s) == b0 + 64 * 8);  /* 64 more 8-byte slots, the arena is the same */
    }
    int found = 0;
    for (int k = 0; k < 40; k++) {
        snprintf(n, sizeof n, "g%d.example", k);
        found += hostset_match(s, n);
    }
    CHECK_EQ(found, 40);
    CHECK(!hostset_match(s, "g40.example"));
    hostset_free(s);
}

/* Exception rules (@@), $important and $badfilter, applied to
 * DNS names, each text (file or source) on its own. */
static void exceptions(void)
{
    /* proves: F-LIST-EXCEPTIONS */
    /* an exception over a block of the same name, before or after it in the text */
    hostset *s = from("||ads.example^\n@@||ads.example^\n@@||early.example^\n||early.example^\n", HSF_FILTER);
    CHECK(!hostset_match(s, "ads.example") && !hostset_match(s, "x.ads.example"));
    CHECK(!hostset_match(s, "early.example") && !hostset_match(s, "x.early.example"));
    CHECK(ST.added == 2 && ST.exceptions == 2 && ST.skipped == 0);
    CHECK(hostset_count(s) == 2 && hostset_exceptions(s) == 2);
    hostset_free(s);

    /* an exception for a name below a blocked domain: that name and the names below it only */
    s = from("! a filter list\n||example.org^\n@@||good.example.org^|\n@@|www.example.org^|\n", HSF_AUTO);
    CHECK(hostset_match(s, "example.org") && hostset_match(s, "bad.example.org"));
    CHECK(!hostset_match(s, "good.example.org") && !hostset_match(s, "a.good.example.org"));
    CHECK(!hostset_match(s, "www.example.org"));
    CHECK(hostset_match(s, "a.www.example.org"));             /* |NAME^: the name only */
    hostset_free(s);

    /* an exception wins over a more specific block, and over hosts and plain lines of the text */
    s = from("@@||example.net^\n||ads.example.net^\n0.0.0.0 h.example.net\n.p.example.net\n||other.example^\n",
             HSF_AUTO);
    CHECK(!hostset_match(s, "ads.example.net") && !hostset_match(s, "h.example.net") &&
          !hostset_match(s, "x.p.example.net"));
    CHECK(hostset_match(s, "other.example"));
    hostset_free(s);

    /* exceptions of one text do not touch the names of another (file of a directory, overlay) */
    s = from("||a.example^\n||c.example^\n", HSF_FILTER);
    hs_stats st2 = { 0 };
    CHECK(hostset_add_text(s, "@@||a.example^\n||b.example^\n@@||c.example^\n", HSF_FILTER, &st2));
    CHECK(hostset_add_text(s, "c.example\n", HSF_PLAIN, &st2));
    CHECK(hostset_match(s, "a.example") && hostset_match(s, "x.a.example") && hostset_match(s, "b.example"));
    CHECK(hostset_match(s, "c.example"));
    CHECK_EQ(st2.exceptions, 2);
    CHECK(hostset_count(s) == 3 && hostset_exceptions(s) == 2);   /* a, c (c again from the plain text) | b */
    CHECK(hostset_finish(s) && hostset_match(s, "b.example") && !hostset_match(s, "zz.example"));
    hostset_free(s);
    /* ... also when the text with the exceptions comes first */
    s = from("@@||a.example^\n||z.example^\n", HSF_FILTER);
    CHECK(!hostset_match(s, "a.example") && hostset_match(s, "z.example"));
    CHECK(hostset_add_text(s, "||a.example^\n", HSF_FILTER, &st2));
    CHECK(hostset_match(s, "a.example"));
    hostset_free(s);

    /* $important blocks over an exception; an exception with $important is skipped */
    s = from("||imp.example^$important\n@@||imp.example^\n||n.example^\n@@||n.example^$important\n", HSF_FILTER);
    CHECK(hostset_match(s, "imp.example") && hostset_match(s, "x.imp.example"));
    CHECK(hostset_match(s, "n.example"));
    CHECK(ST.skipped == 1 && ST.exceptions == 1);
    hostset_free(s);

    /* $badfilter turns off the rule that equals it without the option, in its own text only */
    s = from("||bf.example^\n||bf.example^$badfilter\n||keep.example^\n||imp.example^$important\n"
             "||imp.example^$badfilter\n", HSF_FILTER);
    CHECK(!hostset_match(s, "bf.example") && hostset_match(s, "keep.example"));
    CHECK(hostset_match(s, "imp.example"));                    /* $badfilter alone does not name an $important rule */
    CHECK(ST.disabled == 1 && ST.added == 2 && ST.skipped == 0);
    hs_stats st3 = { 0 };
    CHECK(hostset_add_text(s, "||bf.example^\n", HSF_FILTER, &st3) && hostset_match(s, "bf.example"));
    hostset_free(s);
    /* an exception turned off: the block stands */
    s = from("||x.example^\n@@||x.example^\n@@||x.example^$badfilter\n", HSF_FILTER);
    CHECK(hostset_match(s, "x.example") && ST.exceptions == 0 && ST.disabled == 1 && hostset_exceptions(s) == 0);
    hostset_free(s);

    /* lines with options titer does not use are skipped and counted, never applied in part */
    s = from("||a.example^\n@@||a.example^$client=192.168.1.1\n||b.example^$dnstype=AAAA\n"
             "@@||a*.example^|\n@@-ds.example^|\n@@/regex/\n||c.example^$denyallow=x.com\n", HSF_AUTO);
    CHECK(hostset_match(s, "a.example") && !hostset_match(s, "b.example") && !hostset_match(s, "c.example"));
    CHECK(ST.added == 1 && ST.exceptions == 0 && ST.skipped == 6);
    hostset_free(s);
}

static void large(void)
{
    /* proves: F-LIST-SCALE */
    enum { N = 1000000 };
    hostset *s = hostset_new();
    char n[40];
    for (int i = 0; i < N; i++) {
        snprintf(n, sizeof n, "host%d.blocked-domain.example", i);
        if (!hostset_add(s, n, HS_DOMAIN)) {
            CHECK(0);
            break;
        }
    }
    CHECK_EQ(hostset_count(s), N);
    CHECK(hostset_finish(s));
    size_t b = hostset_bytes(s);
    fprintf(stderr, "  1000000 names of ~30 bytes: %zu bytes (%zu per name)\n", b, b / N);
    CHECK(b / N <= 60);                                     /* the name, its slot, table at most half full */
    CHECK(hostset_match(s, "x.host999999.blocked-domain.example"));
    CHECK(!hostset_match(s, "host1000000.blocked-domain.example"));
    hostset_free(s);
}

/* Two names with the same 30-bit tag and the same first slot under the key below (found offline by a birthday search
 * over "a<N>.test" with SipHash-2-4): looking up the longer one when only the shorter is stored, as the last name of a
 * finished (exactly sized) arena, compares within the stored name and finds nothing. It is run last, since the key stays set for
 * the process (no set in use). */
static void collision(void)
{
    uint8_t key[16];
    for (int i = 0; i < 16; i++)
        key[i] = (uint8_t)(i * 17 + 1);
    hostset_set_key(key);
    uint64_t a = siphash24(key, "a87045.test", 11), b = siphash24(key, "a481704.test", 12);
    CHECK(((a >> 32) & ~3ull) == ((b >> 32) & ~3ull) && (a & 63) == (b & 63));    /* still a collision */
    hostset *s = hostset_new();
    CHECK(hostset_add(s, "other.example", HS_DOMAIN) && hostset_add(s, "a87045.test", HS_EXACT));
    CHECK(hostset_finish(s));
    CHECK(hostset_match(s, "a87045.test"));
    CHECK(!hostset_match(s, "a481704.test"));
    hostset_free(s);
}

/* Names a list source chose so that FNV-1a (the unkeyed hash the table had) places them in one sixteenth
 * of the table: under the keyed hash they spread as any names do. 20000 names in a table of 65536 slots */
static uint64_t fnv(const char *n)                 /* the unkeyed hash the table used before */
{
    uint64_t h = 1469598103934665603ULL;
    for (; *n; n++)
        h = (h ^ (uint8_t)*n) * 1099511628211ULL;
    return h ^ (h >> 31);
}

static const char *fmt_sub(const char *name)       /* a name below name */
{
    static char b[64];
    snprintf(b, sizeof b, "www.%s", name);
    return b;
}

static void chosen_names(void)
{
    enum { N = 20000, TCAP = 65536, WINDOW = N / 16 };
    static char names[N][32];
    hostset *s = hostset_new();
    unsigned long tries = 0;
    for (int k = 0; k < N;) {
        snprintf(names[k], sizeof names[k], "h%lu.ads.example", tries++);
        if ((fnv(names[k]) & (TCAP - 1)) < WINDOW)
            CHECK(hostset_add(s, names[k++], HS_DOMAIN));
    }
    size_t run = hostset_longest_run(s), found = 0;
    for (int k = 0; k < N; k++)
        found += hostset_match(s, names[k]);
    fprintf(stderr, "chosen names: %d names from %lu tries, the longest run %zu slots, %zu found\n", N, tries, run, found);
    CHECK(run < 200);                           /* random names at this load: some tens */
    CHECK_EQ(found, N);
    CHECK(!hostset_match(s, "h1.client.example") && hostset_match(s, fmt_sub(names[0])));
    hostset_free(s);
}

/* hostset_digest: the same entries, kinds and exceptions in any order give the same number; another
 * entry, kind or exception another one */
static void digests(void)
{
    static const char *const same[][2] = {
        { "a.example\n*.b.example\n.c.example\n", ".c.example\na.example\n*.b.example\n" },
        { "||ads.example^\n@@||ok.ads.example^\n", "@@||ok.ads.example^\n||ads.example^\n" },
        { "", "# nothing but a comment\n" },
    };
    for (size_t i = 0; i < sizeof same / sizeof *same; i++) {
        hostset *a = from(same[i][0], HSF_AUTO), *b = from(same[i][1], HSF_AUTO);
        CHECK(hostset_digest(a) == hostset_digest(b));
        CHECK(hostset_digest(a) == hostset_digest(a));
        hostset_free(a);
        hostset_free(b);
    }
    static const char *const other[][2] = {
        { "a.example\n", "b.example\n" },
        { "a.example\n", "*.a.example\n" },                        /* the kind */
        { "a.example\n", "a.example\nb.example\n" },
        { "", "a.example\n" },
        { "||ads.example^\n@@||ok.ads.example^\n", "||ads.example^\n@@||no.ads.example^\n" },     /* the exception */
        { "||ads.example^\n@@||ok.ads.example^\n", "||ads.example^\n||ok.ads.example^\n" },
    };
    for (size_t i = 0; i < sizeof other / sizeof *other; i++) {
        hostset *a = from(other[i][0], HSF_AUTO), *b = from(other[i][1], HSF_AUTO);
        if (hostset_digest(a) == hostset_digest(b))
            fprintf(stderr, "digest %zu: the same for other entries\n", i);
        CHECK(hostset_digest(a) != hostset_digest(b));
        hostset_free(a);
        hostset_free(b);
    }
}

int main(void)
{
    kinds();
    formats();
    reference();
    edges();
    exceptions();
    large();
    digests();
    chosen_names();
    collision();                                /* last: it sets the key */
    return T_DONE();
}
