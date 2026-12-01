/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The JSON reader of the change journal (src/json.c, the functions src/syschange.c calls): RFC 8259 acceptance
 * and refusal, both sides of the depth and token limits, members (the last of a repeated key, a key with an
 * escape), elements, strings decoded and cut at a character boundary, integers at the int64 range, the texts of
 * the error codes.
 * proves: F-SYSCHANGE
 */
#include <stdint.h>
#include <stdlib.h>
#include "t.h"
#include "../../src/json.h"

static json_tok tok[2048];
static json_doc d;

static int parse_n(const char *s, size_t n)
{
    return json_parse(&d, (const uint8_t *)s, n, tok, sizeof tok / sizeof tok[0]);
}
static int parse(const char *s) { return parse_n(s, strlen(s)); }

static void accepted_and_refused(void)
{
    static const char *const y[] = {
        "{}", "[]", " [ ] ", "null", "true", "false", "0", "-0", "1e5", "1E+5", "-1.5e-3", "\"\"", "\"a\\\"b\"",
        "{\"version\": 1, \"changes\": []}", "[1,[2,[3]],{\"a\":{\"b\":null}}]", "\"\\u00e9\\ud83d\\ude00\"",
        "\"\xc3\xa9\"", "\xef\xbb\xbf{}", "{\"a\":1,\"a\":2}", "[\"\\b\\f\\n\\r\\t\\/\\\\\"]",
    };
    for (size_t i = 0; i < sizeof y / sizeof y[0]; i++)
        if (parse(y[i]) != JSON_OK) {
            CHECK(!"accepted");
            fprintf(stderr, "y_%zu refused: %s (%s)\n", i, y[i], json_strerror(parse(y[i])));
        } else
            CHECK(d.ntok >= 1);
    static const struct { const char *s; int rc; } n[] = {
        { "", JSON_E_SYNTAX }, { " ", JSON_E_SYNTAX }, { "{", JSON_E_SYNTAX }, { "[1,]", JSON_E_SYNTAX },
        { "{\"a\":1,}", JSON_E_SYNTAX }, { "{\"a\"}", JSON_E_SYNTAX }, { "{a:1}", JSON_E_SYNTAX },
        { "[1 2]", JSON_E_SYNTAX }, { "01", JSON_E_SYNTAX }, { "1.", JSON_E_SYNTAX }, { ".5", JSON_E_SYNTAX },
        { "+1", JSON_E_SYNTAX }, { "1e", JSON_E_SYNTAX }, { "nul", JSON_E_SYNTAX }, { "True", JSON_E_SYNTAX },
        { "'a'", JSON_E_SYNTAX }, { "\"a", JSON_E_SYNTAX }, { "\"\\x41\"", JSON_E_SYNTAX },
        { "\"\\u12\"", JSON_E_SYNTAX }, { "\"a\nb\"", JSON_E_SYNTAX }, { "{} {}", JSON_E_SYNTAX },
        { "[] x", JSON_E_SYNTAX }, { "\"\xc0\xaf\"", JSON_E_UTF8 }, { "\"\xed\xa0\x80\"", JSON_E_UTF8 },
        { "\"\xf4\x90\x80\x80\"", JSON_E_UTF8 }, { "\"\xff\"", JSON_E_UTF8 }, { "\"\xc3\"", JSON_E_UTF8 },
    };
    for (size_t i = 0; i < sizeof n / sizeof n[0]; i++) {
        int rc = parse(n[i].s);
        if (rc != n[i].rc) {
            CHECK(!"refused with its code");
            fprintf(stderr, "n_%zu: %s gave %s\n", i, n[i].s, json_strerror(rc));
        } else
            CHECK(rc < 0);
    }
    CHECK_EQ(parse_n("\"a\0b\"", 5), JSON_E_SYNTAX);    /* a raw NUL in a string */
    CHECK_EQ(parse_n("1", UINT32_MAX), JSON_E_SIZE);    /* the size check comes before anything is read */
    /* every code has a text of its own; an unknown code has one too */
    static const int codes[] = { JSON_OK, JSON_E_SYNTAX, JSON_E_DEPTH, JSON_E_TOKENS, JSON_E_UTF8, JSON_E_SIZE };
    for (size_t i = 0; i < sizeof codes / sizeof codes[0]; i++) {
        CHECK(json_strerror(codes[i])[0] != '\0');
        for (size_t k = 0; k < i; k++)
            CHECK(strcmp(json_strerror(codes[i]), json_strerror(codes[k])) != 0);
    }
    CHECK(json_strerror(-99) != NULL);
}

static void limits(void)
{
    static char deep[2 * JSON_DEPTH + 8];
    static json_tok big[JSON_DEPTH + 8];
    for (int i = 0; i < JSON_DEPTH; i++) {
        deep[i] = '[';
        deep[JSON_DEPTH + i] = ']';
    }
    deep[2 * JSON_DEPTH] = 0;
    CHECK_EQ(json_parse(&d, (const uint8_t *)deep, strlen(deep), big, JSON_DEPTH + 8), JSON_OK);   /* JSON_DEPTH levels */
    CHECK_EQ(d.ntok, JSON_DEPTH);
    memmove(deep + 1, deep, 2 * JSON_DEPTH + 1);
    deep[0] = '[';
    strcat(deep, "]");
    CHECK_EQ(json_parse(&d, (const uint8_t *)deep, strlen(deep), big, JSON_DEPTH + 8), JSON_E_DEPTH);   /* one more */
    CHECK_EQ(d.err_off, JSON_DEPTH);
    /* the token array: [1,2,3] is 4 tokens, {"a":1} is 3 */
    CHECK_EQ(json_parse(&d, (const uint8_t *)"[1,2,3]", 7, tok, 4), JSON_OK);
    CHECK_EQ(json_parse(&d, (const uint8_t *)"[1,2,3]", 7, tok, 3), JSON_E_TOKENS);
    CHECK_EQ(json_parse(&d, (const uint8_t *)"{\"a\":1}", 7, tok, 3), JSON_OK);
    CHECK_EQ(json_parse(&d, (const uint8_t *)"{\"a\":1}", 7, tok, 2), JSON_E_TOKENS);
    CHECK_EQ(json_parse(&d, (const uint8_t *)"1", 1, tok, 0), JSON_E_TOKENS);
}

static void lookups(void)
{
    CHECK_EQ(parse(" {\"a\": [1, {\"b\": 2}], \"c\": \"x\"} "), JSON_OK);
    CHECK_EQ(d.ntok, 9);
    CHECK(json_is(&d, 0, JSON_OBJ) && !json_is(&d, 0, JSON_ARR));
    CHECK_EQ(tok[0].size, 2);
    CHECK_EQ(tok[0].start, 1);
    CHECK_EQ(tok[0].len, 30);
    CHECK_EQ(tok[0].next, 9);
    CHECK_EQ(json_member(&d, 0, "a"), 2);
    CHECK(json_is(&d, 2, JSON_ARR));
    CHECK_EQ(tok[2].size, 2);
    CHECK_EQ(json_member(&d, 0, "c"), 8);
    CHECK(json_is(&d, 8, JSON_STR));
    CHECK_EQ(json_member(&d, 0, "z"), -1);
    CHECK_EQ(json_member(&d, 0, "A"), -1);                    /* keys are compared byte for byte */
    CHECK_EQ(json_member(&d, 2, "a"), -1);                    /* not an object */
    CHECK_EQ(json_elem(&d, 2, 0), 3);
    CHECK_EQ(json_elem(&d, 2, 1), 4);
    CHECK_EQ(json_elem(&d, 2, 2), -1);                        /* past the end */
    CHECK_EQ(json_elem(&d, 0, 0), -1);                        /* not an array */
    CHECK_EQ(json_member(&d, 4, "b"), 6);
    CHECK(!json_is(&d, -1, JSON_OBJ) && !json_is(&d, 9, JSON_OBJ));    /* out of range */

    int64_t v = 0;
    CHECK_EQ(parse("{\"k\":1,\"k\":2,\"j\":3}"), JSON_OK);    /* the last of a repeated key */
    CHECK(json_int(&d, json_member(&d, 0, "k"), &v));
    CHECK_EQ(v, 2);
    CHECK_EQ(parse("{\"\\u006b\":7}"), JSON_OK);              /* a key with an escape */
    CHECK(json_int(&d, json_member(&d, 0, "k"), &v));
    CHECK_EQ(v, 7);
    CHECK_EQ(parse("{\"k\\u0000x\":7}"), JSON_OK);
    CHECK_EQ(json_member(&d, 0, "k"), -1);                    /* an escaped NUL does not end the key */
    CHECK_EQ(parse("\xef\xbb\xbf {\"a\":1}"), JSON_OK);       /* after a byte order mark the tokens point into the input */
    CHECK_EQ(d.tok[0].start, 4);
    CHECK_EQ(json_member(&d, 0, "a"), 2);
}

static void strings(void)
{
    char out[64];
    CHECK_EQ(parse("\"a\\u00e9\\ud83d\\ude00\\n\\/\""), JSON_OK);
    CHECK_EQ(json_str(&d, 0, out, sizeof out), 9);
    CHECK(!memcmp(out, "a\xc3\xa9\xf0\x9f\x98\x80\n/", 10));
    CHECK(json_str_eq(&d, 0, "a\xc3\xa9\xf0\x9f\x98\x80\n/"));
    CHECK(!json_str_eq(&d, 0, "a\xc3\xa9\xf0\x9f\x98\x80\n"));
    CHECK(!json_str_eq(&d, 0, "a\xc3\xa9\xf0\x9f\x98\x80\n//"));
    /* cut at a character boundary: 1 + 2 bytes fit in 4, the 4-byte character does not */
    CHECK_EQ(json_str(&d, 0, out, 4), 9);
    CHECK_STR(out, "a\xc3\xa9");
    CHECK_EQ(json_str(&d, 0, out, 3), 9);
    CHECK_STR(out, "a");
    CHECK_EQ(json_str(&d, 0, out, 7), 9);
    CHECK_STR(out, "a\xc3\xa9");
    CHECK_EQ(json_str(&d, 0, out, 8), 9);
    CHECK_STR(out, "a\xc3\xa9\xf0\x9f\x98\x80");
    CHECK_EQ(json_str(&d, 0, NULL, 0), 9);
    CHECK_EQ(parse("\"\\u0041\\u0000B\""), JSON_OK);          /* a decoded NUL is written as it is */
    CHECK_EQ(json_str(&d, 0, out, sizeof out), 3);
    CHECK(!memcmp(out, "A\0B", 4));
    CHECK_EQ(parse("[\"\\u07ff\\u0800\\uffff\"]"), JSON_OK);  /* 2- and 3-byte boundaries */
    CHECK_EQ(json_str(&d, 1, out, sizeof out), 8);
    CHECK(!memcmp(out, "\xdf\xbf\xe0\xa0\x80\xef\xbf\xbf", 8));
    CHECK_EQ(json_str(&d, 0, out, sizeof out), -1);           /* not a string */
    CHECK(!json_str_eq(&d, 0, ""));
    CHECK(!json_str_eq(&d, 7, ""));                           /* out of range */
    CHECK_EQ(parse("\"\\ud800x\""), JSON_OK);                 /* a surrogate escape without its pair: U+FFFD */
    CHECK(json_str(&d, 0, out, sizeof out) == 4 && !strcmp(out, "\xef\xbf\xbdx"));
    CHECK(json_str_eq(&d, 0, "\xef\xbf\xbdx"));
}

static void integers(void)
{
    int64_t v;
    CHECK_EQ(parse("[9223372036854775807,-9223372036854775808,9223372036854775808,-9223372036854775809,"
                   "1.0,1e2,-0,0,true,\"1\"]"), JSON_OK);
    CHECK(json_int(&d, 1, &v));
    CHECK_EQ(v, INT64_MAX);
    CHECK(json_int(&d, 2, &v));
    CHECK(v == INT64_MIN);
    CHECK(!json_int(&d, 3, &v));                              /* one above, one below the range */
    CHECK(!json_int(&d, 4, &v));
    CHECK(!json_int(&d, 5, &v));                              /* a fraction, an exponent */
    CHECK(!json_int(&d, 6, &v));
    CHECK(json_int(&d, 7, &v));
    CHECK_EQ(v, 0);
    CHECK(json_int(&d, 8, &v));
    CHECK_EQ(v, 0);
    CHECK(!json_int(&d, 9, &v));                              /* not a number */
    CHECK(!json_int(&d, 10, &v));
    CHECK(json_is(&d, 9, JSON_TRUE));
}

int main(void)
{
    accepted_and_refused();
    limits();
    lookups();
    strings();
    integers();
    return T_DONE();
}
