#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""tests/lists_check.py, tests/para_check.py, tests/table_check.py and tests/synopsis_check.py held to planted faults.

lists_check: a numbered list with a gap, one that starts at 2, a list that goes on after text, a nested list, a
count in words before a table and before a list that is wrong, right, a bound or a known thing; text in a fenced
block and in an HTML comment is not read; the documents of this tree have no problem.
para_check: a paragraph, a list item, a paragraph of an item and a quote broken over lines; front matter, fenced
blocks, tables, comments, HTML blocks, hard breaks and indented code are not read; a block that starts after text;
joined() writes the planted document with whole paragraphs; the documents of this tree have one paragraph per line.
table_check: a pipe inside a code span, a cell more and a cell fewer than the header, rows after a blank line inside a
table, a delimiter row of another width; escaped pipes, rows without outer pipes, fenced blocks and a second table
pass; every table of this tree is as wide as its header.
synopsis_check (with a titer binary): a tree whose manual page and whose table name an alternative the parser
refuses and a rule word it does not have; the right synopsis passes; a program whose -h names a command that
refuses --help; this tree and its titer pass (`titer system --help` among them).
usage: tests/test_doc_checks.py [TITER]         (without TITER the checks of synopsis_check are left out)
proves: F-DOC-SYNOPSIS
"""
import os, shutil, stat, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import lists_check, para_check, synopsis_check, table_check  # noqa: E402

passed, fails = 0, []


def check(what, ok, detail=""):
    global passed
    if ok:
        passed += 1
    else:
        fails.append(what)
        print(f"FAIL {what} {detail}")


tmp = tempfile.mkdtemp(prefix="titer-doc-checks-")
try:
    def problems(text):
        f = os.path.join(tmp, "a.md")
        open(f, "w").write(text)
        return lists_check.check([f], root=tmp)

    p = problems("1. a\n2. b\n4. c\n5. d\n")
    check("a gap in a numbered list", len(p) == 1 and "a.md:3: item 4 of a numbered list follows item 2" in p[0], p)
    p = problems("Text.\n\n2. a\n3. b\n")
    check("a list that starts at 2", len(p) == 1 and "a.md:3: a numbered list starts with 2" in p[0], p)
    check("a list that goes on after text and a block", problems("1. a\n2. b\n\nText.\n\n```\n9. x\n```\n\n3. c\n") == [])
    check("a nested list, an item of several lines", problems("1. a\n   more\n   1. x\n   2. y\n2. b\n") == [])
    p = problems("1. a\n   1. x\n   3. y\n2. b\n")
    check("a gap in a nested list", len(p) == 1 and "a.md:3: item 3" in p[0], p)
    check("a new section starts a new list", problems("1. a\n2. b\n\n## Next\n\n1. c\n") == [])
    p = problems("1. a\n2. b\n\n## Next\n\n3. c\n")
    check("a list of a new section that starts at 3", len(p) == 1 and "starts with 3" in p[0], p)
    table = "| a | b |\n|---|---|\n| 1 | x |\n| 2 | y |\n"
    p = problems("Three commands answer most questions first:\n\n" + table)
    check("a count before a table that has fewer rows", len(p) == 1 and "'Three' stands before a table of 2 rows" in p[0], p)
    check("the right count before a table", problems("Two commands answer most questions first:\n\n" + table) == [])
    p = problems("The rules change without a restart, in five\nways:\n\n" + table)
    check("a count in the last clause, over a line break", len(p) == 1 and "'five' stands before a table of 2 rows" in p[0], p)
    p = problems("Three steps:\n\n- a\n  more\n- b\n\nText.\n")
    check("a count before a list that has fewer items", len(p) == 1 and "'Three' stands before a list of 2 items" in p[0], p)
    check("the right count before a list", problems("Two steps:\n\n1. a\n2. b\n") == [])
    check("a bound and a known thing are no count",
          problems("It names where they go, up to four sinks at once:\n\n- a\n\nWhere each format puts the two files:\n\n" + table) == [])
    check("a number earlier in the sentence is no count",
          problems("The target builds four binaries (a, b), and runs:\n\n- a\n") == [])
    check("a fenced block and an HTML comment are not read",
          problems("```\n1. a\n3. b\n```\n\n<!-- Three rows:\n\n| a |\n-->\n\nText: <!-- five ways: -->\n\n" + table) == [])
    p = lists_check.check()
    check("the documents of this tree: no gap, no wrong count", p == [], p[:3])

    def broken(text):
        f = os.path.join(tmp, "p.md")
        open(f, "w").write(text)
        return para_check.check([f], root=tmp)

    p = broken("# Title\n\nA paragraph that goes\non below.\n\nOne line.\n")
    check("a paragraph broken over two lines", len(p) == 1 and "p.md:4: the line continues the paragraph" in p[0], p)
    p = broken("- an item\n  that goes on\n- the next\n\n  Its second paragraph\n  goes on too.\n")
    check("a list item and a paragraph of an item broken over lines",
          len(p) == 2 and "p.md:2: " in p[0] and "p.md:6: " in p[1], p)
    p = broken("Text.\n\n> a quote\n> that goes on\n>\n> its second paragraph\n")
    check("a quote broken over two lines", len(p) == 1 and "p.md:4: " in p[0], p)
    check("front matter, a fenced block, a table, a comment, an HTML block, a hard break, indented code are not read",
          broken("---\ntitle: x\nkind: y\n---\n\nText.\n```\na\nb\n```\n| a | b |\n|---|---|\n| 1 | 2 |\n\n<!-- a\nb\nc -->\n\n"
                 "<div>\na\nb\n</div>\n\nA line  \nbroken on purpose.\n\n    code\n    code\n") == [])
    check("a heading, an item and a rule after text start blocks of their own",
          broken("Text\n# Head\nText\n- item\n- item\n1. one\n2. two\n***\nText\n") == [])
    p = broken("~~~\nText\n```\nstill the block\n~~~\nA paragraph\nbroken.\n")
    check("a fence ends at its own closer only", len(p) == 1 and "p.md:7: " in p[0], p)
    src = "# T\n\nA paragraph\nof three\nlines.\n\n- item\n  more\n  - nested\n    more\n\n> quote\n> more\n\n```\na\nb\n```\n| a |\n|---|\n| 1 |\nrow\nrow\n"
    want = "# T\n\nA paragraph of three lines.\n\n- item more\n  - nested more\n\n> quote more\n\n```\na\nb\n```\n| a |\n|---|\n| 1 |\nrow\nrow\n"
    got = para_check.joined(src)
    check("joined: paragraphs, items and quotes on one line, a block and the rows after a table as they are",
          got == want and para_check.joined(got) == got and broken(got) == [] and len(broken(src)) == 5, got)
    p = para_check.check()
    check("the documents of this tree: one paragraph, one line", p == [], p[:3])

    def cells(text):
        f = os.path.join(tmp, "t.md")
        open(f, "w").write(text)
        return table_check.check([f], root=tmp)

    head = "| a | b | c |\n|---|:---:|---|\n"
    p = cells(head + "| `proto tls|http` | x | y |\n| 1 | 2 | 3 |\n")
    check("a pipe inside a code span splits the cell", len(p) == 1 and "t.md:3: the table row has 4 cells, its header 3" in p[0], p)
    p = cells(head + "| check | `ls -ld /etc/titer` | the fix | one cell more |\n")
    check("a row with a cell more than the header", len(p) == 1 and "t.md:3: the table row has 4 cells" in p[0], p)
    p = cells(head + "| a | b |\n")
    check("a row with a cell fewer than the header", len(p) == 1 and "t.md:3: the table row has 2 cells" in p[0], p)
    p = cells(head + "| 1 | 2 | 3 |\n\n| 4 | 5 | 6 |\n| 7 | 8 | 9 |\n")
    check("rows after a blank line inside a table", len(p) == 1 and "t.md:5: a table row without a header" in p[0], p)
    p = cells("| a | b |\n|---|---|---|\n")
    check("a delimiter row of another width than the header", len(p) == 1 and "the delimiter row has 3 cells" in p[0], p)
    check("escaped pipes, rows without outer pipes, a fenced block, text after a table and a second table",
          cells(head + "| `tls\\|http` | x \\| y | z |\nd | e | f\n\nText | with a pipe.\n\n```\n| a |\n| b | c |\n```\n\n"
                "| k | v |\n|---|---|\n| 1 | 2 |\n") == [])
    p = table_check.check()
    check("the documents of this tree: every row as wide as its header", p == [], p[:3])

    if len(sys.argv) > 1:
        titer = sys.argv[1]
        tree = os.path.join(tmp, "tree")
        os.makedirs(os.path.join(tree, "man"))
        os.makedirs(os.path.join(tree, "docs", "handbook"))
        md = os.path.join("docs", "handbook", "11-rules.md")

        def synopsis(man, table=""):
            open(os.path.join(tree, "man", "titer.conf.5"), "w").write(".SH RULES\n.SS Actions\n" + man + ".SH FILES\n")
            open(os.path.join(tree, md), "w").write(table)
            return synopsis_check.check(titer, tree)

        errs, n, _ = synopsis('.TP\n.BR deny " [close|reset|alert]"\nText.\n.TP\n.BI ratelimit " RATE" " [per conn|client|rule]"\n',
                              "| `deny [close\\|reset\\|alert]` | refused |\n| `titerctl top [hosts\\|clients]` | no rule |\n")
        check("the right synopses pass (a table row that is no rule left alone)", errs == [] and n == 4, errs)
        errs, _, _ = synopsis('.TP\n.BR deny " [close|reset|alert|sideways]"\nText.\n')
        check("an alternative of the manual page the parser refuses",
              len(errs) == 1 and errs[0].startswith("man/titer.conf.5:4: ") and "refuses 'sideways': unknown action 'sideways'" in errs[0], errs)
        errs, _, _ = synopsis('.TP\n.B allow\n', "| `deny [close\\|reset\\|sideways]` | refused |\n")
        check("an alternative of a handbook table the parser refuses",
              len(errs) == 1 and errs[0].startswith(md + ":1: ") and "refuses 'sideways'" in errs[0], errs)
        errs, _, _ = synopsis('.TP\n.BI frobnicate " NAME"\n.TP\n.B allow\n.RS\n.TP\n.B nested\nA value.\n.RE\n')
        check("a rule word of the manual page the parser does not have (an item of a nested list left out)",
              len(errs) == 1 and "knows no rule word 'frobnicate'" in errs[0], errs)
        errs, _, _ = synopsis('.TP\n.BR proto " tls|http|carrier" [, ...]\n')
        check("a condition's value the parser refuses",
              len(errs) == 1 and "refuses 'carrier': proto 'carrier': expected tls, http, quic or udp" in errs[0], errs)
        fake = os.path.join(tmp, "fake")
        open(fake, "w").write('#!/bin/sh\ncase "$1 $2" in\n"-h ") echo "usage: $0 [-t]"; echo "       $0 good [OPTIONS]"; '
                              'echo "       $0 bad show|apply";;\n"good --help") echo usage;;\n*) echo usage >&2; exit 2;;\nesac\n')
        os.chmod(fake, os.stat(fake).st_mode | stat.S_IXUSR)
        errs, subs = synopsis_check.help_problems(fake)
        check("a command of -h that refuses --help", subs == ["good", "bad"] and errs == ["titer bad --help: exit status 2 (titer -h names the command)"], (errs, subs))
        errs, n, subs = synopsis_check.check(titer, ROOT)
        check("this tree and its titer: every synopsis taken, every command of -h answers --help",
              errs == [] and n > 20 and "system" in subs and "ctl" in subs, errs[:3])
finally:
    shutil.rmtree(tmp)
print(f"test_doc_checks: {passed} passed, {len(fails)} failed")
sys.exit(1 if fails else 0)
