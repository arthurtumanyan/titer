#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""One paragraph per line in the Markdown files of the tree (every *.md outside build outputs and src/vendor).

A paragraph, and the text of a list item or of a quote, is written on one line: a line that continues the text of
the line before it (no blank line between them, and no start of another block: a heading, a list item, a table row,
a fence, a rule, an HTML block or comment) is a problem. A change of a sentence then changes one line, whatever the
length of the words around it.
Not read: fenced blocks, tables, front matter, HTML blocks, HTML comments over several lines, text indented as
code. A hard line break (two spaces or a backslash at the end of a line) is no problem.
check() gives the problems (tests/doccheck.py runs it); joined(text) is the text with those lines joined.
usage: tests/para_check.py [FILE...]           exit status 1 with problems, one per line
       tests/para_check.py --join [FILE...]    the files written with their paragraphs joined (default: every file)
"""
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "build", "graphify-out", "node_modules", "__pycache__", "vendor"}
# working notes, not documents: plans, stage specifications and decision records
SKIP_PATHS = {os.path.join("docs", "plans")}
FENCE = re.compile(r"^ *(`{3,}|~{3,})")
ITEM = re.compile(r"^ *(?:[-*+]|\d{1,9}[.)]) +(?=\S)")
HEADING = re.compile(r"^ {0,3}#{1,6}(?: |$)")
RULE = re.compile(r"^ {0,3}([-*_])(?: *\1){2,} *$")
HTML = re.compile(r"^ *<(?!!--)[A-Za-z/!?]")
QUOTE = re.compile(r"^ {0,3}> ?")


def wanted(prev, line):
    """a break inside a paragraph that is meant: a hard line break"""
    return prev.endswith(("  ", "\\"))


def breaks(lines):
    """[(index, quoted)] of the lines that continue the text of the line before them; quoted: both are lines of
    one quote (the continuation carries the quote's ">")"""
    out = []
    text = quote = inlist = False       # the line before can be continued; it is a quote's; a list is open
    fence = None                        # the opener of the fenced block that is open
    comment = html = table = False      # inside an HTML comment over several lines, an HTML block, a table
    front = bool(lines) and lines[0].strip() == "---"
    for i, l in enumerate(lines):
        s = l.strip()
        if front:
            front = not (i > 0 and s == "---")
            continue
        if fence:
            m = FENCE.match(l)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and s == m.group(1):
                fence = None
            continue
        if comment:
            comment = "-->" not in l
            continue
        if not s:
            text = html = table = False
            continue
        if html:
            continue
        m = FENCE.match(l)
        if m:
            fence, text = m.group(1), False
            continue
        if s.startswith("<!--") and (s.endswith("-->") and s.count("<!--") == 1 or "-->" not in s):
            comment, text = "-->" not in s, False       # a comment of its own line, or one that goes on
            continue
        if HEADING.match(l) or RULE.match(l) or s.startswith("|"):
            text, table = False, s.startswith("|")
            continue
        if table:                                       # a line right after a table's rows is a row of it
            continue
        if HTML.match(l) and not text:
            html = True
            continue
        if ITEM.match(l):
            text, quote, inlist = True, False, True
            continue
        if QUOTE.match(l) and (quote or not text):
            if text and QUOTE.sub("", l, 1).strip():
                out.append((i, True))
            text, quote = bool(QUOTE.sub("", l, 1).strip()), True      # (an empty line of the quote ends its paragraph)
            continue
        if not text:
            indent = len(l) - len(l.lstrip(" "))
            if indent >= 4 and not inlist:              # indented code
                continue
            if indent == 0:
                inlist = False
            text, quote = True, False
        else:
            out.append((i, False))
        if l.rstrip().count("<!--") > l.count("-->"):   # a comment begun after text goes on below
            comment, text = True, False
    return out


def joined(text):
    """text with every line that continues a paragraph joined to the line before it by one space (a quote's
    continuation without its ">")"""
    lines = text.split("\n")
    todo = {i: q for i, q in breaks(lines) if not wanted(lines[i - 1], lines[i])}
    out = []
    for i, l in enumerate(lines):
        if i in todo:
            if todo[i]:
                l = QUOTE.sub("", l, 1)
            out[-1] = out[-1].rstrip() + " " + l.strip()
        else:
            out.append(l)
    return "\n".join(out)


def problems(text, name):
    lines = text.split("\n")
    return [f"{name}:{i + 1}: the line continues the paragraph of the line before it (one paragraph, one line)"
            for i, _ in breaks(lines) if not wanted(lines[i - 1], lines[i])]


def documents(root=ROOT):
    found = []
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and os.path.relpath(os.path.join(d, x), root) not in SKIP_PATHS)
        found += [os.path.join(d, f) for f in sorted(files) if f.endswith(".md")]
    return found


def check(files=None, root=ROOT):
    errs = []
    for f in documents(root) if files is None else files:
        with open(f, encoding="utf-8") as fd:
            errs += problems(fd.read(), os.path.relpath(f, root))
    return errs


if __name__ == "__main__":
    if sys.argv[1:2] == ["--join"]:
        for f in sys.argv[2:] or documents():
            with open(f, encoding="utf-8") as fd:
                old = fd.read()
            if joined(old) != old:
                with open(f, "w", encoding="utf-8") as fd:
                    fd.write(joined(old))
                print("para_check: joined " + os.path.relpath(f, ROOT))
        sys.exit(0)
    found = check(sys.argv[1:] or None)
    for e in found:
        print("para_check: " + e)
    sys.exit(1 if found else 0)
