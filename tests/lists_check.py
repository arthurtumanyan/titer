#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Numbered lists and stated counts of the Markdown documents (README.md, docs/*.md, docs/handbook/*.md).

- A numbered list runs without a gap: its first item is 1 (or the number after the last item of the list before it
  in the same section, when text stands between them), and every further item is the one before plus one.
- A count stated in words before a table or a list is the count of what follows: when the sentence that ends in a
  colon right before a table or a list starts with a number word (two to twelve: "Three commands answer most
  questions first:") or holds one in its last clause ("..., in five ways:"), the table has that many rows, the
  list that many items. A number that names something known or a bound ("the two files", "up to four sinks") is
  no count of what follows.
Text inside fenced blocks and HTML comments is not read.
check() gives the problems (tests/doccheck.py runs it).
usage: tests/lists_check.py [FILE...]      (exit status 1 with problems, one per line)
"""
import glob, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORDS = {w: n for n, w in enumerate("two three four five six seven eight nine ten eleven twelve".split(), 2)}
WORD = re.compile(r"\b(%s)\b" % "|".join(WORDS), re.I)
NO_COUNT = re.compile(r"\b(the|these|those|its|their|both|all|every|each|of|up to|at most|at least|or|to|and)\s+$", re.I)
ITEM = re.compile(r"^( *)(\d+)\. +\S")
BULLET = re.compile(r"^( *)[-*+] +\S")


def visible(text):
    """the lines of text, those of fenced blocks and of HTML comments emptied (the line numbers stay)"""
    out, fence, comment = [], False, False
    for l in text.split("\n"):
        if comment:
            if "-->" in l:
                comment = False
            out.append("")
            continue
        if l.lstrip().startswith(("```", "~~~")):
            fence = not fence
            out.append("```")                      # a block: ends a paragraph, is no row and no item
            continue
        if fence:
            out.append("")
            continue
        l = re.sub(r"<!--.*?-->", "", l)
        if "<!--" in l:
            comment = True
            l = l[:l.index("<!--")]
        out.append(l.rstrip())
    return out


def numbered(lines, name):
    errs = []
    open_lists = {}                 # indentation -> the number of its last item
    ended = {}                      # indentation -> the last number of the list that text ended, in this section
    for n, l in enumerate(lines, 1):
        if l.startswith("#"):
            open_lists, ended = {}, {}
            continue
        if not l.strip():
            continue
        m = ITEM.match(l)
        indent = len(l) - len(l.lstrip())
        for i in [i for i in open_lists if i > indent or (i == indent and not m)]:
            ended[i] = open_lists.pop(i)        # a line at or left of a list's marker that is no item ends it
        if not m:
            continue
        k, num = len(m.group(1)), int(m.group(2))
        if k in open_lists:
            if num != open_lists[k] + 1:
                errs.append("%s:%d: item %d of a numbered list follows item %d" % (name, n, num, open_lists[k]))
        elif num != 1 and num != ended.get(k, 0) + 1:
            errs.append("%s:%d: a numbered list starts with %d%s" % (name, n, num, " after a list that ended with %d"
                        % ended[k] if k in ended else ""))
        open_lists[k] = num
    return errs


def block_after(lines, i):
    """what follows line index i after blank lines: ("table", rows), ("list", items) or None"""
    j = i + 1
    while j < len(lines) and not lines[j].strip():
        j += 1
    if j >= len(lines):
        return None
    if lines[j].startswith("|"):
        rows = 0
        while j < len(lines) and lines[j].startswith("|"):
            rows += 1
            j += 1
        return ("table", rows - 2) if rows >= 2 else None
    m = ITEM.match(lines[j]) or BULLET.match(lines[j])
    if not m:
        return None
    indent, items = len(m.group(1)), 0
    while j < len(lines):
        l = lines[j]
        if l.strip():
            k = len(l) - len(l.lstrip())
            if k < indent or (k == indent and not (ITEM.match(l) or BULLET.match(l))):
                break
            if k == indent:
                items += 1
        j += 1
    return ("list", items)


def counts(lines, name):
    errs = []
    for i, l in enumerate(lines):
        if not l.endswith(":") or l.startswith(("|", "#")):
            continue
        blk = block_after(lines, i)
        if not blk:
            continue
        j = i                                           # the paragraph that ends here, then its last sentence
        while j > 0 and lines[j - 1].strip() and not lines[j - 1].startswith(("|", "#", "```")):
            j -= 1
        para = " ".join(x.strip() for x in lines[j:i + 1])
        sentence = re.split(r"(?<=[.;!?])\s+(?=[A-Z`*\[(])", para)[-1]
        sentence = re.sub(r"`[^`]*`", "", sentence)
        first = WORD.match(sentence.lstrip("*_ "))
        last = [m for m in WORD.finditer(re.split(r"[,;()]", sentence.rstrip(":"))[-1])]
        last = [m for m in last if not NO_COUNT.search(m.string[:m.start()])]
        if first:
            found = [first.group(1)]
        elif len(last) == 1:
            found = [last[0].group(1)]
        else:
            continue
        want = WORDS[found[0].lower()]
        if blk[1] != want:
            errs.append("%s:%d: '%s' stands before a %s of %d %s" % (name, i + 1, found[0], blk[0], blk[1],
                        "rows" if blk[0] == "table" else "items"))
    return errs


def documents(root=ROOT):
    return [f for f in [os.path.join(root, "README.md")] + sorted(glob.glob(os.path.join(root, "docs", "*.md"))) +
            sorted(glob.glob(os.path.join(root, "docs", "handbook", "*.md"))) if os.path.isfile(f)]


def check(files=None, root=ROOT):
    errs = []
    for f in documents(root) if files is None else files:
        with open(f, encoding="utf-8") as fd:
            lines = visible(fd.read())
        name = os.path.relpath(f, root) if os.path.abspath(f).startswith(os.path.abspath(root) + os.sep) else f
        errs += numbered(lines, name) + counts(lines, name)
    return errs


if __name__ == "__main__":
    problems = check(sys.argv[1:] or None)
    for e in problems:
        print("lists_check: " + e)
    sys.exit(1 if problems else 0)
