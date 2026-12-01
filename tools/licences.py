#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The licence files of titer and the checks that hold them together (docs/DEVELOPER.md, "Licence").

Writes, from LICENSE (titer's licence) and THIRD-PARTY-NOTICES (the third-party components and their licence
texts):
  src/licences.c     the two texts as C strings, printed by "titer --licences"
  debian/copyright   the machine-readable copyright file of the Debian packages
check() (run by tests/doccheck.py) reports:
  - either generated file stale;
  - a source file of titer's own without the two header lines
      SPDX-License-Identifier: AGPL-3.0-only
      Copyright (c) 2026 Arthur Tumanyan
    within its first five lines (code, scripts, build and package files, manual pages);
  - any other SPDX licence identifier.
The files checked are those git tracks when the tree is the top of a checkout, else (an unpacked release) every
file of the tree but build outputs.
usage: tools/licences.py [--check]     (--check: report and exit 1 on a problem; without: write the two files)
"""
import os, re, subprocess, sys

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPDX_ID = "AGPL-3.0-only"
COPYRIGHT = "Copyright (c) 2026 Arthur Tumanyan"
C_OUT = os.path.join(root, "src", "licences.c")
DEB_OUT = os.path.join(root, "debian", "copyright")
CODE_SUFFIX = (".c", ".h", ".py", ".sh", ".spec", ".1", ".5", ".8", ".init", ".initd",
               ".Dockerfile", ".postinst", ".postrm", ".prerm", ".preinst")
CODE_NAMES = {"Makefile", "APKBUILD", "Dockerfile"}
# test inputs taken as they are
NOT_CHECKED = ("tests/golden/",)
WORD_EXEMPT = {"LICENSE", "THIRD-PARTY-NOTICES", "debian/copyright", "src/licences.c", "tools/licences.py"}

def _read(rel):
    with open(os.path.join(root, rel), encoding="utf-8") as f:
        return f.read()


# ---- src/licences.c ---------------------------------------------------------------------------------------
def _c_escape(line):
    esc = []
    for ch in line:
        if ch in "\\\"":
            esc.append("\\" + ch)
        elif ch == "?":
            esc.append("\\?")                        # no trigraph under -std=c11
        elif " " <= ch <= "~":
            esc.append(ch)
        elif ch == "\t":
            esc.append("\\t")
        else:                                          # UTF-8 as octal escapes
            esc.extend("\\%03o" % b for b in ch.encode("utf-8"))
    return "".join(esc)


def _c_parts(text, limit=4000):
    """text as C string literals of at most limit bytes each (C99 guarantees 4095), cut at line ends: a few
    arrays instead of one pointer per line, which a position-independent binary relocates one by one"""
    parts, cur, size = [], [], 0
    for line in text.splitlines(keepends=True):
        n = len(line.encode("utf-8"))
        if n > limit:
            raise SystemExit("licences.py: a line of LICENSE or THIRD-PARTY-NOTICES is longer than %d bytes" % limit)
        if cur and size + n > limit:
            parts.append(cur)
            cur, size = [], 0
        cur.append('    "' + _c_escape(line.rstrip("\n")) + ('\\n"' if line.endswith("\n") else '"'))
        size += n
    if cur:
        parts.append(cur)
    return parts


def generate_c():
    text = _read("LICENSE") + "\n" + _read("THIRD-PARTY-NOTICES")
    parts = _c_parts(text)
    out = ["/* SPDX-License-Identifier: " + SPDX_ID, " * " + COPYRIGHT,
           " * Written by tools/licences.py from LICENSE and THIRD-PARTY-NOTICES; not edited by hand. */",
           "#include <stdio.h>", "", '#include "licences.h"', ""]
    for i, lines in enumerate(parts):
        out += [f"static const char part{i}[] ="] + lines[:-1] + [lines[-1] + ";"]
    out += ["", "static const char *const parts[] = { " + ", ".join(f"part{i}" for i in range(len(parts))) + " };", "",
            "int licences_print(FILE *f)",
            "{",
            "    for (size_t i = 0; i < sizeof parts / sizeof *parts; i++)",
            "        if (fputs(parts[i], f) == EOF)",
            "            return -1;",
            "    return fflush(f) == EOF ? -1 : 0;",
            "}", ""]
    return "\n".join(out)


# ---- debian/copyright -------------------------------------------------------------------------------------
def _dep5_text(text):
    """text as the continuation lines of a field: each line indented by one space, an empty line as ' .'"""
    return "\n".join(" " + l if l.strip() else " ." for l in text.rstrip("\n").split("\n"))


def generate_deb():
    out = ["Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/",
           "Upstream-Name: titer",
           "Upstream-Contact: Arthur Tumanyan <arthurtumanyan@gmail.com>",
           "",
           "Files: *",
           "Copyright: 2026 Arthur Tumanyan",
           "License: " + SPDX_ID,
           "Comment: The third-party components of the programs (the JA4 specification, the SipHash reference",
           " implementation, musl libc) and their licence texts are listed in",
           " /usr/share/doc/titer/THIRD-PARTY-NOTICES (titer-doc: /usr/share/doc/titer-doc/THIRD-PARTY-NOTICES),",
           " also printed by \"titer --licences\".",
           ""]
    out += ["License: " + SPDX_ID, _dep5_text(_read("LICENSE")), ""]
    return "\n".join(out)


# ---- checks -----------------------------------------------------------------------------------------------
# build outputs of an unpacked tree (the package builds' staging directories among them)
_BUILT = re.compile(r"^(build|titer|access\.log|debian/(titer(-[a-z]+)?|tmp|\.debhelper|files|debhelper-build-stamp|"
                    r"[a-z-]+\.substvars|[a-z-]+\.debhelper\.log)|.*/__pycache__|.*\.pyc)(/|$)")


def _tracked():
    """the files the checks read: those git tracks when the tree is the top of a checkout; else (an unpacked
    release, a tree inside another repository) every file of the tree but build outputs"""
    r = subprocess.run(["git", "rev-parse", "--show-toplevel"], cwd=root, capture_output=True, text=True)
    if r.returncode == 0 and os.path.realpath(r.stdout.strip()) == os.path.realpath(root):
        r = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, text=True)
        if r.returncode == 0:
            return [f for f in r.stdout.split("\0") if f]
    out = []
    for d, dirs, files in os.walk(root):
        rel = os.path.relpath(d, root)
        rel = "" if rel == "." else rel + "/"
        dirs[:] = sorted(x for x in dirs if x != ".git" and not _BUILT.match(rel + x))
        out += [rel + f for f in sorted(files) if not _BUILT.match(rel + f)]
    return out


def is_own_code(rel, head):
    if rel.startswith(NOT_CHECKED):
        return False
    base = os.path.basename(rel)
    if base in CODE_NAMES or rel == "debian/rules" or base.endswith(CODE_SUFFIX):
        return True
    if rel.startswith("packaging/alpine/") and re.search(r"\.(pre|post)-[a-z]+$", base):
        return True
    return head.startswith("#!")


def header_ok(text):
    lines = text.split("\n")[:6]
    for i, l in enumerate(lines[:5]):
        if l.rstrip().endswith("SPDX-License-Identifier: " + SPDX_ID):
            return i + 1 < len(lines) and lines[i + 1].rstrip().rstrip("*/").rstrip().endswith(COPYRIGHT)
    return False


def check(files=None):
    missing = [f for f in ("LICENSE", "THIRD-PARTY-NOTICES") if not os.path.isfile(os.path.join(root, f))]
    if missing:
        return [f"{f}: missing (titer's licence and the third-party notices)" for f in missing]
    errs = []
    for path, gen in ((C_OUT, generate_c), (DEB_OUT, generate_deb)):
        have = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
        if have != gen():
            errs.append(f"{os.path.relpath(path, root)} is stale: tools/licences.py makes it from LICENSE and "
                        "THIRD-PARTY-NOTICES")
    files = _tracked() if files is None else files
    spdx_other = re.compile(r"SPDX-License-Identifier: *(?!" + re.escape(SPDX_ID) + r"\b)(\S+)")
    for rel in files:
        p = os.path.join(root, rel)
        if os.path.islink(p) or not os.path.isfile(p):
            continue
        try:
            text = open(p, encoding="utf-8").read()
        except UnicodeDecodeError:
            continue
        if is_own_code(rel, text[:2]) and not header_ok(text):
            errs.append(f"{rel}: no 'SPDX-License-Identifier: {SPDX_ID}' line followed by '{COPYRIGHT}' "
                        "in its first lines")
        if rel in WORD_EXEMPT:
            continue
        for m in spdx_other.finditer(text):
            if "\"" in m.group(1) or "{" in m.group(1):     # a generator writing the identifier
                continue
            errs.append(f"{rel}:{text.count(chr(10), 0, m.start()) + 1}: SPDX identifier {m.group(1)} "
                        f"(titer's files carry {SPDX_ID})")
    return errs


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        errs = check()
        for e in errs:
            print(e, file=sys.stderr)
        sys.exit(1 if errs else 0)
    if sys.argv[1:]:
        sys.exit(__doc__.rsplit("usage: ", 1)[1].strip())
    with open(C_OUT, "w", encoding="utf-8") as f:
        f.write(generate_c())
    with open(DEB_OUT, "w", encoding="utf-8") as f:
        f.write(generate_deb())
