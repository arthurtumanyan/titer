#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The synopses of the documents held to the parser of a built titer.

- Rule words: every item head of the subsections of RULES in man/titer.conf.5 (an item inside a nested list is
  the explanation of a value and is left out), and every table row of README.md, docs/*.md and docs/handbook/*.md
  whose first cell is one code span with alternatives ("deny [close\\|reset\\|alert]") and whose first word is a
  rule word. A rule is written for each: the head's words, a sample value for each placeholder (SAMPLES), one
  alternative of each group; once as conditions ("... -> allow"), once as actions ("* -> ..."), once as actions
  after an upstream list. `titer -t` reads it. A head whose first word the parser knows neither as a condition nor
  as an action is a problem; so is an alternative that every form refuses with "unknown ..." or "expected ...".
  A word of a build feature this binary lacks ("built without") counts as known: its alternatives are checked
  with a binary that has the feature.
- Commands: every subcommand a line of `titer -h` names ("titer ctl ...", "titer system ...") answers `--help`
  with exit status 0, or says that this binary was built without it.
usage: tests/synopsis_check.py TITER [ROOT]      (ROOT: the tree whose documents are read; default this one)
Exit status 0: no problem; 1: problems, one per line; 2: usage.
"""
import glob, os, re, shlex, subprocess, sys, tempfile

SAMPLES = {"IP": "192.0.2.1", "RATE": "1mbit", "N": "1", "NAME": "x", "PATTERN": "a.example", "CIDR": "192.0.2.0/24",
           "PROTOCOL": "h2", "IFNAME": "lo", "URL": "socks5://192.0.2.1:1080", "DAYS": "mon", "HH:MM-HH:MM": "08:00-09:00",
           "HOST:PORT": "192.0.2.1:443"}
LITERAL = re.compile(r"[a-z0-9][a-z0-9_.-]*")
REFUSED = re.compile(r"\bunknown\b|\bexpected\b")


def man_heads(text):
    """(line number, head as plain text) of the items of the RULES subsections, nested lists left out"""
    out, section, sub, depth, lines = [], None, None, 0, text.split("\n")
    for i, l in enumerate(lines):
        if l.startswith(".SH"):
            section, sub, depth = l[3:].strip().strip('"'), None, 0
        elif l.startswith(".SS"):
            sub, depth = l[3:].strip().strip('"'), 0
        elif l.startswith(".RS"):
            depth += 1
        elif l.startswith(".RE"):
            depth = max(0, depth - 1)
        elif l == ".TP" and section == "RULES" and sub and depth == 0:
            j = i + 1
            while j < len(lines) and lines[j].startswith('.\\"'):
                j += 1
            m = re.match(r"\.(B|BR|BI|RB|IB|I|IR|RI)\s+(.*)$", lines[j]) if j < len(lines) else None
            if not m:
                continue
            try:
                args = shlex.split(m.group(2)) if len(m.group(1)) == 2 else [m.group(2).strip('"')]
            except ValueError:
                args = [m.group(2)]
            out.append((j + 1, re.sub(r"\\f[BIRP]|\\", "", "".join(args) if len(m.group(1)) == 2 else " ".join(args))))
    return out


def table_heads(text):
    """(line number, synopsis) of the table rows whose first cell is one code span with alternatives"""
    out = []
    for n, l in enumerate(text.split("\n"), 1):
        m = re.match(r"\| `([^`]*\\\|[^`]*)` \|", l)
        if m:
            out.append((n, m.group(1).replace("\\|", "|")))
    return out


def parse(head):
    """(the keywords, the tokens after them): a token is a list of alternatives, each a literal or a sample"""
    head = re.sub(r"\[\s*@\s*WEIGHT\s*\]|\[,\s*\.\.\.\s*\]", "", head).replace("[", " ").replace("]", " ")
    m = re.match(r"\s*((?:[a-z_0-9.]+,\s+)*[a-z_0-9.]+)\s*(.*)$", head)
    if not m:
        return None, None
    return [w.strip() for w in m.group(1).split(",")], [t.split("|") for t in m.group(2).split()]


def value(alt):
    return alt if LITERAL.fullmatch(alt) else SAMPLES.get(alt)


class Parser:
    def __init__(self, titer):
        self.titer, self.dir, self.seen = titer, tempfile.mkdtemp(prefix="titer-synopsis-"), {}
        with open(os.path.join(self.dir, "titer.conf"), "w") as f:
            f.write("listen 127.0.0.1:3910 proxy\nrules %s\n" % os.path.join(self.dir, "rules"))

    def answer(self, rule):
        """None when titer -t takes the rule, else what it says"""
        if rule not in self.seen:
            with open(os.path.join(self.dir, "rules"), "w") as f:
                f.write(rule + "\n")
            r = subprocess.run([self.titer, "-t", "-c", os.path.join(self.dir, "titer.conf")], capture_output=True,
                               text=True, timeout=30)
            said = (r.stderr.strip().splitlines() or [r.stdout.strip() or "exit %d" % r.returncode])[-1]
            self.seen[rule] = None if r.returncode == 0 else re.sub(r"^.*?rules:1: ", "", said)
        return self.seen[rule]

    def forms(self, text):
        return [self.answer(f % text) for f in ("%s -> allow", "* -> %s", "* -> upstream 192.0.2.1:443,192.0.2.2:443 %s")]

    def close(self):
        for f in os.listdir(self.dir):
            os.unlink(os.path.join(self.dir, f))
        os.rmdir(self.dir)


def rule_problems(p, where, head, must_know):
    words, tokens = parse(head)
    if not words:
        return ["%s: '%s': no rule word at its start" % (where, head)] if must_know else []
    errs = []
    for w in words:
        base = [value(t[0]) or "x" for t in tokens]
        said = p.forms(" ".join([w] + base))
        if said[0] == "unknown match condition '%s'" % w and said[1] == "unknown action '%s'" % w:
            if must_know:
                errs.append("%s: '%s': the parser of this titer knows no rule word '%s'" % (where, head, w))
            continue                                    # a table row that is no rule synopsis
        for k, t in enumerate(tokens):
            if len(t) < 2:
                continue
            for alt in t:
                v = value(alt)
                if v is None:
                    errs.append("%s: '%s': no sample value for the placeholder %s (tests/synopsis_check.py SAMPLES)"
                                % (where, head, alt))
                    continue
                said = p.forms(" ".join([w] + base[:k] + [v] + base[k + 1:]))
                if all(s is not None and "built without" not in s and REFUSED.search(s) for s in said):
                    why = next((s for s in said if "'%s'" % alt in s or "expected" in s), said[1])
                    errs.append("%s: '%s': this titer refuses '%s': %s" % (where, head, alt, why))
    return errs


def help_problems(titer):
    r = subprocess.run([titer, "-h"], capture_output=True, text=True, timeout=30)
    errs = [] if r.returncode == 0 else ["%s -h: exit status %d" % (titer, r.returncode)]
    subs = []
    for l in r.stdout.splitlines():
        m = re.match(r"\s*(?:usage:\s+)?(\S+)\s+([a-z][a-z0-9-]*)(?:\s|$)", l)
        if m and m.group(1) == titer and m.group(2) not in subs:
            subs.append(m.group(2))
    for s in subs:
        h = subprocess.run([titer, s, "--help"], capture_output=True, text=True, timeout=30)
        if h.returncode != 0 and "built without" not in h.stderr + h.stdout:
            errs.append("titer %s --help: exit status %d (titer -h names the command)" % (s, h.returncode))
    return errs, subs


def check(titer, root):
    errs, n, p = [], 0, Parser(titer)
    try:
        man = os.path.join(root, "man", "titer.conf.5")
        for line, head in man_heads(open(man, encoding="utf-8").read()) if os.path.exists(man) else []:
            n += 1
            errs += rule_problems(p, "man/titer.conf.5:%d" % line, head, True)
        docs = [os.path.join(root, "README.md")] + sorted(glob.glob(os.path.join(root, "docs", "*.md"))) + \
            sorted(glob.glob(os.path.join(root, "docs", "handbook", "*.md")))
        for d in docs:
            if not os.path.exists(d):
                continue
            for line, head in table_heads(open(d, encoding="utf-8").read()):
                n += 1
                errs += rule_problems(p, "%s:%d" % (os.path.relpath(d, root), line), head, False)
    finally:
        p.close()
    herrs, subs = help_problems(titer)
    return errs + herrs, n, subs


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit(2 if not print(__doc__.split("usage: ")[1].split("\n")[0], file=sys.stderr) else 2)
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    errs, n, subs = check(sys.argv[1], sys.argv[2] if len(sys.argv) == 3 else here)
    for e in errs:
        print("synopsis_check: " + e)
    print("synopsis_check: %d synopses read by titer -t, %d commands of titer -h asked for --help (%s), %d problems"
          % (n, len(subs), ", ".join(subs), len(errs)))
    sys.exit(1 if errs else 0)
