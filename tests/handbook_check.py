#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The rules of the handbook (docs/HANDBOOK.md, docs/handbook/NN-*.md), run by tests/doccheck.py.

Structure: the index lists every chapter once, in order, by the title the chapter has, under the part its
`<!-- handbook: part P, kind K -->` line names; the `##` headings of a chapter are the fixed parts of its kind
(HEADINGS). Links: every link of the index and the chapters leads to a file that exists, and an anchor to a
heading of it (as Python-Markdown and as GitHub-style renderers make anchors); every image of
the documentation has alt text and exists.

Coverage: every directive, rule word, metric, titerctl command and limit is in the handbook's reference chapter
for its kind (REFERENCE_NAMES) and in at least one other chapter (in code: a block or a `code` span, as covers() says: a
directive at the start of a line or of a span with arguments, a titerctl command after `titerctl` or as a span of
its own, a rule word in a rule or at the start of a span of words, a metric as Prometheus shows or
queries it (/metrics output, PromQL, the first cell of a metric table: covers_metric()); a limit on a line that
also gives its value, in code or prose), unless docs/handbook/reference-only.txt lists it for the reference part
alone; every part of a chapter is written (no "Not written yet" placeholder); every task chapter of Part II has a
block run in the lab (`sh lab ...`). Every gap is a problem: the handbook covers everything titer has

Proof: no chapter of Parts I to IV (chapters 1 to 20) marks a statement as checked against documentation only (the
word "review", "not run", "documented to"); every line of those chapters that names a machine, a desktop or an
account the tests do not have (USER_ONLY: macOS, Windows, an AWS load balancer...) is
listed, by a piece of its exact words, in docs/handbook/coverage-user.txt with what proves it on the user's side,
and every entry there is still a piece of its chapter (user_coverage()).
"""
import glob, os, re, sys, unicodedata

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INDEX = "docs/HANDBOOK.md"
CHAPTERS = "docs/handbook"
REFONLY = "docs/handbook/reference-only.txt"
PLACEHOLDER = "*Not written yet"
HEADINGS = {
    "task": ["What it does and when to use it", "Diagram", "What is needed", "Files", "Client side", "Checks",
             "Logs and Grafana", "Troubleshooting", "Undo"],
    "overview": ["What it covers", "Diagram", "In detail", "Where to go next"],
    "index": ["How the index is used", "Symptoms"],
    "reference": ["What it lists", "How it is made", "Entries"],
}
KINDS = ("directive", "rule-word", "metric", "titerctl", "limit")
REFERENCE_NAMES = {"directive": "directives", "rule-word": "rule-grammar", "metric": "metrics-fields",
                   "titerctl": "tools", "limit": "glossary-limits"}
LAB_PARTS = ("II",)
BLOCK_RE = re.compile(r"^```([^\n]*)\n(.*?)^```[ \t]*$", re.M | re.S)


def reference():
    """{kind: the number of the reference chapter of its items}, found by the name of the chapter's file after its
    number (REFERENCE_NAMES): the public handbook numbers its chapters otherwise"""
    num = {os.path.basename(f)[3:-3]: int(os.path.basename(f)[:2]) for f in chapter_files()}
    return {k: num.get(v, 0) for k, v in REFERENCE_NAMES.items()}


def read(rel):
    return open(os.path.join(ROOT, rel), encoding="utf-8").read()


def slug_markdown(t):
    """Python-Markdown's toc slugify"""
    t = unicodedata.normalize("NFKD", t).encode("ascii", "ignore").decode()
    t = re.sub(r"[^\w\s-]", "", t).strip().lower()
    return re.sub(r"[-\s]+", "-", t)


def slug_forge(t):
    """the anchors of GitHub-style renderers"""
    t = t.strip().lower()
    t = re.sub(r"[^\w\- ]", "", t)
    return t.replace(" ", "-")


def heading_text(h):
    h = re.sub(r"`([^`]*)`", r"\1", h)
    return re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", h).strip()


def anchors(text):
    """the anchors of a Markdown text in both styles: (markdown, forge); repeated headings get -1, -2 ..."""
    out = []
    for slug in (slug_markdown, slug_forge):
        seen, got = {}, set()
        for m in re.finditer(r"^#{1,6} +(.+?) *#*$", strip_blocks(text), re.M):
            s = slug(heading_text(m.group(1)))
            n = seen.get(s, 0)
            seen[s] = n + 1
            got.add(s if n == 0 else f"{s}_{n}" if slug is slug_markdown else f"{s}-{n}")
        out.append(got)
    return out


def strip_blocks(text):
    """the text without fenced blocks (their lines are no headings or links)"""
    return BLOCK_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)


def has_word(hay, name):
    """the name as a word of its own: not part of a longer name, a path (/dev/null is no rule word dev, /metrics no
    command metrics) or an option"""
    rx = r"\s+".join(re.escape(w) for w in name.split())
    return re.search(r"(?<![A-Za-z0-9_./-])" + rx + r"(?![A-Za-z0-9_-])", hay) is not None


def code_parts(text, typed=False):
    """the lines of a document's fenced blocks (typed: only of those with an info string, not of the plain blocks of
    output and log lines) and its `code` spans, apart"""
    lines = [l for m in BLOCK_RE.finditer(text) if not typed or m.group(1).strip() for l in m.group(2).splitlines()]
    return lines, re.findall(r"`([^`\n]+)`", strip_blocks(text))


def covers(text, kind, name):
    """does a document show the item in code? A directive starts a line of a typed block (as in titer.conf) or a code span
    with its arguments, or is a span of its own when its name has a "_"; a titerctl command follows `titerctl` or is a code span of
    its own (a `systemctl reload` is no command reload); a rule word stands in a rule (a line or span with `->`) or
    starts a span of several words; a metric: covers_metric()"""
    lines, spans = code_parts(text)
    start = re.escape(name) + r"(?![A-Za-z0-9_-])"
    if kind == "directive":    # a line of a typed block, a span with its arguments, a span of a name with "_" alone
        return any(re.match(start, x.lstrip()) for x in code_parts(text, typed=True)[0]) or \
            any(re.match(start + r"\s", x) or (x == name and "_" in name) for x in spans)
    if kind == "titerctl":
        if any(x.strip() == name for x in spans):
            return True
        words = r"\s+".join(re.escape(w) for w in name.split())
        return kind == "titerctl" and re.search(r"(?<![A-Za-z0-9_./-])titerctl(\s+-\S+(\s+[^-\s]\S*)?)*\s+" + words +
                                                r"(?![A-Za-z0-9_-])", "\n".join(lines + spans)) is not None
    if kind == "rule-word":     # in a rule (a line or span with "->"), or a span of words it starts
        return any(has_word(x, name) for x in lines + spans if "->" in x) or \
            any(re.match(start + r"\s", x) for x in spans)
    return covers_metric(text, name)


def covers_metric(text, name):
    """a metric is shown as Prometheus shows or queries it: a line of /metrics output in a plain block (`NAME{...} VALUE`,
    `# HELP NAME`, `# TYPE NAME`), a PromQL expression in a plain block, a promql or yaml block or a code span (the name
    in a selector `NAME{`, a range `NAME[5m]`, an aggregation `sum(NAME`, or compared `NAME > 0`), or the first cell of
    a table row (`| `NAME` |`). A name in a shell command (a grep pattern), in titer.conf or in prose is none of them"""
    n = re.escape(name)
    word = r"(?<![A-Za-z0-9_./-])" + n + r"(?![A-Za-z0-9_])"
    plain, query = [], []
    for m in BLOCK_RE.finditer(text):
        info = m.group(1).strip().split()
        lines = m.group(2).splitlines()
        if not info:
            plain += lines
        if not info or info[0] in ("promql", "yaml"):
            query += lines
    expo = re.compile(r"(?:# (?:HELP|TYPE) )?" + n + r"(?:\{[^}\n]*\})?\s+(?:[-+]?[0-9.eE+]+|NaN|[-+]?Inf|>\s*0|counter|gauge|histogram)")
    if any(expo.match(l.strip()) for l in plain):
        return True
    promql = re.compile(r"\(\s*" + word + "|" + word + r"\s*[{\[]|" + word + r"(?:\{[^}\n]*\})?\s*(?:>|<|==|!=)\s*[0-9]")
    _, spans = code_parts(text)
    if any(promql.search(x) for x in query + spans):
        return True
    return any(re.match(r"\|\s*`" + n + r"(?![A-Za-z0-9_])", l) for l in strip_blocks(text).splitlines())


def chapter_files():
    return sorted(os.path.relpath(p, ROOT) for p in glob.glob(os.path.join(ROOT, CHAPTERS, "[0-9][0-9]-*.md")))


def limits():
    """the table of docs/ARCHITECTURE.md "Limits and their reasons": (name, value), the name its first column
    without backticks, the value the first number of the second column ("" when it has none)"""
    m = re.search(r"^## Limits and their reasons\n(.*?)^## ", read("docs/ARCHITECTURE.md"), re.M | re.S)
    out = []
    for line in (m.group(1) if m else "").splitlines():
        if not line.startswith("| ") or line.startswith(("| limit ", "|---")):
            continue
        cells = line.split("|")
        v = re.search(r"\d[\d^.]*", cells[2])
        out.append((cells[1].strip().replace("`", ""), v.group(0).rstrip(".") if v else ""))
    return out


def has_limit(text, name, value):
    """a line that names the limit and gives its value (in code or prose)"""
    for line in text.replace("`", "").splitlines():
        if has_word(line.lower(), name.lower()) and (not value or has_word(line, value)):
            return True
    return False


def links(rel, text):
    """problems of the links and images of one document"""
    probs, body = [], strip_blocks(text)
    body = re.sub(r"`[^`\n]*`", "", body)
    for m in re.finditer(r"(!?)\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)", body):
        img, label, target = m.group(1) == "!", m.group(2), m.group(3)
        line = text.count("\n", 0, text.find(m.group(0))) + 1
        where = f"{rel}:{line}"
        if img and not label.strip():
            probs.append(f"{where}: an image without alt text ({target})")
        if re.match(r"[a-z]+:", target):
            continue
        path, _, anchor = target.partition("#")
        dest = os.path.normpath(os.path.join(os.path.dirname(rel), path)) if path else rel
        if not os.path.exists(os.path.join(ROOT, dest)):
            probs.append(f"{where}: {'image' if img else 'link'} to {target}: {dest} does not exist")
            continue
        if anchor and dest.endswith(".md"):
            md, forge = anchors(read(dest))
            if anchor not in md or anchor not in forge:
                probs.append(f"{where}: link to {target}: {dest} has no heading with the anchor #{anchor}")
    return probs


def fences(rel, text):
    """problems of the fences of one document: the block after a lab block (sh lab router|client|local) is its expected
    output, compared as written, and opens with a bare fence; an info string there ("```2") makes it a block of its
    own and nothing is compared"""
    probs = []
    blocks = list(BLOCK_RE.finditer(text))
    for a, b in zip(blocks, blocks[1:]):
        info = b.group(1).strip()
        if re.match(r"sh lab (router|client|local)\b", a.group(1).strip()) and info and \
                not info.startswith("sh lab ") and text[a.end():b.start()].strip() == "":
            line = text.count("\n", 0, b.start()) + 1
            probs.append(f"{rel}:{line}: the expected output of a lab block opens with ```{info}, not a bare fence "
                         "(nothing would be compared)")
    return probs


def structure():
    """problems of the index and the chapters; and the chapters: [(file, number, part, kind)]"""
    probs, chapters = [], []
    if not os.path.exists(os.path.join(ROOT, INDEX)):
        return [f"{INDEX} is missing"], []
    idx = re.sub(r"<!--.*?-->", "", read(INDEX), flags=re.S)   # comments: no entries
    part, listed = None, []
    for line in idx.splitlines():
        p = re.match(r"## Part ([IVX]+)\. ", line)
        if p:
            part = p.group(1)
        e = re.match(r"- \[(\d+)\. ([^\]]+)\]\(handbook/(\d\d-[a-z0-9-]+\.md)\)", line)
        if e:
            listed.append((int(e.group(1)), e.group(2), f"{CHAPTERS}/{e.group(3)}", part))
    files = chapter_files()
    if [f for _, _, f, _ in listed] != files:
        probs.append(f"{INDEX} lists the chapters {[f for _, _, f, _ in listed]}, but docs/handbook has {files} "
                     "(each once, in order)")
    for i, (n, title, f, part) in enumerate(listed):
        if n != i + 1 or not os.path.basename(f).startswith(f"{n:02d}-"):
            probs.append(f"{INDEX}: chapter {n} ({f}) is not number {i + 1} of the list, or its file not {n:02d}-*.md")
        if not os.path.exists(os.path.join(ROOT, f)):
            continue
        text = read(f)
        h1 = re.match(r"# (.+)\n", text)
        if not h1 or h1.group(1) != f"{n}. {title}":
            probs.append(f"{f}: the first line is not '# {n}. {title}', the title {INDEX} gives it")
        mark = re.search(r"^<!-- handbook: part ([IVX]+), kind ([a-z]+) -->$", text, re.M)
        if not mark:
            probs.append(f"{f}: no line '<!-- handbook: part P, kind K -->'")
            continue
        if mark.group(1) != part:
            probs.append(f"{f}: says part {mark.group(1)}, {INDEX} lists it under part {part}")
        kind = mark.group(2)
        if kind not in HEADINGS:
            probs.append(f"{f}: kind {kind} is none of {', '.join(HEADINGS)}")
            continue
        heads = re.findall(r"^## (.+?)\s*$", strip_blocks(text), re.M)
        if heads != HEADINGS[kind]:
            probs.append(f"{f}: the parts of a {kind} chapter are {HEADINGS[kind]}, in this order; it has {heads}")
        if (kind == "reference") != (n in reference().values()):
            probs.append(f"{f}: chapters {sorted(set(reference().values()))} and only they are of kind reference")
        chapters.append((f, n, part, kind))
    return probs, chapters


def gaps(items, chapters):
    """every gap of the handbook: KIND reference|task NAME, section FILE#ANCHOR, lab FILE"""
    texts = {f: read(f) for f, _, _, _ in chapters}
    by_num = {n: f for f, n, _, _ in chapters}
    refonly = read_list(REFONLY)
    out = set()
    def found(f, kind, name, how):
        return has_limit(texts[f], name, how) if kind == "limit" else covers(texts[f], kind, name)

    for kind, names in items.items():
        ref = by_num.get(reference()[kind])
        for name, how in names:
            if not ref or not found(ref, kind, name, how):
                out.add(f"{kind} reference {name}")
            if f"{kind} {name}" not in refonly and not any(
                    found(f, kind, name, how) for f, n, _, k in chapters if k != "reference"):
                out.add(f"{kind} task {name}")
    for f, n, part, kind in chapters:
        text = texts[f]
        sections = re.split(r"^## ", strip_blocks(text), flags=re.M)[1:]
        for s in sections:
            head, _, body = s.partition("\n")
            if PLACEHOLDER in body:
                out.add(f"section {f}#{slug_markdown(heading_text(head))}")
        if part in LAB_PARTS and kind == "task" and not re.search(r"^```sh lab (router|client|local)\b", text, re.M):
            out.add(f"lab {f}")
    return out


def read_list(rel):
    """the lines of a list file without comments and blank lines (reference-only: the part before ' -- ')"""
    if not os.path.exists(os.path.join(ROOT, rel)):
        return set()
    return {l.split(" -- ")[0].strip() for l in read(rel).splitlines() if l.strip() and not l.startswith("#")}


COVERAGE_USER = "docs/handbook/coverage-user.txt"
UNRUN = re.compile(r"\breview\b|\(not run|not run in the lab|\bdocumented to\b|checked against (the )?(vendor|documentation)", re.I)
USER_ONLY = re.compile(r"macOS|Windows|Android|[Gg]roup [Pp]olicy|\bNLB\b|\bEdge\b|\bKDE\b|GNOME|"
                       r"LuCI|Alibaba Cloud|fd00:ec2")


def user_coverage():
    """problems: unrun markers in chapters 1-20, lines needing the user's machine or account that
    coverage-user.txt does not list, and entries of it that are no longer in their chapter"""
    probs, entries = [], []
    if os.path.exists(os.path.join(ROOT, COVERAGE_USER)):
        for n, l in enumerate(read(COVERAGE_USER).splitlines(), 1):
            if not l.strip() or l.startswith("#"):
                continue
            f = [x.strip() for x in l.split(" | ")]
            if len(f) != 3 or not re.fullmatch(r"\d\d", f[0]) or len(f[1]) < 8 or not f[2]:
                probs.append(f"{COVERAGE_USER}:{n}: not 'NN | exact words of the line (8 or more) | what proves it' "
                             "(NN a chapter number)")
                continue
            entries.append((n, f[0], f[1]))
    texts = {os.path.basename(c)[:2]: read(c) for c in chapter_files() if int(os.path.basename(c)[:2]) < reference()["directive"]}
    where = lambda ch: f"docs/handbook/{ch}"
    for n, ch, words in entries:
        if ch not in texts or words not in texts[ch]:
            probs.append(f"{COVERAGE_USER}:{n}: '{words}' is not in chapter {ch} (a stale entry)")
    for ch, text in sorted(texts.items()):
        for i, line in enumerate(text.splitlines(), 1):
            if UNRUN.search(line):
                probs.append(f"{where(ch)}:{i}: '{UNRUN.search(line).group(0)}': a statement not proven by a run "
                             "(a test, a lab block, or an entry of coverage-user.txt for the user's machine)")
            if USER_ONLY.search(line) and not any(c == ch and w in line for _, c, w in entries):
                probs.append(f"{where(ch)}:{i}: names '{USER_ONLY.search(line).group(0)}', which only the user's "
                             f"machine or account can prove: not listed in {COVERAGE_USER}")
    return probs


def check(items):
    """problems (a list) and a summary line; items: {kind: set of (name, how)}, how: True for a name looked for in
    code, the value for a limit (limits())"""
    probs, chapters = structure()
    for f in [INDEX] + chapter_files():
        probs += links(f, read(f)) + fences(f, read(f))
    for f in ["README.md"] + sorted(os.path.relpath(p, ROOT) for p in glob.glob(os.path.join(ROOT, "docs", "*.md"))):
        if f != INDEX:
            probs += [p for p in links(f, read(f)) if "without alt text" in p]
    for kind in items:
        if kind not in KINDS:
            raise ValueError(kind)
    all_names = {f"{k} {n}" for k, ns in items.items() for n, _ in ns}
    for line in sorted(read_list(REFONLY)):
        if line not in all_names:
            probs.append(f"{REFONLY}: '{line}' is no {line.split()[0]} titer has (a stale line)")
    probs += user_coverage()
    have = gaps(items, chapters)
    probs += [f"handbook gap: {g}" for g in sorted(have)]
    n = sum(len(v) for v in items.values())
    summary = (f"doccheck: handbook: {len(chapters)} chapters cover {n} directives, rule words, metrics, "
               f"titerctl commands and limits ({len(have)} gaps)")
    return probs, summary


if __name__ == "__main__":
    sys.exit("tests/handbook_check.py is run by tests/doccheck.py (and tested by tests/test_handbook_check.py)")
